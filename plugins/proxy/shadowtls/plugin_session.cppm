module;
#include <nexus/protocol_secure_stream.h>
export module plugin.shadowtls.session;
import std;
import plugin.shadowtls.records;
import plugin.shadowtls.hello;
import plugin.shadowtls.config;

namespace shadowtls {
    // Finish the type before optional checks its in-place constructor on MSVC.
    struct Negotiation {
        ClientHello probe;
        ServerFlight server;
        Records incoming;
        std::optional<HandshakeMask> mask;
        bool application_seen = false;
    };
}

export namespace shadowtls {
    class Session {
        Configuration const& config_;
        Credential const* user_ = nullptr;
        std::optional<Negotiation> handshake_{std::in_place};
        std::optional<VerifiedStream> stream_;
        Records records_;
        Buffer unread_;
        std::size_t unread_offset_ = 0;
        bool wildcard_ = false, verified_ = false, write_closed_ = false;

        [[nodiscard]] auto start(this Session& self, Random const& random) -> bool {
            auto const& api = self.config_.api;
            auto password = Input(self.user_->password);
            auto mask = HandshakeMask::create(api, password, random);
            auto stream = VerifiedStream::create(api, password, random, self.config_.client);
            if (!mask || !stream) return false;
            self.handshake_->mask.emplace(std::move(*mask));
            self.stream_.emplace(std::move(*stream));
            return true;
        }

        [[nodiscard]] auto server(this Session& self, Input record) -> std::expected<Input, Error> {
            auto& stage = *self.handshake_;
            if (record[0] == application) {
                if (!stage.mask) return std::unexpected(Error::state);
                stage.application_seen = true;
                return stage.mask->transform(record, self.config_.client);
            }
            if (record[0] == handshake && !stage.mask) {
                auto random = stage.server.hello(record, self.config_.strict);
                if (!random) return std::unexpected(random.error());
                if (*random && !self.start(**random)) return std::unexpected(Error::backend);
            }
            return record;
        }

        [[nodiscard]] auto drain_records(this Session& self, Input& bytes, Output& out) -> int {
            while (!bytes.empty() && !out.empty()) {
                auto frame = self.records_.take(bytes);
                if (!frame) return -1;
                if (frame->empty()) break;
                if (frame->front() == alert) return NX_STREAM_EOF;
                auto payload = self.stream_->decode(*frame);
                if (!payload) return -1;
                auto n = std::min(payload->size(), out.size());
                if (!n) continue;
                std::copy_n(payload->data(), n, out.data());
                out = out.subspan(n);
                if (n < payload->size()) self.records_.retain_suffix(payload->subspan(n));
            }
            return NX_READY;
        }

    public:
        explicit Session(Configuration const& config) : config_(config) {
            if (config.client) user_ = &config.users.front();
        }

        [[nodiscard]] auto principal(this Session const& self) noexcept -> std::string_view {
            return self.user_ ? std::string_view(self.user_->name) : std::string_view{};
        }

        [[nodiscard]] auto client_hello(this Session& self, Output records, Output session_id,
                                        nx_exchange_frame& wire) -> int {
            if (!self.config_.client || !self.handshake_ ||
                !stamp(self.config_.api, self.user_->password, records, session_id)) return -1;
            wire = {records.data(), records.size()};
            return NX_READY;
        }

        [[nodiscard]] auto verified(this Session& self, Input unread) -> int {
            if (!self.config_.client || !self.handshake_ || !self.handshake_->mask || !self.stream_) return -1;
            self.stream_->ignore_handshake(std::move(*self.handshake_->mask).take_mac());
            self.unread_.assign_range(unread);
            self.verified_ = true;
            self.handshake_.reset();
            return NX_READY;
        }

        [[nodiscard]] auto probe(this Session& self, Input prefix, nx_exchange_plan& plan) -> int {
            if (self.config_.client || !self.handshake_ || prefix.size() > prefix_limit) return -1;
            auto& probe = self.handshake_->probe;
            auto hello = probe.probe(prefix);
            if (!hello) return -1;
            if (!*hello) return NX_READ_PREFIX;
            auto auth = self.config_.authenticate(**hello);
            if (!auth) return -1;
            self.user_ = *auth;
            plan = {};
            auto authenticated = self.user_ != nullptr;
            auto name = self.config_.uses_sni(authenticated) ? server_name(**hello) : std::string_view{};
            self.config_.select(name, authenticated, plan);
            self.wildcard_ = plan.dial_timeout_ms != 0;
            if (!self.user_) return NX_EXCHANGE_RELAY;
            plan.prefix = probe.consumed();
            return NX_EXCHANGE_HANDOFF;
        }

        [[nodiscard]] auto allowed(this Session const& self, nx_ip_address const& address) noexcept -> bool {
            return !self.wildcard_ || public_address(address);
        }

        [[nodiscard]] auto transfer(this Session& self, std::uint32_t sender, Input input,
                                    std::size_t& consumed, nx_exchange_frame& output) -> int {
            bool server = sender == NX_EXCHANGE_SERVER;
            if (!self.handshake_ || !self.user_ || self.verified_ ||
                (!server && (self.config_.client || sender != NX_EXCHANGE_CLIENT))) return -1;
            auto& stage = *self.handshake_;
            // Keep the inbound client's own reader across handoff. The
            // opposite direction can still have an outstanding send.
            auto& reader = server ? stage.incoming : self.records_;
            output = {};
            consumed = 0;
            if (input.empty())
                return server && !self.config_.client && !reader.pending() && stage.application_seen ? NX_WAIT : -1;
            auto total = input.size();
            auto frame = reader.take(input);
            if (!frame) return -1;
            consumed = total - input.size();
            if (frame->empty()) return NX_READY;
            auto record = *frame;
            if (server) {
                auto result = self.server(record);
                if (!result) return -1;
                record = *result;
            } else if (self.stream_) {
                auto valid = self.stream_->probe(record);
                if (!valid) return -1;
                if (*valid) {
                    reader.retain_suffix(record.subspan(overhead));
                    self.unread_.assign_range(input);
                    self.verified_ = true;
                    // The server direction can still have an outstanding send
                    // borrowing its mask. Release it only after the join.
                    consumed = total;
                    return NX_FINISH;
                }
            }
            output = {record.data(), record.size()};
            return NX_READY;
        }

        [[nodiscard]] auto encode(this Session& self, Input data, Output wire,
                                  std::size_t& written, bool final) -> int {
            if (!self.verified_ || self.write_closed_) return -1;
            if (final) {
                if (!data.empty() || wire.size() < alert_size) return -1;
                record_header(wire, alert, alert_size - header);
                if (self.config_.api.host->secure_random(wire.data() + header, alert_size - header)) return -1;
                written = alert_size;
                self.write_closed_ = true;
                return NX_READY;
            }
            if (data.empty() || data.size() > plaintext_limit || wire.size() < data.size() + overhead) return -1;
            if (!self.stream_->encode(data, wire)) return -1;
            if (data.data() != wire.data() + overhead)
                std::copy_n(data.data(), data.size(), wire.data() + overhead);
            written = overhead + data.size();
            return NX_READY;
        }

        [[nodiscard]] auto decode(this Session& self, nx_io& io, bool final) -> int {
            if (!self.verified_ || !io.capacity || !io.output || (io.available && !io.input)) return -1;
            self.handshake_.reset();
            Output out{io.output, io.capacity};
            Input input{io.input, io.available};
            self.records_.drain(out);
            int status = NX_READY;
            if (!out.empty() && !self.unread_.empty()) {
                auto bytes = Input(self.unread_).subspan(self.unread_offset_);
                status = self.drain_records(bytes, out);
                self.unread_offset_ = self.unread_.size() - bytes.size();
                if (bytes.empty()) {
                    Buffer{}.swap(self.unread_);
                    self.unread_offset_ = 0;
                }
            }
            if (status == NX_READY && !out.empty()) status = self.drain_records(input, out);
            io.consumed = status == NX_STREAM_EOF ? io.available : io.available - input.size();
            io.produced = io.capacity - out.size();
            if (status != NX_READY) return status;
            if (!input.empty() || self.records_.retained() || !self.unread_.empty()) return NX_MORE;
            return final && self.records_.pending() ? -1 : NX_READY;
        }
    };
}
