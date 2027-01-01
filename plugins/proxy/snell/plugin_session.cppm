module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_pool.h>
export module plugin.snell.session;
import std;
import plugin.snell.crypto;
import plugin.snell.identity;
import plugin.snell.config;
import plugin.snell.record;
import plugin.snell.stream;
import plugin.snell.wire;
import plugin.snell.replay;

export namespace snell {
    class Session {
        enum class Phase : Byte { opening, written, accepting, acknowledging, live, finishing, closed };
        Config const& cfg_;
        Input input_;
        Output output_;
        Phase phase_ = Phase::opening;
        bool first_ = true, packets_ = false, reusable_ = false, awaiting_reply_ = false;
        Identity identity_;
        std::size_t http_seen_ = 0;

        struct Partial {
            std::array<Byte, max_request> header;
            std::size_t size = 0;
        };
        std::unique_ptr<Partial> partial_;

        auto clear_partial(this Session& self) noexcept -> void {
            if (self.partial_) {
                cleanse(self.cfg_.services, Buffer(self.partial_->header).first(self.partial_->size));
                self.partial_.reset();
            }
        }

        // A shaped first record may not hold a full 255-byte identity and
        // host. Assemble only the header, leaving early bytes in the last
        // record even when it is a maximum-sized datagram.
        [[nodiscard]] auto request_header(this Session& self, View plain) -> Result<std::optional<Request>> {
            auto bytes = plain;
            std::size_t prefix = 0;
            if (self.partial_) {
                auto& partial = *self.partial_;
                prefix = partial.size;
                auto count = std::min(max_request - prefix, plain.size());
                std::copy_n(plain.data(), count, partial.header.data() + prefix);
                partial.size += count;
                bytes = View(partial.header).first(partial.size);
            }
            auto parsed = parse_request(bytes);
            if (!parsed) {
                if (parsed.error() != Error::truncated || self.cfg_.format == Format::legacy || bytes.size() >= max_request)
                    return std::unexpected(parsed.error());
                if (!self.partial_) {
                    self.partial_ = std::make_unique_for_overwrite<Partial>();
                    self.partial_->size = bytes.size();
                    std::ranges::copy(bytes, self.partial_->header.begin());
                }
                return std::nullopt;
            }
            if (prefix) parsed->early = plain.subspan(bytes.size() - parsed->early.size() - prefix);
            return *parsed;
        }

        [[nodiscard]] auto error_reply(this Session& self, Byte code, std::string_view message, Buffer out)
            -> Result<std::size_t> {
            std::array<Byte, 3 + 255> error;
            error[0] = 2;
            error[1] = code ? code : 1;
            error[2] = static_cast<Byte>(message.size());
            std::ranges::copy(message, error.begin() + 3);
            return self.output_.control(View(error).first(3 + message.size()), out);
        }

        [[nodiscard]] auto complete(this Session& self, Request const& req, nx_destination& destination,
                                    Buffer out, std::size_t& count) -> int {
            auto const& cfg = self.cfg_;
            auto id = cfg.authenticate(req.user);
            if (!id || (!self.first_ && self.identity_.slot != id->slot)) return -1;
            bool ping = req.command == Command::ping;
            self.packets_ = req.command == Command::packets;
            if (self.packets_ && (!cfg.udp || (cfg.format != Format::legacy && !req.early.empty()))) return -1;
            // Publish only the first authenticated salt. Pings have their
            // own replay budget and cannot displace a tunnel admission.
            if (self.first_ && cfg.format != Format::raw && !cfg.replay->publish(cfg.services, self.input_.salt(), ping))
                return -1;
            self.first_ = false;
            self.identity_ = *id;
            self.reusable_ = req.command == Command::reusable;
            count = 0;
            if (ping) {
                constexpr std::array<Byte, 1> pong{1};
                auto n = self.output_.control(pong, out);
                if (!n) return -1;
                self.phase_ = Phase::finishing;
                count = *n;
                return NX_WRITE;
            }
            if (self.packets_) {
                destination.network = NX_UDP;
                if (!req.early.empty()) {
                    auto packet = read_packet(req.early, true);
                    if (!packet) return -1;
                    count = nx_uot_write(&*packet, out.data(), out.size());
                    if (!count) return -1;
                }
            } else {
                if (!target(cfg.services, req, destination)) {
                    auto n = self.error_reply(1, "invalid target", out);
                    if (!n) return -1;
                    self.phase_ = Phase::finishing;
                    count = *n;
                    return NX_WRITE;
                }
                if (req.early.size() > out.size()) return -1;
                count = req.early.size();
                if (count) std::memcpy(out.data(), req.early.data(), count);
            }
            self.phase_ = Phase::acknowledging;
            return NX_READY;
        }

        [[nodiscard]] auto initiate(this Session& self, nx_destination const& dst, Buffer out,
                                    std::size_t& count) -> int {
            std::array<Byte, max_request> plain;
            Wipe wipe{self.cfg_.services, plain};
            auto body = request(self.cfg_, dst, plain);
            if (!body) return -1;
            self.packets_ = dst.network == NX_UDP;
            if (!self.first_ && self.packets_) return -1;
            auto n = self.output_.control(*body, out);
            if (!n) return -1;
            count = *n;
            self.reusable_ = !self.packets_ && self.cfg_.reuse;
            self.first_ = false;
            self.phase_ = Phase::written;
            return NX_WRITE;
        }

    public:
        explicit Session(Config const& cfg) noexcept : cfg_(cfg), input_(cfg), output_(cfg) {}
        Session(Session const&) = delete;
        ~Session() { clear_partial(); }

        [[nodiscard]] auto handshake(this Session& self, nx_destination& destination, Buffer buffer,
                                     std::size_t received, std::size_t& count) -> int {
            count = 0;
            if (self.phase_ == Phase::finishing) {
                self.phase_ = Phase::closed;
                return NX_FINISH;
            }
            if (self.phase_ == Phase::opening) {
                if (received) return -1;
                if (!self.cfg_.server) return self.initiate(destination, buffer, count);
                self.phase_ = Phase::accepting;
            }
            if (self.phase_ == Phase::written) {
                if (received) return -1;
                // The peer may wait for application bytes before responding.
                // Only packet associations wait for an ACK during connect.
                if (!self.packets_) {
                    self.awaiting_reply_ = true;
                    self.phase_ = Phase::live;
                    return NX_READY;
                }
                self.phase_ = Phase::accepting;
            }
            if (self.phase_ != Phase::accepting || received < self.http_seen_ || received > buffer.size()) return -1;
            auto wire = View(buffer).first(received).subspan(self.http_seen_);
            for (;;) {
                auto record = self.input_.next(wire);
                if (!record) return -1;
                if (!*record) {
                    if (self.input_.http_pending()) {
                        self.http_seen_ = received;
                        count = std::min<std::size_t>(16384, received + 512);
                        return count > received ? NX_READ_PREFIX : -1;
                    }
                    self.http_seen_ = 0;
                    count = std::min<std::size_t>(65536, self.input_.remaining());
                    return NX_READ;
                }
                auto plain = **record;
                if (plain.empty()) return -1;
                if (!self.cfg_.server) {
                    if (plain.size() != 1 || plain[0] != 0) return -1;
                    self.input_.retain(wire);
                    self.phase_ = Phase::live;
                    return NX_READY;
                }
                struct Clear {
                    Input& input;
                    ~Clear() { input.wipe_plain(); }
                } clear{self.input_};
                auto parsed = self.request_header(plain);
                if (!parsed) return -1;
                if (!*parsed) continue;
                self.input_.retain(wire);
                auto status = self.complete(**parsed, destination, buffer, count);
                self.clear_partial();
                return status;
            }
        }

        [[nodiscard]] auto principal(this Session const& self) noexcept -> std::string_view { return self.identity_.name; }
        [[nodiscard]] auto awaiting_ack(this Session const& self) noexcept -> bool { return self.awaiting_reply_; }
        [[nodiscard]] auto remote_error(this Session const& self, Byte& code) noexcept -> std::string_view {
            return self.input_.remote_error(code);
        }
        [[nodiscard]] auto reply(this Session& self, bool connected, Byte error, Buffer out, std::size_t& n) -> int {
            if (self.phase_ != Phase::acknowledging) return -1;
            constexpr std::array<Byte, 1> accepted{0};
            auto written = connected ? self.output_.control(accepted, out) : self.error_reply(error, "dial failed", out);
            if (!written) return -1;
            self.phase_ = connected ? Phase::live : Phase::closed;
            n = *written;
            return NX_READY;
        }

        [[nodiscard]] auto encode(this Session& self, nx_io& io, bool final) -> int {
            if (self.phase_ != Phase::live || (final && (io.available || self.packets_))) return -1;
            if (!final && !io.available) {
                io.consumed = io.produced = 0;
                return NX_READY;
            }
            auto frame = self.output_.send({io.input, io.available}, {io.output, io.capacity}, self.packets_);
            if (!frame) return -1;
            io.consumed = frame->consumed;
            io.produced = frame->written;
            return io.consumed == io.available ? NX_READY : NX_MORE;
        }
        [[nodiscard]] auto decode(this Session& self, nx_io& io, bool final) -> int {
            if (self.phase_ != Phase::live || final) return -1;
            return self.input_.decode(io, self.packets_, self.awaiting_reply_);
        }
        [[nodiscard]] auto park(this Session& self) noexcept -> bool {
            if (self.phase_ != Phase::live || !self.reusable_ || self.awaiting_reply_ ||
                !self.input_.resumable() || !self.output_.resumable()) return false;
            self.input_.resume();
            self.output_.resume();
            self.http_seen_ = 0;
            self.phase_ = Phase::opening;
            return true;
        }
    };
}
