module;
#include <nexus/protocol_multiplex.h>

export module plugin.anytls.session;
import std;
import plugin.anytls.config;
import plugin.anytls.padding;
import plugin.anytls.wire;
import plugin.anytls.streams;
import plugin.anytls.writer;

export namespace anytls {
    class Session {
        Worker& worker_;
        Writer writer_;
        Streams streams_;
        Decoder decoder_{Decoder::Waste::discard};
        std::array<Byte, 34> credentials_{};
        std::size_t filled_ = 0, skip_ = 0, principal_ = NX_MULTIPLEX_NO_USER;
        std::uint32_t version_ = 0;
        std::uint64_t opening_ = 0, deadline_ = UINT64_MAX, watchdog_ = UINT64_MAX;
        bool failed_ = false;

        auto clear_key(this Session& self) noexcept -> void {
            if (!self.filled_) return;
            self.worker_.config.host.crypto->cleanse(self.credentials_.data(), self.credentials_.size());
            self.filled_ = 0;
        }

        [[nodiscard]] auto login(this Session& self, Input& input) -> int {
            if (self.filled_ < self.credentials_.size()) {
                auto part = input.first(std::min(self.credentials_.size() - self.filled_, input.size()));
                std::ranges::copy(part, self.credentials_.data() + self.filled_);
                self.filled_ += part.size();
                input = input.subspan(part.size());
                if (self.filled_ < self.credentials_.size()) return NX_READ;
                self.skip_ = read16(self.credentials_.data() + 32);
            }
            auto n = std::min(self.skip_, input.size());
            self.skip_ -= n;
            input = input.subspan(n);
            if (self.skip_) return NX_READ;
            self.principal_ = self.worker_.config.authenticate(std::span(self.credentials_).first<32>());
            self.clear_key();
            return self.principal_ == NX_MULTIPLEX_NO_USER ? -1 : NX_READY;
        }

        [[nodiscard]] auto dispatch(this Session& self, Frame frame) -> int {
            auto client = self.worker_.config.client;
            auto& out = self.writer_;
            auto& streams = self.streams_;
            auto id = frame.id;
            switch (frame.command) {
            case Command::syn:
                if (!client && (!self.version_ || !id || !streams.open(id))) return -1;
                break;
            case Command::push:
                if (auto* stream = streams.get(id))
                    return stream->push(frame.payload, streams.total, frame.assembly);
                break;
            case Command::fin:
                if (auto* stream = streams.get(id)) streams.end(*stream, false);
                break;
            case Command::settings:
            case Command::server_settings: {
                if ((frame.command == Command::settings) == client) break;
                if (!client && self.version_) return -1;
                auto fields = parse_settings(frame.payload, !client);
                if (!fields) return -1;
                if (!client && out.full()) return NX_WAIT;
                self.version_ = fields->version;
                if (client) break;
                if (fields->hash != self.worker_.padding().hash()) out.control(Command::padding, 0, default_padding);
                if (fields->version >= 2) out.control(Command::server_settings, 0, "v=2");
                break;
            }
            case Command::alert: return -1;
            case Command::padding:
                if (client) {
                    auto raw = text(frame.payload);
                    if (raw == default_padding) {
                        self.worker_.negotiated.reset();
                        break;
                    }
                    auto updated = Padding::parse(raw, self.worker_.config.host);
                    if (!updated) return -1;
                    self.worker_.negotiated = std::move(*updated);
                }
                break;
            case Command::syn_ack:
                if (client && !frame.payload.empty())
                    if (auto* stream = streams.get(id); stream && !stream->ended) streams.end(*stream, true);
                break;
            case Command::heart_request:
                if (out.full()) return NX_WAIT;
                out.control(Command::heart_response, id);
                break;
            default: break;
            }
            return NX_READY;
        }

    public:
        explicit Session(Worker& worker) : worker_(worker), writer_(worker) {
            if (worker.config.client && !writer_.authenticate()) failed_ = true;
        }
        Session(Session const&) = delete;
        ~Session() { clear_key(); }

        // Keep all leased output and attached readers alive through host
        // cancellation. The next poll retires this physical connection.
        auto fail(this Session& self) noexcept -> int {
            self.failed_ = true;
            return -1;
        }

        [[nodiscard]] auto feed(this Session& self, Input input, std::size_t& used) -> int {
            auto n = input.size();
            if (!self.worker_.config.client && self.principal_ == NX_MULTIPLEX_NO_USER) {
                auto state = self.login(input);
                used = n - input.size();
                if (state != NX_READY) return state == NX_READ ? NX_READY : -1;
                // Let the host admit the principal before any child stream.
                return input.empty() ? NX_READY : NX_MORE;
            }
            auto rc = self.decoder_.feed(input, [&](Frame frame) {
                self.opening_ = 0;
                self.watchdog_ = UINT64_MAX;
                return self.dispatch(frame);
            });
            used = n - input.size();
            return rc;
        }

        [[nodiscard]] auto poll(this Session& self, std::uint64_t now, nx_multiplex_state& state) -> int {
            if (self.failed_ || now >= self.watchdog_) return -1;
            auto wire = self.writer_.poll();
            if (!wire) return -1;
            bool client = self.worker_.config.client;
            bool ready = client ? self.writer_.authenticated() : self.principal_ != NX_MULTIPLEX_NO_USER;
            state = {wire->data(), wire->size(), self.writer_.committed(), self.watchdog_, self.principal_,
                     ready ? NX_MULTIPLEX_READY : 0u};
            if (ready && client && self.streams_.available() && !self.streams_.receiving())
                state.flags |= NX_MULTIPLEX_AVAILABLE;
            if (self.streams_.receiving()) state.flags |= NX_MULTIPLEX_RECEIVING;
            else self.writer_.trim();
            if (self.writer_.data()) state.flags |= NX_MULTIPLEX_DATA;
            if (!self.streams_.available()) state.flags |= NX_MULTIPLEX_EXHAUSTED;
            if (self.streams_.pending()) state.flags |= NX_MULTIPLEX_ACCEPT;
            return NX_READY;
        }

        auto commit(this Session& self) -> int {
            self.writer_.commit();
            // The first user bytes can precede SYNACK, especially for UoT.
            // Arm only a reused, negotiated stream without a peer response.
            if (self.opening_ && self.writer_.committed() >= self.opening_) {
                self.opening_ = 0;
                auto now = self.worker_.config.host.monotonic_ms();
                self.watchdog_ = std::min<std::uint64_t>(self.deadline_, now + 3000);
            }
            return NX_READY;
        }

        [[nodiscard]] auto open(this Session& self, nx_destination const& target, std::uint64_t until,
                                std::uint64_t& id, std::uint64_t& ticket) -> int {
            if (self.writer_.busy()) return NX_WAIT;
            auto stream = self.streams_.open();
            if (!stream) return -1;
            id = stream;
            ticket = self.writer_.open(stream, target);
            if (!ticket) return self.fail();
            if (id > 1 && self.version_ >= 2) {
                self.opening_ = ticket;
                self.deadline_ = until;
            }
            return NX_READY;
        }

        [[nodiscard]] auto accept(this Session& self, std::uint64_t& id) noexcept -> int {
            id = self.streams_.accept();
            return id ? NX_READY : NX_WAIT;
        }

        [[nodiscard]] auto request(this Session& self, std::uint64_t id, nx_destination& target) noexcept -> int {
            auto* s = self.streams_.get(id);
            return s ? s->request(target, self.streams_.total) : -1;
        }

        [[nodiscard]] auto result(this Session& self, std::uint64_t id, bool ok, std::uint64_t& ticket) -> int {
            auto* s = self.streams_.get(id);
            if (!s || s->ended) return -1;
            if (self.writer_.full()) return NX_WAIT;
            if (!ok) self.streams_.end(*s, true);
            if (self.version_ >= 2)
                ticket = self.writer_.control(Command::syn_ack, s->id, ok ? "" : "connection failed");
            else ticket = ok ? 0 : self.writer_.control(Command::fin, s->id);
            return NX_READY;
        }

        [[nodiscard]] auto read(this Session& self, std::uint64_t id, Bytes bytes, std::size_t& n) noexcept -> int {
            auto* s = self.streams_.get(id);
            return s ? s->read(bytes, self.streams_.total, n) : -1;
        }

        [[nodiscard]] auto attach(this Session& self, std::uint64_t id, nx_multiplex_reader* reader) noexcept -> int {
            auto* s = self.streams_.get(id);
            if (!s || (reader && (s->reader || !reader->data || reader->filled > reader->capacity))) return -1;
            s->reader = reader;
            return NX_READY;
        }

        [[nodiscard]] auto write(this Session& self, std::uint64_t id, Input bytes, std::size_t& used,
                                 std::uint64_t& ticket) -> int {
            auto* s = self.streams_.get(id);
            if (!s || s->ended || bytes.empty()) return -1;
            if (self.writer_.busy()) return NX_WAIT;
            ticket = self.writer_.write(s->id, bytes, used);
            return ticket ? NX_READY : self.fail();
        }

        [[nodiscard]] auto finish(this Session& self, std::uint64_t id, std::uint64_t& ticket) -> int {
            auto* s = self.streams_.get(id);
            if (!s) return -1;
            if (!s->ended) {
                self.streams_.end(*s, false);
                ticket = self.writer_.control(Command::fin, s->id);
            } else ticket = 0;
            return NX_READY;
        }

        auto cancel(this Session& self, std::uint64_t id) -> void {
            auto* s = self.streams_.get(id);
            if (s && !s->ended) {
                self.streams_.end(*s, true);
                if (!self.failed_) self.writer_.control(Command::fin, s->id);
            }
        }
        auto release(this Session& self, std::uint64_t id) noexcept -> void { self.streams_.release(id); }
        auto closed(this Session const& self, std::uint64_t id) noexcept -> bool {
            auto* s = self.streams_.get(id);
            return !s || s->ended;
        }
    };
}
