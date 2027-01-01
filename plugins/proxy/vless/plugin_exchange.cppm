module;
#include <nexus/protocol_keyed.h>
export module plugin.vless.exchange;
import std;
import plugin.vless.wire;
import plugin.vless.encryption;
import plugin.vless.records;

export namespace nexus::vless::encryption {
    class Exchange {
        enum class Stage {
            start, writing, client_reply, server_start, server_key, server_pad_size, server_pad, done, failed
        };
        static constexpr std::size_t client_key = 1184 + 32, server_key = 1088 + 32;
        Config const& config_;
        Services const& api_;
        Records& records_;
        Secret<32> scalar_;
        Mlkem kem_;
        Cipher initial_;
        Ticket iv_{};
        std::vector<Byte> wire_, public_key_;
        std::vector<Fragment> fragments_;
        Stage stage_ = Stage::start, after_{};
        std::size_t cursor_{}, expected_{}, position_{}, awaiting_{};
        std::uint32_t delay_{};

        [[nodiscard]] auto key(this Exchange& self) noexcept -> Buffer { return self.records_.key.data; }
        [[nodiscard]] auto nfs(this Exchange& self) noexcept -> Buffer { return self.key().last(32); }
        [[nodiscard]] auto pfs(this Exchange& self) noexcept -> Buffer { return self.key().first(64); }

        auto read(this Exchange& self, Stage stage, std::size_t expected) -> void {
            self.stage_ = stage;
            self.expected_ = expected;
            self.wire_.clear();
        }

        auto write(this Exchange& self, Stage next) noexcept -> void {
            self.stage_ = Stage::writing;
            self.after_ = next;
            self.position_ = self.cursor_ = 0;
        }

        [[nodiscard]] auto pad(this Exchange& self, Cipher& cipher, std::size_t prefix) -> bool {
            auto count = self.config_.plan(prefix, self.fragments_);
            if (!count) return false;
            self.wire_.resize(prefix + *count);
            auto data = Buffer(self.wire_).subspan(prefix);
            auto body = data.subspan(18);
            std::array<Byte, 2> size;
            put(size, body.size());
            std::ranges::fill(body, Byte{});
            return cipher.seal(data.first(18), size) && cipher.seal(body, body.first(body.size() - 16));
        }

        [[nodiscard]] auto masks(this Exchange& self, Bytes send, Bytes receive) -> bool {
            if (self.config_.mode != Mode::random) return true;
            return self.records_.output.start(self.key(), send) &&
                   (receive.empty() || self.records_.input.start(self.key(), receive));
        }

        [[nodiscard]] auto client_start(this Exchange& self) -> bool {
            auto header = 16 + self.config_.bytes;
            auto ticket = self.config_.resume ? self.config_.tickets.acquire(self.pfs()) : std::optional<Ticket>{};
            std::size_t length = ticket ? 32 : client_key + 16;
            self.wire_.resize(header + 18 + length);
            if (!random(self.api_, self.iv_)) return false;
            std::ranges::copy(self.iv_, self.wire_.begin());
            auto relays = Buffer(self.wire_).subspan(16, self.config_.bytes);
            if (!exchange(self.config_, self.iv_, relays, self.nfs()) ||
                !self.initial_.reset(self.iv_, self.nfs(), self.records_.algorithm)) return false;
            auto body = Buffer(self.wire_).subspan(header);
            std::array<Byte, 2> size;
            put(size, length);
            if (!self.initial_.seal(body.first(18), size)) return false;
            auto ciphertext = body.subspan(18);
            if (ticket) {
                if (!self.initial_.seal(ciphertext, *ticket) ||
                    !self.records_.writer.reset(ciphertext, self.key(), self.records_.algorithm) ||
                    !self.masks(self.iv_, {})) return false;
                self.records_.resume();
                self.fragments_.push_back({self.wire_.size()});
                self.write(Stage::done);
                return true;
            }
            Secret<64> seed(self.api_);
            if (!random(self.api_, seed.data) || !random(self.api_, self.scalar_.data)) return false;
            self.kem_.reset(self.api_.mlkem768_private_from_seed(seed.data.data()));
            self.public_key_.resize(client_key);
            if (!self.kem_ || self.api_.mlkem768_public_key(self.kem_.get(), self.public_key_.data()) ||
                self.api_.x25519_public(self.scalar_.data.data(), self.public_key_.data() + 1184) ||
                !self.initial_.seal(ciphertext, self.public_key_) ||
                !self.pad(self.initial_, self.wire_.size())) return false;
            self.write(Stage::client_reply);
            return true;
        }

        [[nodiscard]] auto client_reply(this Exchange& self, Bytes wire) -> bool {
            std::array<Byte, server_key> server;
            auto& records = self.records_;
            if (!self.initial_.open(server, wire.first(server_key + 16), {}, true) ||
                self.api_.mlkem768_decapsulate(self.kem_.get(), server.data(), self.pfs().data()) ||
                self.api_.x25519(self.scalar_.data.data(), server.data() + 1088, self.pfs().data() + 32) ||
                !records.writer.reset(self.public_key_, self.key(), records.algorithm) ||
                !records.reader.reset(server, self.key(), records.algorithm)) return false;
            Ticket ticket;
            wire = wire.subspan(server_key + 16);
            std::array<Byte, 2> size;
            if (!records.reader.open(ticket, wire.first(32)) || !records.reader.open(size, wire.last(18))) return false;
            records.padding = word(size);
            if (records.padding && records.padding < 16) return false;
            if (!self.masks(self.iv_, ticket)) return false;
            if (self.config_.resume) self.config_.tickets.store(self.pfs(), ticket);
            self.stage_ = Stage::done;
            return true;
        }

        [[nodiscard]] auto server_start(this Exchange& self, Buffer wire) -> bool {
            std::ranges::copy(wire.first(16), self.iv_.begin());
            if (!exchange(self.config_, self.iv_, wire.subspan(16, self.config_.bytes), self.nfs())) return false;
            std::array<Byte, 2> size;
            auto& algo = self.records_.algorithm;
            if (!self.initial_.reset(self.iv_, self.nfs(), algo) || !self.initial_.open(size, wire.last(18))) {
                algo = NX_CHACHA20_POLY1305;
                if (!self.initial_.reset(self.iv_, self.nfs(), algo) || !self.initial_.open(size, wire.last(18)))
                    return false;
            }
            auto length = word(size);
            if (length == 32 ? !self.config_.resume : length < client_key + 16 || length > 4096) return false;
            self.read(Stage::server_key, length);
            return true;
        }

        [[nodiscard]] auto server_resume(this Exchange& self, Bytes encrypted) -> bool {
            Ticket ticket;
            if (!self.initial_.open(ticket, encrypted)) return false;
            auto status = self.config_.tickets.consume(ticket, self.nfs(), self.pfs());
            if (status == TicketStatus::replay) return false;
            if (status == TicketStatus::expired) {
                std::array<Byte, 2> sample;
                if (!random(self.api_, sample)) return false;
                self.wire_.resize(1279 + word(sample) % 1001);
                if (!random(self.api_, self.wire_)) return false;
                if (body_size(self.wire_)) self.wire_.front() ^= 1;
                self.fragments_.push_back({self.wire_.size()});
                self.write(Stage::failed);
                return true;
            }
            auto& records = self.records_;
            auto& prefix = records.prefix.emplace();
            if (!random(self.api_, prefix) || !records.writer.reset(prefix, self.key(), records.algorithm) ||
                !records.reader.reset(encrypted, self.key(), records.algorithm) ||
                !self.masks(prefix, self.iv_)) return false;
            self.stage_ = Stage::done;
            return true;
        }

        [[nodiscard]] auto server_key_exchange(this Exchange& self, Buffer wire) -> bool {
            if (wire.size() == 32) return self.server_resume(wire);
            auto client = wire.first(wire.size() - 16);
            if (!self.initial_.open(client, wire)) return false;
            client = client.first(client_key);
            std::array<Byte, server_key> server;
            auto& records = self.records_;
            if (self.api_.mlkem768_encapsulate(client.data(), server.data(), self.pfs().data()) ||
                !ephemeral(self.api_, client.last(32), Buffer(server).last(32), self.pfs().last(32)) ||
                !records.writer.reset(server, self.key(), records.algorithm) ||
                !records.reader.reset(client, self.key(), records.algorithm)) return false;
            auto ticket = self.config_.tickets.issue(self.pfs(), self.config_.from, self.config_.to);
            if (!ticket || !self.masks(*ticket, self.iv_)) return false;
            self.wire_.resize(server_key + 16 + 32);
            auto response = Buffer(self.wire_);
            if (!self.initial_.seal(response.first(server_key + 16), server, {}, true) ||
                !records.writer.seal(response.last(32), *ticket) ||
                !self.pad(records.writer, self.wire_.size())) return false;
            self.write(Stage::server_pad_size);
            return true;
        }

        [[nodiscard]] auto process(this Exchange& self) -> bool {
            switch (self.stage_) {
                case Stage::client_reply: return self.client_reply(self.wire_);
                case Stage::server_start: return self.server_start(self.wire_);
                case Stage::server_key: return self.server_key_exchange(self.wire_);
                case Stage::server_pad_size: {
                    std::array<Byte, 2> size;
                    if (!self.initial_.open(size, self.wire_) || word(size) < 16) return false;
                    self.read(Stage::server_pad, word(size));
                    return true;
                }
                case Stage::server_pad:
                    if (!self.initial_.open(Buffer(self.wire_).first(self.wire_.size() - 16), self.wire_)) return false;
                    self.stage_ = Stage::done;
                    return true;
                default: return false;
            }
        }

    public:
        explicit Exchange(Records& records)
            : config_(records.config), api_(config_.services), records_(records), scalar_(api_),
              kem_(nullptr, api_.mlkem768_destroy), initial_(api_) {}

        // The host owns all waits and writes. Each staged fragment advances
        // once and the next step only occurs after the previous completion.
        [[nodiscard]] auto step(this Exchange& self, Buffer buffer, std::size_t received, std::size_t& count) -> int {
            if (received != self.awaiting_ || received > buffer.size()) return -1;
            if (received) {
                self.wire_.append_range(buffer.first(received));
                self.awaiting_ = 0;
                if (self.wire_.size() == self.expected_ && !self.process()) return -1;
            }
            if (self.stage_ == Stage::start) {
                if (self.config_.server) self.read(Stage::server_start, 16 + self.config_.bytes + 18);
                else if (!self.client_start()) return -1;
            }
            while (self.stage_ == Stage::writing) {
                if (self.delay_) {
                    count = std::exchange(self.delay_, 0);
                    return NX_WAIT;
                }
                if (self.cursor_ == self.fragments_.size()) {
                    if (self.after_ == Stage::client_reply) self.read(self.after_, server_key + 16 + 32 + 18);
                    else if (self.after_ == Stage::server_pad_size) self.read(self.after_, 18);
                    else self.stage_ = self.after_;
                    break;
                }
                auto& fragment = self.fragments_[self.cursor_];
                count = std::min(fragment.size, buffer.size());
                if (count) std::copy_n(self.wire_.data() + self.position_, count, buffer.data());
                self.position_ += count;
                fragment.size -= count;
                if (!fragment.size) {
                    self.delay_ = fragment.delay;
                    ++self.cursor_;
                }
                if (count) return NX_WRITE;
            }
            if (self.stage_ == Stage::failed) return -1;
            if (self.stage_ == Stage::done) { count = 0; return NX_READY; }
            count = std::min(buffer.size(), self.expected_ - self.wire_.size());
            self.awaiting_ = count;
            return NX_READ;
        }
    };
}
