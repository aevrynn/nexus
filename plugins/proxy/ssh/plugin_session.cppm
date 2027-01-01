module;
#include <nexus/protocol_multiplex.h>
#include <nexus/protocol_keyed.h>
export module plugin.ssh.session;
import std;
import plugin.ssh.keys;
import plugin.ssh.wire;
import plugin.ssh.cipher;
import plugin.ssh.kex;
import plugin.ssh.channels;

export namespace ssh {
    struct Configuration {
        nx_host_v1 const& host;
        nx_openssh_chacha20_poly1305_v1 const* const chacha;
        std::string_view ciphers;
        ClientAuth auth;
        explicit Configuration(nx_host_v1 const& services)
            : host(services), chacha(nx_key_openssh_chacha20_poly1305(services.keys)),
              ciphers(chacha ? default_ciphers : aes_ciphers) {}
    };

    struct Worker {
        Configuration const& config;
        PacketPadding padding;
        explicit Worker(Configuration const& c) noexcept : config(c), padding(*c.host.keys, c.chacha) {}
    };

    class Session {
        enum class Phase { banner, offer, reply, keys, service, key_login, password_login, active };
        enum class Pending { none, banner, offer, ephemeral, new_keys, service, key_login, password_login };

        Configuration const& config_;
        Channels channels_;
        PacketCipher tx_, rx_;
        std::optional<KeyExchange> exchange_;
        Fingerprint session_id_{};
        std::string client_, server_;
        Buffer partial_, wire_;
        std::size_t partial_size_ = 0;
        std::size_t banner_lines_ = 0;
        std::uint64_t committed_ = 0, write_deadline_ = never;
        std::uint64_t next_keepalive_ = never, next_rekey_ = never, rekey_deadline_ = never;
        Phase phase_ = Phase::banner;
        Pending pending_ = Pending::banner;
        bool strict_ = false, authenticated_ = false, rekey_requested_ = false, failed_ = false;

        [[nodiscard]] auto clock(this Session const& self) -> std::uint64_t {
            return self.config_.host.monotonic_ms();
        }

        [[nodiscard]] auto send_handshake(this Session& self) -> bool {
            auto const& auth = self.config_.auth;
            switch (std::exchange(self.pending_, Pending::none)) {
            case Pending::none:
                return true;
            case Pending::banner:
                self.wire_.assign_range(bytes_of(self.client_));
                self.wire_.append_range(bytes_of("\r\n"));
                return true;
            case Pending::offer: {
                auto offer = self.exchange_->offer(self.config_.ciphers, !self.authenticated_);
                if (self.phase_ == Phase::reply) self.pending_ = Pending::ephemeral;
                return offer && self.tx_.seal(self.wire_, *offer);
            }
            case Pending::ephemeral: {
                auto packet = self.exchange_->ephemeral();
                return packet && self.tx_.seal(self.wire_, *packet);
            }
            case Pending::new_keys: {
                constexpr std::array<Byte, 1> next{std::to_underlying(Message::new_keys)};
                return self.tx_.seal(self.wire_, next) && self.exchange_->install_tx(self.tx_, self.strict_);
            }
            case Pending::service: {
                Writer request(17);
                request.message(Message::service_request).string("ssh-userauth");
                return self.tx_.seal(self.wire_, request.buf);
            }
            case Pending::key_login: {
                auto request = publickey_auth(self.session_id_, auth.user, *auth.private_key);
                return request && self.tx_.seal(self.wire_, *request);
            }
            case Pending::password_login: {
                auto request = auth_prefix(auth.user, {}, {}, auth.password.size());
                if (!request) return false;
                request->string(auth.password);
                Wipe wipe{request->buf};
                return self.tx_.seal(self.wire_, request->buf);
            }
            }
            std::unreachable();
        }

        [[nodiscard]] auto accept_offer(this Session& self, Bytes packet) -> bool {
            bool peer_first = self.phase_ == Phase::active;
            if (peer_first) {
                self.exchange_.emplace(*self.config_.host.keys);
                self.rekey_deadline_ = after(self.clock(), 30000);
            }
            if (!self.exchange_->negotiate(self.config_.ciphers, packet)) return false;
            if (!self.authenticated_) self.strict_ = self.exchange_->strict();
            self.pending_ = peer_first ? Pending::offer : Pending::ephemeral;
            self.phase_ = Phase::reply;
            return true;
        }

        [[nodiscard]] auto login(this Session& self, Message type, Reader body) -> bool {
            if (type == Message::ignore || type == Message::debug || type == Message::extensions ||
                (type == Message::auth_banner && self.phase_ != Phase::service)) return true;
            auto const& auth = self.config_.auth;
            if (self.phase_ == Phase::service) {
                if (type != Message::service_accept || body.text() != "ssh-userauth" || !body.empty()) return false;
                if (auth.private_key) {
                    self.phase_ = Phase::key_login;
                    self.pending_ = Pending::key_login;
                    return true;
                }
            } else if (type == Message::auth_success && body.empty()) {
                self.phase_ = Phase::active;
                self.authenticated_ = true;
                auto keepalive = auth.keepalive_interval_ms;
                if (keepalive) self.next_keepalive_ = after(self.clock(), keepalive);
                return true;
            } else if (type != Message::auth_failure || self.phase_ != Phase::key_login || auth.password.empty()) {
                return false;
            }
            self.phase_ = Phase::password_login;
            self.pending_ = Pending::password_login;
            return true;
        }

        [[nodiscard]] auto packet(this Session& self, Bytes packet) -> bool {
            auto type = static_cast<Message>(packet.front());
            auto body = packet.subspan(1);
            if (self.phase_ == Phase::active || self.phase_ == Phase::offer) {
                if (type == Message::kexinit) return self.accept_offer(packet);
                return self.authenticated_ && self.channels_.receive(type, Reader{body});
            }
            if (self.phase_ == Phase::reply || self.phase_ == Phase::keys) {
                if ((!self.strict_ || self.authenticated_) &&
                    (type == Message::ignore || type == Message::unimplemented || type == Message::debug)) return true;
                if (self.phase_ == Phase::reply) {
                    if (self.exchange_->guessed(packet.front())) return true;
                    if (type != Message::ecdh_reply ||
                        !self.exchange_->accept(body, self.client_, self.server_, self.config_.auth.host_key_sha256,
                                                self.session_id_, !self.authenticated_)) return false;
                    self.pending_ = Pending::new_keys;
                    self.phase_ = Phase::keys;
                    return true;
                }
                if (type != Message::new_keys || !body.empty() ||
                    !self.exchange_->install_rx(self.rx_, self.strict_)) return false;
                self.exchange_.reset();
                self.next_rekey_ = after(self.clock(), 3600000);
                self.rekey_deadline_ = never;
                self.phase_ = self.authenticated_ ? Phase::active : Phase::service;
                if (!self.authenticated_) self.pending_ = Pending::service;
                return true;
            }
            return self.login(type, Reader{body});
        }

        [[nodiscard]] auto banner(this Session& self, std::span<Byte>& input) -> bool {
            auto end = std::ranges::find(input, Byte{'\n'});
            auto length = static_cast<std::size_t>(end - input.begin());
            if (self.server_.size() + length > 255) return false;
            self.server_.append(reinterpret_cast<char const*>(input.data()), length);
            bool complete = length < input.size();
            input = input.subspan(length + complete);
            if (!complete) return true;
            if (self.server_.ends_with('\r')) self.server_.pop_back();
            if (self.server_.starts_with("SSH-2.0-") || self.server_.starts_with("SSH-1.99-")) {
                self.phase_ = Phase::offer;
                self.pending_ = Pending::offer;
                self.exchange_.emplace(*self.config_.host.keys);
                return true;
            }
            if (self.server_.starts_with("SSH-") || ++self.banner_lines_ == 64) return false;
            self.server_.clear();
            return true;
        }

        // Assemble only split records. A complete packet is decrypted in the
        // host's exclusively writable prefix and delivered before returning.
        [[nodiscard]] auto receive(this Session& self, std::span<Byte>& input) -> bool {
            auto& partial = self.partial_;
            auto append = [&](std::size_t count) {
                count = std::min(count, input.size());
                partial.append_range(input.first(count));
                input = input.subspan(count);
            };
            if (partial.empty()) {
                std::size_t size;
                auto packet = self.rx_.open_prefix(input, size);
                if (!packet) return false;
                if (!packet->empty()) {
                    input = input.subspan(size);
                    return self.packet(*packet);
                }
                self.partial_size_ = size;
                partial.reserve(size);
                append(input.size());
                return true;
            }
            // Complete the split header, then the split body. Cache each
            // request until satisfied. A complete packet rechecks its header
            // against the authenticated bytes before advancing the sequence.
            for (;;) {
                append(self.partial_size_ - partial.size());
                if (partial.size() < self.partial_size_) return true;
                std::size_t size;
                auto packet = self.rx_.open_prefix(partial, size);
                if (!packet) return false;
                if (!packet->empty()) {
                    if (size != partial.size() || !self.packet(*packet)) return false;
                    self.partial_size_ = 0;
                    if (partial.capacity() > 65536) Buffer{}.swap(partial);
                    else partial.clear();
                    return true;
                }
                self.partial_size_ = size;
                partial.reserve(size);
                if (input.empty()) return true;
            }
        }

        [[nodiscard]] auto ready_to_write(this Session& self, std::size_t size) noexcept -> bool {
            if (!self.wire_.empty() || self.phase_ != Phase::active) return false;
            if (self.tx_.needs_rekey(size)) self.rekey_requested_ = true;
            return !self.rekey_requested_;
        }

        [[nodiscard]] auto control(this Session& self, std::uint64_t now, std::uint64_t& wake) -> bool {
            if (!self.authenticated_) return true;
            bool active = self.phase_ == Phase::active;
            if (active) {
                auto due = self.tx_.used() || self.rx_.used() ? self.next_rekey_ : never;
                if (self.rekey_requested_ || self.rx_.needs_rekey() || self.tx_.needs_rekey() || now >= due) {
                    if (self.wire_.empty()) {
                        self.exchange_.emplace(*self.config_.host.keys);
                        self.rekey_requested_ = false;
                        self.rekey_deadline_ = after(now, 30000);
                        self.pending_ = Pending::offer;
                        self.phase_ = Phase::offer;
                        if (!self.send_handshake()) return false;
                        active = false;
                    }
                } else if (self.wire_.empty()) wake = std::min(due, self.next_keepalive_);
            }
            if (!active) {
                if (now >= self.rekey_deadline_) return false;
                wake = self.rekey_deadline_;
            }
            Control frame;
            auto writable = active && self.wire_.empty();
            if (!self.channels_.control(now, writable, wake, frame)) return false;
            if (writable && !frame.length && now >= self.next_keepalive_) {
                frame.emit(Message::global_request);
                self.next_keepalive_ = after(now, self.config_.auth.keepalive_interval_ms);
                self.write_deadline_ = after(now, 10000);
            } else if (frame.length) {
                self.write_deadline_ = after(now, 5000);
            }
            if (frame.length) {
                if (!self.tx_.seal(self.wire_, frame.bytes())) return false;
                wake = self.write_deadline_;
            }
            if (now >= self.write_deadline_) return false;
            wake = std::min(wake, self.write_deadline_);
            return true;
        }

    public:
        explicit Session(Worker& worker)
            : config_(worker.config), tx_(worker.padding), rx_(worker.padding),
              client_(config_.auth.client_version.empty() ? client_banner(*config_.host.keys) : config_.auth.client_version) {}

        [[nodiscard]] auto fail(this Session& self) noexcept -> int {
            self.failed_ = true;
            return -1;
        }

        [[nodiscard]] auto poll(this Session& self, std::uint64_t now, nx_multiplex_state& out) -> int {
            if (self.failed_ || (self.pending_ != Pending::none && self.wire_.empty() && !self.send_handshake()))
                return -1;
            auto wake = never;
            if (!self.control(now, wake)) return -1;
            std::uint32_t flags = self.authenticated_ ? NX_MULTIPLEX_READY : 0;
            if (self.authenticated_ && self.channels_.available()) flags |= NX_MULTIPLEX_AVAILABLE;
            if (!self.partial_.empty() || self.channels_.receiving()) flags |= NX_MULTIPLEX_RECEIVING;
            out = {self.wire_.data(), self.wire_.size(), self.committed_, wake, NX_MULTIPLEX_NO_USER, flags};
            return NX_READY;
        }

        [[nodiscard]] auto feed(this Session& self, std::span<Byte> input, std::size_t& used) -> int {
            auto total = input.size();
            while (!input.empty()) {
                if (self.pending_ != Pending::none ||
                    (!self.wire_.empty() && self.phase_ != Phase::active && self.phase_ != Phase::offer)) break;
                if (!(self.phase_ == Phase::banner ? self.banner(input) : self.receive(input))) return -1;
            }
            used = total - input.size();
            return input.empty() ? NX_READY : used ? NX_MORE : NX_WAIT;
        }

        [[nodiscard]] auto commit(this Session& self) noexcept -> int {
            if (self.wire_.empty()) return -1;
            self.wire_.clear();
            self.write_deadline_ = never;
            ++self.committed_;
            return NX_READY;
        }

        [[nodiscard]] auto open(this Session& self, nx_destination const& destination, std::uint64_t deadline,
                                std::uint64_t& handle, std::uint64_t& ticket) -> int;
        [[nodiscard]] auto write(this Session& self, std::uint64_t handle, Bytes data, std::size_t& used,
                                 std::uint64_t& ticket) -> int;
        [[nodiscard]] auto finish(this Session& self, std::uint64_t handle, std::uint64_t& ticket) -> int;

        [[nodiscard]] auto read(this Session& self, std::uint64_t handle, std::span<Byte> data,
                                std::size_t& written) noexcept -> int {
            return self.channels_.read(handle, data, written);
        }

        auto release(this Session& self, std::uint64_t handle) -> void {
            self.channels_.release(handle, self.config_.host.monotonic_ms);
        }

        [[nodiscard]] auto closed(this Session const& self, std::uint64_t handle) noexcept -> bool {
            auto* channel = self.channels_.find(handle);
            return !channel || (!channel->opening && (!channel->confirmed || channel->remote_close));
        }

        [[nodiscard]] auto attach(this Session& self, std::uint64_t handle, nx_multiplex_reader* reader) -> int {
            auto* channel = self.channels_.find(handle);
            if (!channel) return reader ? -1 : NX_READY;
            channel->reader = reader;
            return NX_READY;
        }
    };
}
