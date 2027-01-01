#pragma once
#include "../../include/nexus/protocol_keyed.h"
#include "ssh_key_fixture.hpp"

namespace ssh_rekey_test {
    using ssh::Byte;
    using ssh::Buffer;
    using ssh::Bytes;
    using ssh::Message;
    using ssh::Reader;
    using ssh::Writer;

    inline auto require(bool ok, std::string_view message) -> void {
        if (!ok) throw std::runtime_error(std::string(message));
    }

    inline constexpr std::string_view chacha = "chacha20-poly1305@openssh.com";
    inline constexpr std::string_view aes128 = "aes128-gcm@openssh.com";
    inline constexpr std::string_view aes256 = "aes256-gcm@openssh.com";

    // Drive the same callbacks as a multiplexer worker. This host owns a
    // deterministic monotonic clock and deliberately fragments each input.
    class MockSshServer {
        static inline std::uint64_t now_ = 100;
        static constexpr std::string_view banner = "SSH-2.0-MockSSH_1.0";

        using Object = std::unique_ptr<void, void (*)(void*)>;
        nx_host_v1 services_ = *relay::plugin::host_services();
        ssh::PrivateKey key_ = ssh_test::key_from_vector(1);
        nx_multiplex_v1 const* api_{};
        Object configuration_{nullptr, nullptr}, worker_{nullptr, nullptr}, session_{nullptr, nullptr};
        ssh::PacketPadding padding_{*services_.keys, nx_key_openssh_chacha20_poly1305(services_.keys)};
        ssh::PacketCipher tx_{padding_}, rx_{padding_};
        ssh::Fingerprint session_id_{};
        std::string client_banner_;
        std::uint64_t committed_ = 0;

        [[nodiscard]] auto wire(this MockSshServer& self) -> Buffer {
            auto view = self.poll();
            require(view.length && view.wire && view.committed == self.committed_, "pending client frame");
            Buffer bytes(view.wire, view.wire + view.length);
            auto again = self.poll();
            require(again.wire == view.wire && again.length == bytes.size() &&
                    std::ranges::equal(bytes, Bytes(again.wire, again.length)), "poll must retain uncommitted frame");
            require(self.api_->commit(self.session_.get()) == NX_READY, "commit client frame");
            ++self.committed_;
            return bytes;
        }

        [[nodiscard]] auto feed(this MockSshServer& self, Buffer bytes) -> bool {
            for (std::size_t offset = 0; offset < bytes.size();) {
                auto n = std::min<std::size_t>(offset < 4 ? 1 : 4093, bytes.size() - offset);
                std::size_t used = 0;
                auto rc = self.api_->feed(self.session_.get(), bytes.data() + offset, n, &used);
                if (rc < 0) return false;
                require(rc == NX_READY && used == n, "consume a complete or split input");
                offset += used;
            }
            return true;
        }

        [[nodiscard]] auto send_packet(this MockSshServer& self, Bytes packet) -> bool {
            Buffer wire;
            require(self.tx_.seal(wire, packet), "seal server packet");
            return self.feed(std::move(wire));
        }

    public:
        explicit MockSshServer(std::uint32_t keepalive_ms = 0) {
            now_ = 100;
            services_.monotonic_ms = []() noexcept { return now_; };
            auto protocol = relay::module_descriptor("ssh", NX_OUTBOUND);
            require(protocol.has_value(), "SSH module descriptor");
            api_ = nx_protocol_multiplex(*protocol);
            require(nx_multiplex_valid(api_, NX_OUTBOUND), "SSH multiplexer table");
            auto pin = "SHA256:" + encoding::encode_base64(ssh_test::sha256(key_.pub_blob), false, false);
            auto name = [](std::string_view s) -> nx_option_text { return {s.data(), s.size()}; };
            auto value = [&](std::string_view s, std::size_t file = NX_OPTION_NO_FILE) {
                return nx_option_value{.kind = NX_OPTION_STRING, .file = file, .text = name(s)};
            };
            std::array args{value("tester"), value("/test/password", 0), value(pin),
                nx_option_value{.kind = NX_OPTION_UINT, .file = NX_OPTION_NO_FILE, .u64 = keepalive_ms}};
            auto field = [&](std::string_view key, std::size_t index) {
                return nx_option_node{.name = name(key), .arguments = &args[index], .argument_count = 1};
            };
            std::array nodes{field("user", 0), field("password-file", 1),
                             field("host-key-sha256", 2), field("keepalive-interval-ms", 3)};
            nx_passwords_v1 passwords{NX_PASSWORDS_ABI, sizeof(nx_passwords_v1), this, 1,
                [](void const*, std::size_t, std::uint32_t, Byte*, std::size_t) { return -1; }};
            nx_options_v1 options{.version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1),
                .nodes = nodes.data(), .count = nodes.size(), .passwords = &passwords,
                .read_file = [](void*, std::size_t index, nx_option_text* out) {
                    if (index) return -1;
                    *out = {"secret\r\n", 8};
                    return 0;
                }};
            nx_multiplex_policy limits{};
            configuration_ = Object(api_->prepare(&services_, NX_OUTBOUND, &options, &limits), (*protocol)->release);
            require(configuration_ && nx_multiplex_policy_valid(&limits) &&
                    limits.max_streams == ssh::max_channels, "SSH prepare and pool policy");
            worker_ = Object(api_->worker(configuration_.get()), api_->destroy_worker);
            require(bool(worker_), "SSH worker");
            session_ = Object(api_->create(worker_.get()), api_->destroy);
            require(bool(session_), "SSH session");
        }

        auto poll(this MockSshServer& self) -> nx_multiplex_state {
            nx_multiplex_state view{};
            require(self.api_->poll(self.session_.get(), now_, &view) == NX_READY &&
                    view.committed == self.committed_ && view.wake_ms > now_, "poll state and future timer");
            return view;
        }
        auto timeout(this MockSshServer& self) -> bool {
            auto state = self.poll();
            require(state.wake_ms != UINT64_MAX, "rekey deadline armed");
            now_ = state.wake_ms;
            return self.api_->poll(self.session_.get(), now_, &state) < 0;
        }
        auto tick(this MockSshServer& self) -> void {
            auto state = self.poll();
            require(state.wake_ms != UINT64_MAX, "timer armed");
            now_ = state.wake_ms;
        }
        auto send(this MockSshServer& self, Writer const& message) -> void {
            require(self.send_packet(message.buf), "accept server packet");
        }

        [[nodiscard]] auto receive(this MockSshServer& self, Message type) -> Buffer {
            auto wire = self.wire();
            require(wire.size() >= 4, "server received a full SSH header");
            std::size_t length{};
            auto prefix = self.rx_.open_prefix(std::span(wire).first<4>(), length);
            require(prefix && prefix->empty() && length == wire.size(), "server decodes exact SSH length");
            auto packet = self.rx_.open_prefix(wire, length);
            require(packet && length == wire.size() && !packet->empty() && packet->front() == std::to_underlying(type),
                    "server received the expected authenticated message");
            return Buffer(std::from_range, *packet);
        }

        // For a simultaneous rekey, send the peer offer while the local
        // KEXINIT is still outstanding and commit that write afterwards.
        [[nodiscard]] auto exchange(this MockSshServer& self, std::string_view cipher, bool initial = false,
                                    bool wrong_key = false, bool noise = false) -> bool {
            Writer server;
            std::array<Byte, 16> cookie;
            require(bool(crypto::random_bytes(cookie)), "server cookie");
            server.message(Message::kexinit).raw(cookie)
                .string(initial ? "curve25519-sha256,kex-strict-s-v00@openssh.com" : "curve25519-sha256")
                .string("ssh-ed25519").string(cipher).string(cipher)
                .string("hmac-sha2-256").string("hmac-sha2-256").string("none").string("none")
                .string("").string("").byte(0).u32(0);
            auto client = initial ? self.receive(Message::kexinit) : Buffer{};
            self.send(server);
            if (!initial) client = self.receive(Message::kexinit);
            Reader offer{Bytes(client).subspan(17)};
            auto kex = offer.text();
            require(kex && kex->starts_with("curve25519-sha256") &&
                    kex->contains("kex-strict-c-v00@openssh.com") == initial, "strict negotiation only on initial offer");
            auto init = self.receive(Message::ecdh_init);
            Reader request{Bytes(init).subspan(1)};
            auto qc = request.string();
            auto ephemeral = crypto::X25519Private::generate();
            require(qc && qc->size() == 32 && request.empty() && ephemeral.has_value(), "ECDH_INIT");
            auto qs = ephemeral->public_key();
            auto shared = ephemeral->agree(*qc);
            require(qs && shared, "server shared secret");
            auto other = ssh_test::key_from_vector(2);
            auto const& key = wrong_key ? other : self.key_;
            Writer transcript;
            transcript.string(self.client_banner_).string(banner).string(client).string(server.buf)
                      .string(key.pub_blob).string(*qc).string(*qs).mpint(shared->view());
            auto hash = ssh_test::sha256(transcript.buf);
            if (initial) self.session_id_ = hash;
            auto signature = key.sign(hash);
            require(signature.has_value(), "sign peer transcript");
            if (noise) {
                Writer ignore;
                self.send(ignore.message(Message::ignore).string("rekey-noise"));
            }
            Writer reply;
            reply.message(Message::ecdh_reply).string(key.pub_blob).string(*qs).string(*signature);
            if (!self.send_packet(reply.buf)) return false;
            if (wrong_key) return true;
            auto new_keys = self.receive(Message::new_keys);
            require(new_keys.size() == 1, "NEWKEYS");
            Writer confirm;
            self.send(confirm.message(Message::new_keys));
            auto selected = ssh::parse_cipher_kind(cipher);
            require(selected.has_value(), "server cipher");
            auto keys = [&](bool cs) {
                return ssh_test::direction(*selected, shared->view(), hash, self.session_id_, cs);
            };
            require(self.tx_.activate(keys(false), true) && self.rx_.activate(keys(true), true),
                    "install both directions");
            return true;
        }

        auto handshake(this MockSshServer& self) -> void {
            auto bytes = self.wire();
            self.client_banner_.assign(bytes.begin(), bytes.end());
            require(self.client_banner_.starts_with("SSH-2.0-") && self.client_banner_.ends_with("\r\n"),
                    "client banner");
            self.client_banner_.resize(self.client_banner_.size() - 2);
            auto greeting = std::string("pre-banner\r\n") + std::string(banner) + "\r\n";
            require(self.feed(Buffer(greeting.begin(), greeting.end())), "server banner");
            require(self.exchange(chacha, true), "initial exchange");
            auto service = self.receive(Message::service_request);
            Reader service_name{Bytes(service).subspan(1)};
            require(service_name.text() == "ssh-userauth", "SSH service");
            Writer accept;
            self.send(accept.message(Message::service_accept).string("ssh-userauth"));
            auto auth = self.receive(Message::auth);
            Reader request{Bytes(auth).subspan(1)};
            require(request.text() == "tester" && request.text() == "ssh-connection" &&
                    request.text() == "password" && request.byte() == 0 && request.text() == "secret" &&
                    request.empty(), "authenticate with CRLF-stripped password");
            Writer success;
            self.send(success.message(Message::auth_success));
            require((self.poll().flags & (NX_MULTIPLEX_READY | NX_MULTIPLEX_AVAILABLE)) ==
                    (NX_MULTIPLEX_READY | NX_MULTIPLEX_AVAILABLE), "publish authenticated SSH connection");
        }

        struct Channel { std::uint64_t handle; std::uint32_t id, peer; };
        [[nodiscard]] auto open(this MockSshServer& self, std::uint32_t peer = 7, std::uint32_t credit = ssh::window_size)
            -> Channel {
            nx_destination target{.network = NX_TCP, .family = 4, .length = 4, .host = {127,0,0,1}, .port = 443};
            std::uint64_t handle = 0, ticket = 0;
            auto open = [&] { return self.api_->open(self.session_.get(), &target, now_ + 5000, &handle, &ticket); };
            require(open() == NX_WAIT && handle && ticket == self.committed_ + 1, "reserve channel before confirmation");
            auto frame = self.receive(Message::open);
            Reader request{Bytes(frame).subspan(1)};
            require(request.text() == "direct-tcpip", "direct TCP channel");
            auto id = request.u32();
            require(id && request.u32() == ssh::window_size && request.u32() == ssh::max_chunk &&
                    request.text() == "127.0.0.1" && request.u32() == 443, "channel endpoint and window");
            require(open() == NX_WAIT && ticket == 0 && !self.poll().length, "retry does not duplicate OPEN");
            Writer ack;
            self.send(ack.message(Message::confirmed).u32(*id).u32(peer).u32(credit).u32(ssh::max_chunk));
            require(open() == NX_READY && handle, "confirmed channel");
            return {handle, *id, peer};
        }

        auto upload(this MockSshServer& self, Channel channel, std::string_view text, int expected = NX_READY) -> void {
            std::uint64_t ticket = 0;
            std::size_t used = 0;
            auto data = ssh::bytes_of(text);
            auto rc = self.api_->write(self.session_.get(), channel.handle, data.data(), data.size(), &used, &ticket);
            require(rc == expected, "upload result");
            if (rc != NX_READY) {
                require(!used && !ticket, "no prefix charged while paused");
                return;
            }
            require(used == text.size() && ticket == self.committed_ + 1, "upload ticket");
            auto message = self.receive(Message::data);
            Reader payload{Bytes(message).subspan(1)};
            require(payload.u32() == channel.peer && payload.text() == text && payload.empty(), "channel upload");
        }

        auto download(this MockSshServer& self, Channel channel, std::string_view text) -> void {
            Writer message;
            self.send(message.message(Message::data).u32(channel.id).string(text));
        }
        auto attach(this MockSshServer& self, Channel channel, nx_multiplex_reader* reader) -> void {
            require(self.api_->attach && self.api_->attach(self.session_.get(), channel.handle, reader) == NX_READY,
                    "update direct reader");
        }
        [[nodiscard]] auto read(this MockSshServer& self, Channel channel, std::size_t capacity = 4096) -> std::string {
            Buffer bytes(capacity);
            std::size_t count = 0;
            require(self.api_->read(self.session_.get(), channel.handle, bytes.data(), bytes.size(), &count) == NX_READY &&
                    count <= capacity, "read confirmed channel");
            return {reinterpret_cast<char const*>(bytes.data()), count};
        }
        auto finish(this MockSshServer& self, Channel channel) -> void {
            std::uint64_t ticket = 0;
            require(self.api_->finish(self.session_.get(), channel.handle, &ticket) == NX_READY &&
                    ticket == self.committed_ + 1, "channel half-close");
            auto eof = self.receive(Message::eof);
            Reader body{Bytes(eof).subspan(1)};
            require(body.u32() == channel.peer, "EOF peer ID");
        }
        auto cancel(this MockSshServer& self, Channel channel) -> void {
            self.api_->cancel(self.session_.get(), channel.handle);
            self.api_->release(self.session_.get(), channel.handle);
            require(self.api_->closed(self.session_.get(), channel.handle), "retired channel");
        }
    };
}
