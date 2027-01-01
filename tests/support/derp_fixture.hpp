#pragma once

namespace derp_fixture {
    namespace wire = tailscale::derp;
    using Private = tailscale::crypto::X25519Private;
    using Bytes = std::span<std::uint8_t const>;
    using Buffer = std::vector<std::uint8_t>;
    using Session = std::unique_ptr<void, decltype(nx_service_listener_v1::close)>;

    struct Message {
        std::uint64_t id;
        bool finish;
        Buffer data;

        [[nodiscard]] auto frame(this Message const& self) noexcept -> wire::Frame {
            auto header = wire::parse_header(self.data);
            require(header && self.data.size() == header->length + 5);
            return {header->type, Bytes(self.data).subspan(5)};
        }
    };

    auto make_key() -> Private {
        auto key = Private::generate(*relay::plugin::key_services());
        require(key);
        return std::move(*key);
    }

    auto public_key(Private const& secret) -> wire::Key {
        auto key = secret.public_key();
        require(key);
        return *key;
    }

    auto hex(wire::Key const& key) -> std::string {
        std::string result;
        for (auto byte : key) result += std::format("{:02x}", byte);
        return result;
    }

    auto make_login(Private const& key, wire::Key const& server, std::string_view message = R"({"version":2})")
        -> Buffer {
        auto shared = nexus::box::SharedKey::derive(key.services(), key.view(), server);
        require(shared);
        wire::Nonce nonce;
        require(tailscale::crypto::random_bytes(key.services(), nonce));
        Buffer sealed(message.size() + nexus::box::tag_size);
        auto count = shared->seal_to(sealed, nonce,
            {reinterpret_cast<std::uint8_t const*>(message.data()), message.size()});
        require(count && *count == sealed.size());
        auto encoded = wire::encode_client_info(public_key(key), nonce, sealed);
        require(encoded);
        return std::move(*encoded);
    }

    // Exercise the same role as a dynamically loaded service. All callback
    // arguments are borrowed. Keep only the write segments we actually accept.
    struct Service {
        relay::plugin::Handle owner;
        nx_service_listener_v1 const* api{};
        std::vector<Message> messages;
        nx_service_plan plan{};
        nx_service_request request{};
        nx_service_channel_v1 channel{NX_SERVICE_CHANNEL_ABI, sizeof(nx_service_channel_v1),
            this, send, nullptr, cli::service_listener::json_fields};
        wire::Key server{};
        std::optional<wire::Key> known;
        std::size_t consumed{};
        bool full{};

        static auto send(void* context, std::uint64_t id, std::uint8_t const* header, std::size_t n,
                         std::uint8_t const* data, std::size_t length, int finish) -> int {
            auto& self = *static_cast<Service*>(context);
            if (self.full) return 0;
            auto& entry = self.messages.emplace_back(Message{id, finish != 0, {}});
            if (n) entry.data.insert(entry.data.end(), header, header + n);
            if (length) entry.data.insert(entry.data.end(), data, data + length);
            return 1;
        }

        static auto options(std::string_view settings) -> config::PluginSpec {
            auto parsed = config::PluginSpec::parse_options(std::format("derp-server {}\n", settings));
            require(parsed);
            return {.library = "builtin:derp", .structured_options = std::move(*parsed)};
        }

        static auto known_peer(void* context, nx_option_text endpoint, std::uint8_t const* key, std::size_t n) -> int {
            auto& self = *static_cast<Service*>(context);
            return std::string_view(endpoint.data, endpoint.size) == "mesh" && self.known &&
                   std::ranges::equal(Bytes{key, n}, *self.known);
        }

        explicit Service(std::string_view settings) {
            auto prepared = relay::plugin::load_service(options(settings));
            if (!prepared) std::cerr << "DERP service preparation failed: " << prepared.error() << '\n';
            require(prepared);
            owner = std::move(*prepared);
            auto const* service = owner->api->service;
            api = nx_service_listener(service);
            require(nx_service_listener_valid(api));
            require(api->size >= offsetof(nx_service_listener_v1, snapshot) + sizeof(api->snapshot) && api->snapshot);
            require(api->plan(owner->configuration, &plan) == NX_READY);
            if (plan.flags & NX_SERVICE_PEER_DIRECTORY) channel.known_peer = known_peer;
            require(service->start(owner->configuration, this, [](void*, std::uint32_t, std::uint32_t, std::uint64_t) {}) == NX_READY);
            nx_service_identity identity{};
            require(api->attach(owner->configuration, &channel, {}, &identity) == NX_READY);
            require(identity.public_key && identity.key_size == server.size());
            std::copy_n(identity.public_key, server.size(), server.begin());
            api->attached(owner->configuration);
        }

        Service(Service const&) = delete;
        auto operator=(Service const&) -> Service& = delete;
        ~Service() { owner->api->service->stop(owner->configuration); }

        [[nodiscard]] auto open(this Service& self, std::uint64_t id) -> Session {
            self.messages.clear();
            Session result{self.api->open(self.owner->configuration, id), self.api->close};
            require(result && self.messages.size() == 1 && self.messages[0].id == id);
            auto key = wire::parse_server_key(self.messages[0].frame());
            require(key && *key == self.server);
            self.messages.clear();
            return result;
        }

        [[nodiscard]] auto step(this Service& self, Session const& session, Bytes data,
                                nx_http_message const* response = nullptr) -> int {
            self.messages.clear();
            self.request = {};
            self.consumed = 0;
            auto status = self.api->step(session.get(), data.data(), data.size(), &self.consumed, response, &self.request);
            require(self.consumed <= data.size() && (status != NX_READY || self.consumed == data.size()));
            return status;
        }

        auto login(this Service& self, Session const& session, Private const& key) -> void {
            auto hello = make_login(key, self.server, R"({"version":2,"CanAckPings":true})");
            for (std::size_t i = 0; i < hello.size(); ++i) {
                require(self.step(session, Bytes(hello).subspan(i, 1)) == NX_READY);
                if (i + 1 != hello.size()) require(self.messages.empty());
            }
            require(!self.messages.empty());
            auto envelope = wire::parse_server_info(self.messages.back().frame());
            auto shared = nexus::box::SharedKey::derive(key.services(), key.view(), self.server);
            require(envelope && shared);
            std::array<std::uint8_t, 64> reply;
            auto count = shared->open_to(reply, envelope->nonce, envelope->ciphertext);
            require(count && std::string_view(reinterpret_cast<char const*>(reply.data()), *count) == R"({"version":2})");
        }

        [[nodiscard]] auto stats(this Service const& self) noexcept -> nx_service_metrics {
            nx_service_metrics out{};
            self.api->snapshot(self.owner->configuration, &out);
            return out;
        }

        auto tick(this Service& self, std::uint64_t now) -> void {
            self.messages.clear();
            self.api->timer(self.owner->configuration, now);
        }
    };

    auto authorization() -> void {
        auto allowed = make_key(), denied = make_key();
        Service relay("max-peers=8 keepalive-timeout-ms=5000 { verify-client-key \"nodekey:" +
                      hex(public_key(allowed)) + "\"; }");
        auto b = relay.open(1);
        require(relay.step(b, make_login(denied, relay.server)) < 0);
        b.reset();
        auto forged = make_login(allowed, relay.server);
        forged.back() ^= 1;
        b = relay.open(2);
        require(relay.step(b, forged) < 0 && !relay.stats().active_peers);
        b.reset();
        for (auto malformed : {R"({"version":1})", R"({"version":"2"})", R"({"version":2,"version":2})",
                               R"({"version":2,"other":[1,,2]})", R"({"version":2}extra)"}) {
            auto session = relay.open(2);
            require(relay.step(session, make_login(allowed, relay.server, malformed)) < 0);
            require(relay.messages.empty() && !relay.stats().active_peers);
        }
        auto a = relay.open(3);
        relay.login(a, allowed);
        auto now = ::relay::plugin::key_services()->host->monotonic_ms();
        relay.tick(now);
        require(relay.messages.size() == 1 && !relay.messages[0].finish);
        require(relay.messages[0].frame().type == wire::Type::keep_alive);
        relay.tick(now + 5000);
        require(relay.messages.size() == 1 && relay.messages[0].finish && relay.messages[0].data.empty());
    }

    auto verify_remote() -> void {
        Service relay(R"({ verify-client-url "https://first.example/test"; verify-client-url "https://second.example/test"; })");
        auto a = relay.open(7);
        auto peer = make_key();
        std::array<std::uint8_t, 8> token{8, 7, 6, 5, 4, 3, 2, 1};
        auto ping = wire::encode_ping(wire::Type::ping, token);
        require(ping);
        auto arrival = make_login(peer, relay.server);
        auto boundary = arrival.size();
        arrival.append_range(*ping);
        require(relay.step(a, arrival) == NX_WAIT && relay.consumed == boundary && relay.messages.empty());
        auto const& request = relay.request;
        auto body = std::string_view(request.body.data, request.body.size);
        require(request.destination == 0 && body.contains("nodekey:" + hex(public_key(peer))));
        require(!relay.stats().active_peers);
        nx_http_message rejected{.status = 403};
        require(relay.step(a, {}, &rejected) == NX_WAIT && relay.request.destination == 1);
        constexpr std::string_view accepted = R"({"allow":true,"other":{"a":1}})";
        nx_http_message success{.body = {accepted.data(), accepted.size()}, .status = 200};
        require(relay.step(a, {}, &success) == NX_READY && relay.stats().active_peers == 1);
        require(relay.messages.size() == 1 && relay.messages[0].frame().type == wire::Type::server_info);
        require(relay.step(a, Bytes(arrival).subspan(boundary)) == NX_READY && relay.messages.size() == 1);
        require(wire::parse_ping(relay.messages[0].frame(), wire::Type::pong) == token);

        auto b = relay.open(8);
        require(relay.step(b, make_login(make_key(), relay.server)) == NX_WAIT);
        constexpr std::string_view conflict = R"({"allow":true,"Allow":false})";
        success.body = {conflict.data(), conflict.size()};
        require(relay.step(b, {}, &success) == NX_WAIT);
        require(relay.step(b, {}, &success) < 0 && relay.stats().active_peers == 1);
    }

    auto verify_directory() -> void {
        Service relay(R"({ verify-client-endpoint "mesh"; })");
        require(relay.plan.flags & NX_SERVICE_PEER_DIRECTORY);
        auto peer = make_key();
        relay.known = public_key(peer);
        auto a = relay.open(1);
        relay.login(a, peer);
        require(relay.stats().active_peers == 1);
        relay.known.reset();
        auto denied = relay.open(2);
        require(relay.step(denied, make_login(peer, relay.server)) < 0);
        require(relay.messages.empty() && relay.stats().active_peers == 1);
        a.reset();
        require(!relay.stats().active_peers);
    }
}
