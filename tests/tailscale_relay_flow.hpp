#pragma once

// Keep real peer installation and routing. Capture only the callback boundary
// so the test can feed deterministic relay bursts without a network or sleeps.
namespace {
    struct RelayProbe {
        static inline nx_wg_callbacks callbacks{};
        static inline nx_wg_handle peer{};
        static inline tailscale::Key remote{};
        static inline std::uint64_t received_at{};
        static inline unsigned received{};

        static auto port() -> tailscale::PortApi {
            auto api = mesh_fixture::port();
            api.create = [](nx_host_v1 const* host, std::uint8_t const* key, nx_wg_callbacks const* cb) {
                callbacks = *cb;
                return mesh_fixture::port().create(host, key, cb);
            };
            api.add_peer = [](nx_wg_port* owner, nx_wg_peer const* config) {
                remote = std::to_array(config->public_key);
                peer = mesh_fixture::port().add_peer(owner, config);
                return peer;
            };
            api.receive_relay = [](nx_wg_port*, std::uint8_t const* sender, std::uint8_t const* data,
                                   std::size_t n, std::uint64_t now) {
                require(std::ranges::equal(std::span(sender, 32), remote));
                require(n == 1 && data[0] == received && now == received_at);
                ++received;
                return 1;
            };
            return api;
        }

        static auto send(std::uint8_t sequence) -> int {
            std::array<std::uint8_t, 4> packet{sequence, 1, 2, 3};
            return callbacks.send_relay(callbacks.context, peer, packet.data(), packet.size());
        }
    };

    auto node_key(tailscale::Bytes key) -> std::string {
        constexpr std::string_view digits = "0123456789abcdef";
        std::string name = "nodekey:";
        name.reserve(name.size() + 2 * key.size());
        for (auto byte : key) {
            name.push_back(digits[byte >> 4]);
            name.push_back(digits[byte & 15]);
        }
        return name;
    }

    auto exercise_relay_flow() -> void {
        namespace ts = tailscale;
        auto& keys = mesh_fixture::keys();
        auto port = RelayProbe::port();
        ts::Services services{keys, port};
        ts::Config config(services, 0);
        ts::Key machine{3}, secret{17};
        require(config.identify({.device = {machine.data(), machine.size()}, .node = {secret.data(), secret.size()},
                                 .platform = ts::text("linux")}));
        auto& identity = *config.identity;
        auto remote = ts::crypto::X25519Private::generate(keys).value();
        auto peer = remote.public_key().value();
        mesh_fixture::Host host;
        host.mesh.signal = [](void* context, std::size_t slot) {
            if (slot == ts::relay_slot) ++static_cast<mesh_fixture::Host*>(context)->signals;
        };
        host.mesh.http = &cli::tailscale_endpoint::http_client::api;
        std::vector<std::uint8_t> storage(65536);
        auto candidate = std::make_unique<ts::control_messages::MapCandidate>();
        auto state = std::make_unique<ts::map_session::State>();
        auto scratch = std::make_unique<ts::snapshot::Scratch>();
        ts::map_session::Session session({identity.node, 1, 1}, storage, *candidate, *state, *scratch);
        auto device = std::make_unique<ts::Device>(services, host.ip, host.mesh, 1, config.device, secret);
        require(device->open());
        ts::Paths paths(config, *device, host.ip, host.mesh);
        auto publish = [&](std::string_view body) {
            auto revision = state->revision();
            std::vector<std::uint8_t> frame;
            for (unsigned shift : {0, 8, 16, 24}) frame.push_back(static_cast<std::uint8_t>(body.size() >> shift));
            frame.append_range(body);
            auto parsed = session.feed(frame);
            require(!parsed.error && parsed.consumed == frame.size());
            require(state->ready() && state->revision() > revision);
            require(paths.install(*state, revision));
        };
        publish(R"({
            "Node":{"ID":1,"Name":"client.tail.ts.net.","Key":")" + node_key(identity.node.view()) + R"(","HomeDERP":1,
                    "Addresses":["100.64.0.1/32"],"MachineAuthorized":true},
            "Peers":[{"ID":2,"Name":"remote.tail.ts.net.","Key":")" + node_key(peer) + R"(","HomeDERP":1,
                      "Addresses":["100.64.0.2/32"],"AllowedIPs":["100.64.0.2/32"],"MachineAuthorized":true}],
            "DERPMap":{"Regions":{"1":{"RegionID":1,"RegionCode":"local","Nodes":[
                {"RegionID":1,"Name":"1a","HostName":"relay.test","IPv4":"127.0.0.2"}
            ]}}},"PacketFilter":[]
        })");
        require(RelayProbe::peer.generation && RelayProbe::remote == peer);

        auto now = static_cast<std::uint64_t>(keys.monotonic_ns());
        nx_mesh_channel plan{};
        auto dial = [&] {
            plan = {.deadline_ns = ts::never};
            return paths.plan(ts::relay_slot, now, plan);
        };
        require(dial() == 1 && ts::view(plan.host) == "relay.test");
        nx_mesh_event failed{.slot = ts::relay_slot, .generation = plan.generation, .now_ns = now,
                             .kind = NX_MESH_RELEASED, .status = NX_TASK_FAILED};
        require(paths.event(failed) == NX_MESH_IDLE);
        require(dial() == 0 && plan.deadline_ns > now && plan.deadline_ns != ts::never);
        auto retry = plan.deadline_ns;
        publish(R"({"Domain":"tail.ts.net"})");
        require(dial() == 0 && plan.deadline_ns == retry);
        auto before = host.signals;
        publish(R"({"DERPMap":{"HomeParams":{"RegionScore":{"1":0.5}}}})");
        require(host.signals > before && dial() == 1 && plan.generation != failed.generation);
        require(paths.event(failed) == NX_MESH_CLOSE);

        std::array<std::uint8_t, 512> output{};
        nx_mesh_event event{};
        auto step = [&](std::uint32_t kind, ts::Bytes data = {}) {
            event = {.slot = ts::relay_slot, .generation = plan.generation, .now_ns = now, .kind = kind,
                     .input = data.data(), .length = data.size(), .output = output.data(), .capacity = output.size()};
            return paths.event(event);
        };
        auto write = [&] {
            require(step(NX_MESH_WRITE) == NX_MESH_TRANSFER);
            auto wire = ts::Bytes(output).first(event.written);
            require(step(NX_MESH_SENT, wire) == NX_MESH_IDLE);
            return wire;
        };
        require(step(NX_MESH_CONNECTED) == NX_MESH_IDLE);
        require(std::ranges::starts_with(write(), ts::bytes("GET /derp ")));
        auto server = ts::crypto::X25519Private::generate(keys).value();
        auto header = ts::bytes("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n");
        std::vector<std::uint8_t> greeting(header.begin(), header.end());
        greeting.append_range(d::encode_server_key(server.public_key().value()).value());
        require(step(NX_MESH_INPUT, greeting) == NX_MESH_IDLE);
        auto login = write();
        require(login.size() > d::header_size && login.front() == std::to_underlying(d::Type::client_info));
        auto envelope = d::parse_client_info({d::Type::client_info, login.subspan(d::header_size)}).value();
        require(std::ranges::equal(envelope.node, identity.node.view()));
        auto shared = ts::box::SharedKey::derive(keys, server.view(), envelope.node).value();
        auto info = ts::bytes(R"({"version":2,"TokenBucketBytesPerSecond":41,"TokenBucketBytesBurst":41})");
        d::Nonce nonce{};
        require(ts::crypto::random_bytes(keys, nonce));
        std::vector<std::uint8_t> sealed(info.size() + ts::box::tag_size);
        require(shared.seal_to(sealed, nonce, info).has_value());
        require(step(NX_MESH_INPUT, d::encode_server_info(nonce, sealed).value()) == NX_MESH_IDLE);

        // A fragmented keep-alive cannot extend the connection before its
        // final byte. Complete keep-alives keep a quiet relay alive.
        auto idle = event.deadline_ns;
        auto keepalive = d::encode_frame(d::Type::keep_alive, {}).value();
        now += 60 * ts::second;
        require(step(NX_MESH_INPUT, ts::Bytes(keepalive).first(4)) == NX_MESH_IDLE && event.deadline_ns == idle);
        require(step(NX_MESH_INPUT, ts::Bytes(keepalive).subspan(4)) == NX_MESH_IDLE && event.deadline_ns > idle);
        now += 60 * ts::second;
        require(now > idle && step(NX_MESH_INPUT, d::encode_restarting(100, 500).value()) == NX_MESH_IDLE);
        require(step(NX_MESH_INPUT, d::encode_frame(d::Type::health, ts::bytes("recovering")).value()) == NX_MESH_IDLE);

        // One wake for a coalesced input, and only the newest 16 Pong tokens.
        std::vector<std::uint8_t> batch;
        for (std::uint8_t n = 0; n < 3; ++n)
            batch.append_range(d::encode_packet(d::Type::recv_packet, peer, {&n, 1}).value());
        before = host.signals;
        RelayProbe::received_at = now;
        require(step(NX_MESH_INPUT, batch) == NX_MESH_IDLE && RelayProbe::received == 3 && host.signals == before + 1);
        batch.clear();
        for (std::uint8_t n = 0; n < 17; ++n)
            batch.append_range(d::encode_ping(d::Type::ping, {n}).value());
        before = host.signals;
        require(step(NX_MESH_INPUT, batch) == NX_MESH_IDLE && host.signals == before + 1);
        for (std::uint8_t n = 1; n <= 16; ++n) require(std::ranges::equal(write(), d::encode_pong({n})));
        require(step(NX_MESH_WRITE) == NX_MESH_IDLE);

        // A four-byte datagram costs 41 bytes with the DERP header and peer key.
        // Leave the second packet rate-limited while filling all 64 queue slots.
        auto read_packet = [&](std::uint8_t n) {
            auto wire = write();
            require(wire.size() == 41 && wire.front() == std::to_underlying(d::Type::send_packet));
            auto decoded = d::parse_packet({d::Type::send_packet, wire.subspan(d::header_size)}, d::Type::send_packet);
            require(decoded && decoded->peer == peer &&
                    std::ranges::equal(decoded->bytes, std::array<std::uint8_t, 4>{n, 1, 2, 3}));
        };
        before = host.signals;
        for (std::uint8_t n = 0; n < 64; ++n) require(RelayProbe::send(n) == 1);
        require(host.signals == before + 1 && RelayProbe::send(64) == 0);
        read_packet(0);
        require(RelayProbe::send(64) == 1);
        require(step(NX_MESH_WRITE) == NX_MESH_IDLE && event.deadline_ns == now + ts::second);
        require(RelayProbe::send(65) == 1 && RelayProbe::send(66) == 0);
        for (std::uint8_t n = 1; n <= 65; ++n) {
            now += ts::second;
            read_packet(n);
        }
        require(step(NX_MESH_WRITE) == NX_MESH_IDLE);
        require(RelayProbe::send(66) == 1 && step(NX_MESH_WRITE) == NX_MESH_IDLE);
        publish(R"({"Domain":"renamed.ts.net"})");
        now += ts::second;
        read_packet(66);
        require(RelayProbe::send(67) == 1 && step(NX_MESH_WRITE) == NX_MESH_IDLE && RelayProbe::send(68) == 1);
        publish(R"({"PacketFilter":[]})");
        now += ts::second;
        require(step(NX_MESH_WRITE) == NX_MESH_IDLE && !device->next_relay_packet());
        require(RelayProbe::send(69) == 1);
        auto malformed = d::encode_frame(d::Type::restarting, ts::bytes("short")).value();
        require(step(NX_MESH_INPUT, malformed) == NX_MESH_CLOSE);
        require(step(NX_MESH_RELEASED) == NX_MESH_IDLE && !device->next_relay_packet());
        require(RelayProbe::send(70) < 0 && !host.failed);
        paths.revoke();
    }
}
