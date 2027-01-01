#pragma once

    auto exercise_stun(std::uint16_t port) -> void {
        Fd client(::socket(AF_INET, SOCK_DGRAM, 0));
        sockaddr_in addr{.sin_family = AF_INET, .sin_port = htons(port), .sin_addr = {htonl(INADDR_LOOPBACK)}};
        require(client.fd >= 0 && !::connect(client.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), "UDP connect");
        socklen_t length = sizeof(addr);
        require(!::getsockname(client.fd, reinterpret_cast<sockaddr*>(&addr), &length), "UDP local address");
        nexus::stun::Transaction id{0x97, 0x7c, 0x63};
        auto request = nexus::stun::encode_request(id, "nexus");
        require(::send(client.fd, request.data(), request.size(), 0) == static_cast<ssize_t>(request.size()), "binding request");
        pollfd ready{client.fd, POLLIN, 0};
        require(::poll(&ready, 1, 2000) > 0, "binding response deadline");
        std::array<std::uint8_t, 64> buffer;
        auto n = ::recv(client.fd, buffer.data(), buffer.size(), 0);
        require(n > 0, "binding response datagram");
        auto reply = nexus::stun::parse_response({buffer.data(), static_cast<std::size_t>(n)}, id);
        auto expected = nexus::stun::Endpoint{4, {127, 0, 0, 1}, ntohs(addr.sin_port)};
        require(reply && reply->mapped == expected, "STUN mapped address after network change");
    }

    auto exercise_derp_clients(std::uint16_t port, tailscale::derp::Key const& srv_pub,
                               std::atomic_bool& reset) -> void {
        auto read_response = [](int fd, std::vector<std::uint8_t>& rem, std::string_view expected) {
            std::string raw; std::array<char, 512> b{};
            for (;;) {
                pollfd p{fd, POLLIN, 0};
                require(::poll(&p, 1, 2000) > 0, "DERP HTTP poll");
                auto n = ::recv(fd, b.data(), b.size(), 0);
                require(n > 0, "DERP HTTP recv");
                raw.append(b.data(), static_cast<std::size_t>(n));
                require(raw.size() <= 8192, "DERP HTTP header limit");
                if (auto pos = raw.find("\r\n\r\n"); pos != std::string::npos) {
                    require(raw.starts_with(expected), expected);
                    rem.assign(reinterpret_cast<std::uint8_t const*>(raw.data() + pos + 4),
                        reinterpret_cast<std::uint8_t const*>(raw.data() + raw.size()));
                    return;
                }
            }
        };
        auto probe = [&](std::string_view request, std::string_view expected) {
            auto c = connect_loopback(port);
            require(send_str(c.fd, std::format("{} HTTP/1.1\r\nHost: localhost\r\n\r\n", request)), request);
            std::vector<std::uint8_t> body;
            read_response(c.fd, body, expected);
            require(body.empty(), "DERP probe has no payload");
        };
        probe("GET /generate_204", "HTTP/1.1 204 No Content");
        probe("GET /generate_204?t=1700000000", "HTTP/1.1 204 No Content");
        probe("HEAD /derp/probe", "HTTP/1.1 200 OK");
        probe("HEAD /derp/latency-check?cache=0", "HTTP/1.1 200 OK");
        probe("GET /derp/probe?region=1", "HTTP/1.1 200 OK");
        probe("HEAD /derp", "HTTP/1.1 404 Not Found");
        probe("GET /derp/probe-more?x=1", "HTTP/1.1 404 Not Found");
        probe("POST /derp/probe", "HTTP/1.1 404 Not Found");
        auto read_exact_buf = [&](int fd, std::vector<std::uint8_t>& rem, std::size_t n) -> std::vector<std::uint8_t> {
            while (rem.size() < n) {
                std::array<std::uint8_t, 512> tmp{};
                pollfd p{fd, POLLIN, 0};
                require(::poll(&p, 1, 2000) > 0, "derp frame poll");
                auto r = ::recv(fd, tmp.data(), tmp.size(), 0);
                require(r > 0, "derp frame recv");
                rem.insert(rem.end(), tmp.begin(), tmp.begin() + r);
            }
            std::vector<std::uint8_t> out(rem.begin(), rem.begin() + static_cast<std::ptrdiff_t>(n));
            rem.erase(rem.begin(), rem.begin() + static_cast<std::ptrdiff_t>(n));
            return out;
        };
        auto read_derp_frame = [&](int fd, std::vector<std::uint8_t>& rem, bool ws) -> std::pair<tailscale::derp::Type, std::vector<std::uint8_t>> {
            std::vector<std::uint8_t> raw;
            if (ws) {
                auto wh = read_exact_buf(fd, rem, 2);
                std::size_t plen = wh[1] & 0x7f;
                require(wh[0] == 0x82 && !(wh[1] & 0x80), "unmasked binary frame");
                if (plen >= 126) {
                    auto ex = read_exact_buf(fd, rem, plen == 126 ? 2 : 8);
                    plen = 0;
                    for (auto byte : ex) plen = (plen << 8) | byte;
                }
                require(plen <= 65536 + 37, "bounded WebSocket message");
                raw = read_exact_buf(fd, rem, plen);
            } else {
                auto dh = read_exact_buf(fd, rem, 5);
                auto hdr = tailscale::derp::parse_header(dh);
                require(hdr.has_value(), "derp hdr");
                auto pl = read_exact_buf(fd, rem, hdr->length);
                return {hdr->type, std::move(pl)};
            }
            auto hdr = tailscale::derp::parse_header(raw);
            require(hdr.has_value() && raw.size() == 5 + hdr->length, "ws derp hdr");
            return {hdr->type, std::vector<std::uint8_t>(raw.begin() + 5, raw.end())};
        };
        auto send_ws_masked = [](int fd, std::span<std::uint8_t const> pl, std::uint8_t opcode = 0x2u) {
            std::vector<std::uint8_t> out{static_cast<std::uint8_t>(0x80u | (opcode & 0x0fu))};
            if (pl.size() < 126) out.push_back(static_cast<std::uint8_t>(0x80 | pl.size()));
            else { out.push_back(0x80 | 126); out.push_back(std::uint8_t(pl.size() >> 8)); out.push_back(std::uint8_t(pl.size())); }
            std::array<std::uint8_t, 4> mask{0x12, 0x34, 0x56, 0x78};
            out.insert(out.end(), mask.begin(), mask.end());
            for (std::size_t i = 0; i < pl.size(); ++i) out.push_back(pl[i] ^ mask[i & 3]);
            require(send_all(fd, out), "send ws masked");
        };

        auto const& keys = *relay::plugin::key_services();
        tailscale::ParseScope scope(keys);
        auto key_a = tailscale::crypto::X25519Private::generate(keys);
        auto key_b = tailscale::crypto::X25519Private::generate(keys);
        require(key_a && key_b, "client keys");
        auto pub_a = key_a->public_key(), pub_b = key_b->public_key();
        require(pub_a && pub_b, "client public keys");
        auto sock_a = connect_loopback(port);
        require(send_str(sock_a.fd, "GET /derp?region=1 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n"), "peer A upgrade");
        std::vector<std::uint8_t> rem_a; read_response(sock_a.fd, rem_a, "HTTP/1.1 101 Switching Protocols");
        auto sock_b = connect_loopback(port);
        require(send_str(sock_b.fd, "GET /derp HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"), "peer B ws upgrade");
        std::vector<std::uint8_t> rem_b; read_response(sock_b.fd, rem_b, "HTTP/1.1 101 Switching Protocols");

        auto do_handshake = [&](int fd, std::vector<std::uint8_t>& rem, tailscale::crypto::X25519Private const& key, bool ws) {
            auto now = std::chrono::steady_clock::now();
            tailscale::derp::PinnedClientHandshake hs(key, srv_pub, now, now + 5s);
            auto [t1, p1] = read_derp_frame(fd, rem, ws);
            tailscale::derp::Nonce n{};
            require(tailscale::crypto::random_bytes(keys, n), "nonce");
            auto ci = hs.start({t1, p1}, n, std::chrono::steady_clock::now());
            require(ci.has_value(), "hs start");
            if (ws) send_ws_masked(fd, *ci); else require(send_all(fd, *ci), "send ci");
            auto [t2, p2] = read_derp_frame(fd, rem, ws);
            require(hs.finish({t2, p2}, std::chrono::steady_clock::now()).has_value(), "hs finish");
        };
        do_handshake(sock_a.fd, rem_a, *key_a, false);
        do_handshake(sock_b.fd, rem_b, *key_b, true);

        std::string_view payload = "hello-via-derp-ws-relay";
        auto spkt = tailscale::derp::encode_packet(tailscale::derp::Type::send_packet, *pub_b,
            {reinterpret_cast<std::uint8_t const*>(payload.data()), payload.size()});
        require(spkt && send_all(sock_a.fd, *spkt), "send_packet");
        auto [rt, rp] = read_derp_frame(sock_b.fd, rem_b, true);
        auto parsed = tailscale::derp::parse_packet({rt, rp}, tailscale::derp::Type::recv_packet);
        require(parsed.has_value() && parsed->peer == *pub_a &&
            std::string_view(reinterpret_cast<char const*>(parsed->bytes.data()), parsed->bytes.size()) == payload, "DERP A->B relay");

        // The largest permitted packet needs a 64-bit length on WebSocket.
        std::vector<std::uint8_t> large(65536);
        std::iota(large.begin(), large.end(), 0);
        auto full = tailscale::derp::encode_packet(tailscale::derp::Type::send_packet, *pub_b, large);
        require(full && send_all(sock_a.fd, *full), "send full packet");
        auto [large_type, large_body] = read_derp_frame(sock_b.fd, rem_b, true);
        auto delivered = tailscale::derp::parse_packet({large_type, large_body});
        require(delivered && delivered->peer == *pub_a && std::ranges::equal(delivered->bytes, large),
                "one WebSocket frame for the maximum packet");

        auto back = tailscale::derp::encode_packet(tailscale::derp::Type::send_packet, *pub_a, {});
        require(back.has_value(), "encode empty packet");
        send_ws_masked(sock_b.fd, *back);
        auto [back_type, back_body] = read_derp_frame(sock_a.fd, rem_a, false);
        auto empty = tailscale::derp::parse_packet({back_type, back_body});
        require(empty && empty->peer == *pub_b && empty->bytes.empty(), "empty reverse packet");

        // A transport ping must not reach the application ping handler.
        constexpr std::string_view kWsPing = "keepalive-42";
        send_ws_masked(sock_b.fd, {reinterpret_cast<std::uint8_t const*>(kWsPing.data()), kWsPing.size()}, 0x9u);
        auto pong_hdr = read_exact_buf(sock_b.fd, rem_b, 2);
        require(pong_hdr[0] == 0x8Au && (pong_hdr[1] & 0x80u) == 0 && (pong_hdr[1] & 0x7fu) == kWsPing.size(), "R8 P2-5 WS Pong header");
        auto pong_pl = read_exact_buf(sock_b.fd, rem_b, pong_hdr[1] & 0x7fu);
        require(std::string_view(reinterpret_cast<char const*>(pong_pl.data()), pong_pl.size()) == kWsPing, "R8 P2-5 WS Pong payload");

        std::array<std::uint8_t, 8> ptok{1,2,3,4,5,6,7,8};
        auto ping = tailscale::derp::encode_ping(tailscale::derp::Type::ping, ptok);
        require(ping.has_value(), "encode ping");
        send_ws_masked(sock_b.fd, *ping);
        auto [pt, pp] = read_derp_frame(sock_b.fd, rem_b, true);
        auto pong = tailscale::derp::parse_ping({pt, pp}, tailscale::derp::Type::pong);
        require(pong.has_value() && *pong == ptok, "DERP ping/pong");

        reset.store(true, std::memory_order_release);
        for (auto fd : {sock_a.fd, sock_b.fd}) {
            pollfd ready{fd, POLLIN, 0};
            require(::poll(&ready, 1, 2000) > 0, "retire old DERP session");
            char byte;
            auto n = ::recv(fd, &byte, 1, 0);
            require(n == 0 || (n < 0 && errno == ECONNRESET), "old stream closed");
        }
        // The same TCP binding is usable again after the old generation
        // drains. Its first frame must still carry the pinned identity.
        auto resumed = connect_loopback(port);
        require(send_str(resumed.fd, "GET /derp HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n"),
                "post-reset upgrade");
        std::vector<std::uint8_t> rem;
        read_response(resumed.fd, rem, "HTTP/1.1 101 Switching Protocols");
        auto [type, body] = read_derp_frame(resumed.fd, rem, false);
        require(tailscale::derp::parse_server_key({type, body}) == srv_pub, "same identity after network change");
    }

    auto test_173d_derp_server_e2e() -> void {
        auto dir = std::filesystem::temp_directory_path() /
            std::format("nexus-derp-{}-{}", ::getpid(), std::random_device{}());
        auto path = dir / "server.json";
        logging::Runtime logs;
        config::ServicesConfig services;
        auto options = config::PluginSpec::parse_options(std::format(
            R"(derp-server max-peers=32 listen-host="127.0.0.1" listen-port=0 stun-enabled=#true stun-port=0 config-path="{}")",
            path.string()));
        require(options.has_value(), "DERP service options");
        services.plugins.push_back({"relay", {.library = "builtin:derp", .structured_options = std::move(*options)}});
        cli::OptionalServicesRuntime runtime;
        auto started = runtime.start(services, logs, {.defer_admission = true});
        require(started.has_value(), started ? "" : started.error());
        auto* listener = runtime.listener_info("relay");
        auto* io = runtime.listener_executor();
        require(io && listener && listener->stream_port && listener->datagram_port &&
                listener->public_key.size() == 32 && std::filesystem::exists(path), "service binding and identity");
        runtime.publish_listeners();
        tailscale::derp::Key pub{};
        std::ranges::copy(listener->public_key, pub.begin());
        std::atomic_bool done{}, reset{};
        std::jthread clients([&, port = listener->stream_port, udp = listener->datagram_port] {
            exercise_derp_clients(port, pub, reset);
            exercise_stun(udp);
            done.store(true, std::memory_order_release);
        });
        auto deadline = std::chrono::steady_clock::now() + 15s;
        while (!done.load(std::memory_order_acquire)) {
            require(std::chrono::steady_clock::now() < deadline, "DERP exchange deadline");
            if (reset.exchange(false, std::memory_order_acq_rel)) runtime.network_changed();
            if (io->stopped()) io->restart();
            (void)io->run_for(10ms);
        }
        clients.join();
        auto metrics = runtime.listener_metrics("relay");
        require(metrics && !metrics->active_peers && metrics->messages_forwarded == 3 && !metrics->messages_dropped &&
                metrics->probes_replied == 1, "application metrics");
        runtime.stop();
        require(!runtime.listener_info("relay") && !runtime.listener_executor(), "listener drained");
        started = runtime.start(services, logs);
        listener = runtime.listener_info("relay");
        require(started && listener && std::ranges::equal(pub, listener->public_key), "recover server identity");
        runtime.stop();

        auto load = [&] {
            std::ifstream input(path);
            return std::string(std::istreambuf_iterator<char>(input), {});
        };
        auto original = load();
        constexpr std::string_view prefix = R"({"privateKey":"privkey:)";
        require(original.starts_with(prefix) && original.size() >= prefix.size() + 64, "saved privateKey state");
        auto raw = original.substr(prefix.size(), 64);
        auto go = std::format("{{\n\t\"PrivateKey\": \"privkey:{}\"\n}}\n", raw);
        for (auto const& value : {go, raw, "privkey:" + raw}) {
            std::ofstream(path, std::ios::trunc) << value;
            started = runtime.start(services, logs);
            listener = runtime.listener_info("relay");
            require(started && listener && std::ranges::equal(pub, listener->public_key), "import DERP server identity");
            runtime.stop();
            require(load() == value, "preserve existing key format");
        }
        auto both = std::format(R"({{"privateKey":"privkey:{}","PrivateKey":"privkey:{}"}})", raw, raw);
        auto duplicate = std::format(R"({{"PrivateKey":"privkey:{}","PrivateKey":"privkey:{}"}})", raw, raw);
        for (auto const& value : {std::string("{}"), both, duplicate}) {
            std::ofstream(path, std::ios::trunc) << value;
            require(!runtime.start(services, logs) && !runtime.active_count() && !runtime.listener_executor(),
                    "invalid private state rolls back listener");
            require(load() == value, "preserve malformed private state");
        }
        std::filesystem::remove_all(dir);
    }
