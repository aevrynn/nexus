#pragma once
// Local loopback mock UDP DNS, HTTPS Tailscale Control Plane, and zero-pin TLS DERP servers.
    auto hex_of(std::span<std::uint8_t const, 32> key) -> std::string {
        constexpr std::string_view kHex = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (auto b : key) { out.push_back(kHex[b >> 4]); out.push_back(kHex[b & 0x0f]); }
        return out;
    }

    auto read_bytes(std::string const& path) -> crypto::Bytes {
        std::ifstream f(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }

    auto read_text(std::string const& path) -> std::string {
        std::ifstream f(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }

    struct TempEnv {
        std::filesystem::path dir;
        std::string cert_file, key_file, auth_file, state_a, state_b;
        std::string cert_pem, key_pem;
        ~TempEnv() {
            if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); }
        }
    };

    auto make_temp_env() -> TempEnv {
        auto dir = std::filesystem::temp_directory_path() /
            ("nexus-ts-zpin-" + std::to_string(Clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir / "state-a");
        std::filesystem::create_directories(dir / "state-b");
        TempEnv env{dir, (dir / "cert.pem").string(), (dir / "key.pem").string(), (dir / "auth.txt").string(),
                    (dir / "state-a").string(), (dir / "state-b").string(), {}, {}};
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost "
            "-addext 'subjectAltName=DNS:localhost,DNS:control.ts.test,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            env.key_file, env.cert_file);
        require(std::system(cmd.c_str()) == 0, "openssl cert generation failed");
        std::ofstream(env.auth_file) << "tskey-auth-wave4b2-test\n";
        auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
        std::filesystem::permissions(env.auth_file, priv, std::filesystem::perm_options::replace);
        std::filesystem::permissions(env.key_file, priv, std::filesystem::perm_options::replace);
        env.cert_pem = read_text(env.cert_file);
        env.key_pem = read_text(env.key_file);
        return env;
    }

    auto make_dns_a_query(std::uint16_t id, std::string_view name, std::uint16_t qtype = 1) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> wire(12, 0);
        wire[0] = static_cast<std::uint8_t>(id >> 8u);
        wire[1] = static_cast<std::uint8_t>(id & 0xffu);
        wire[2] = 0x01; // RD
        wire[5] = 1;    // QDCOUNT = 1
        while (name.ends_with('.')) name.remove_suffix(1);
        std::size_t pos = 0;
        while (pos < name.size()) {
            auto dot = name.find('.', pos);
            auto part = name.substr(pos, dot == std::string_view::npos ? name.size() - pos : dot - pos);
            wire.push_back(static_cast<std::uint8_t>(part.size()));
            for (char c : part) wire.push_back(static_cast<std::uint8_t>(c));
            if (dot == std::string_view::npos) break;
            pos = dot + 1;
        }
        wire.push_back(0);
        wire.push_back(static_cast<std::uint8_t>(qtype >> 8u));
        wire.push_back(static_cast<std::uint8_t>(qtype & 0xffu));
        wire.push_back(0);
        wire.push_back(1); // IN
        return wire;
    }

    auto build_dns_reply(std::span<std::uint8_t const> query, std::optional<std::array<std::uint8_t, 4>> ip,
                         std::uint16_t qtype, std::uint8_t rcode = 0) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(query.begin(), query.end());
        if (out.size() < 12) return {};
        bool has_a = ip && qtype == 1 && rcode == 0;
        out[2] = 0x81;
        out[3] = static_cast<std::uint8_t>(0x80u | (rcode & 0x0fu));
        out[6] = 0; out[7] = has_a ? 1 : 0;
        out[8] = 0; out[9] = has_a ? 0 : 1; // NSCOUNT=1 (SOA) for RFC 2308 NODATA/NXDOMAIN
        out[10] = out[11] = 0;
        std::size_t p = 12;
        while (p < out.size() && out[p] != 0) p += 1u + out[p];
        if (p + 5 > out.size()) return {};
        out.resize(p + 5);
        if (has_a) {
            std::array<std::uint8_t, 16> ans{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, (*ip)[0], (*ip)[1], (*ip)[2], (*ip)[3]};
            out.insert(out.end(), ans.begin(), ans.end());
        } else {
            // Root "." SOA authority record (TTL=60, MNAME=".", RNAME=".", serial..minimum=60)
            std::array<std::uint8_t, 33> soa{
                0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x16,
                0x00, 0x00,
                0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 60};
            out.insert(out.end(), soa.begin(), soa.end());
        }
        return out;
    }

    struct MockDnsServer {
        std::unordered_map<std::string, std::array<std::uint8_t, 4>> records;
        io::io_context io_ctx;
        io::udp_socket sock{io_ctx};
        std::uint16_t port = 0;
        std::atomic_bool stop_flag{false};
        std::atomic<int> non_bootstrap_queries{0};
        std::jthread worker;

        auto start() -> void {
            auto ep4 = io::endpoint(io::ipv4_address::loopback(), 0);
            require(!sock.open(ep4.address().family()) && !sock.bind(ep4), "bind mock UDP DNS");
            port = sock.local_endpoint().port();
            worker = std::jthread([this] {
                capy::run_async(io_ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve());
                io_ctx.run();
            });
        }
        auto stop() -> void {
            stop_flag.store(true, std::memory_order_release);
            sock.close();
            io_ctx.stop();
            if (worker.joinable()) worker.join();
        }
        ~MockDnsServer() { stop(); }

        auto serve() -> capy::task<> {
            std::array<std::uint8_t, 1500> buf{};
            while (!stop_flag.load(std::memory_order_acquire)) {
                io::endpoint peer;
                auto [ec, n] = co_await sock.recv_from(capy::mutable_buffer(buf.data(), buf.size()), peer);
                if (ec || n < 12) continue;
                auto pkt = std::span(buf).first(n);
                auto parsed = dns::parse_query(pkt);
                if (!parsed) continue;
                std::string name = parsed->question.name;
                while (name.ends_with('.')) name.pop_back();
                for (char& c : name) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (name != "control.ts.test" && name != "localhost") non_bootstrap_queries.fetch_add(1, std::memory_order_relaxed);
                if (auto it = records.find(name); it != records.end()) {
                    auto rep = build_dns_reply(pkt, it->second, parsed->question.type, 0);
                    if (!rep.empty()) (void)co_await sock.send_to(capy::const_buffer(rep.data(), rep.size()), peer);
                } else {
                    auto rep = build_dns_reply(pkt, std::nullopt, parsed->question.type, 3);
                    if (!rep.empty()) (void)co_await sock.send_to(capy::const_buffer(rep.data(), rep.size()), peer);
                }
            }
        }
    };

    auto frame_map_json(std::string_view json) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(4 + json.size());
        auto n = static_cast<std::uint32_t>(json.size());
        out[0] = static_cast<std::uint8_t>(n); out[1] = static_cast<std::uint8_t>(n >> 8);
        out[2] = static_cast<std::uint8_t>(n >> 16); out[3] = static_cast<std::uint8_t>(n >> 24);
        std::ranges::copy(json, out.begin() + 4);
        return out;
    }

    auto read_http_headers(tls::detail::ByteStream<io::tcp_socket>& stream, std::string& headers,
                           std::vector<std::uint8_t>& extra, Clock::time_point deadline) -> capy::task<bool> {
        std::array<std::uint8_t, 2048> buf{};
        while (headers.size() < 16384) {
            auto r = co_await stream.read(buf, deadline);
            if (!r || *r == 0) co_return false;
            headers.append(reinterpret_cast<char const*>(buf.data()), *r);
            if (auto end = headers.find("\r\n\r\n"); end != std::string::npos) {
                extra.assign(headers.begin() + static_cast<std::ptrdiff_t>(end + 4), headers.end());
                headers.resize(end + 4);
                co_return true;
            }
        }
        co_return false;
    }

    struct MockTailscaleServers {
        tls::ServerCredential cred;
        noise::ControlPrivate ctrl_priv;
        tailscale::crypto::X25519Private derp_priv;
        std::uint16_t dns_port = 0;
        std::uint16_t ctrl_port = 0;
        std::uint16_t derp_port = 0;
        io::io_context io_ctx;
        io::tcp_acceptor ctrl_acc{io_ctx};
        io::tcp_acceptor derp_acc{io_ctx};
        std::atomic_bool stop_flag{false};
        std::atomic<int> key_fetches{0};
        std::atomic<int> map_sent{0};
        std::atomic<int> derp_handshakes{0};
        std::atomic<int> set_dns_count{0};
        std::mutex mu;
        std::condition_variable cv;
        std::string last_set_dns_body;
        std::jthread worker;

        MockTailscaleServers(tls::ServerCredential c, noise::ControlPrivate cp, tailscale::crypto::X25519Private dp, std::uint16_t dport)
            : cred(std::move(c)), ctrl_priv(std::move(cp)), derp_priv(std::move(dp)), dns_port(dport) {}

        auto notify() -> void { std::lock_guard lk(mu); cv.notify_all(); }

        auto start() -> void {
            auto bind_acc = [](io::tcp_acceptor& acc) -> std::uint16_t {
                require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(),
                        "bind mock TLS acceptor");
                return acc.local_endpoint().port();
            };
            ctrl_port = bind_acc(ctrl_acc);
            derp_port = bind_acc(derp_acc);
            worker = std::jthread([this] {
                capy::run_async(io_ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(accept_ctrl());
                capy::run_async(io_ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(accept_derp());
                io_ctx.run();
            });
        }

        auto stop() -> void {
            stop_flag.store(true, std::memory_order_release);
            ctrl_acc.close();
            derp_acc.close();
            io_ctx.stop();
            if (worker.joinable()) worker.join();
        }
        ~MockTailscaleServers() { stop(); }

        auto accept_derp() -> capy::task<> {
            while (!stop_flag.load(std::memory_order_acquire)) {
                auto sock = std::make_shared<io::tcp_socket>(io_ctx);
                auto [ec] = co_await derp_acc.accept(*sock);
                if (ec) break;
                capy::run_async(io_ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(handle_derp(std::move(sock)));
            }
        }

        auto handle_derp(std::shared_ptr<io::tcp_socket> sock) -> capy::task<> {
            auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
            auto cloned = cred.clone();
            if (!cloned) co_return;
            auto hs = tls::ServerHandshakeIo::create(std::move(*cloned), now_ms, now_ms + 8000, "http/1.1");
            if (!hs) co_return;
            auto tls_res = co_await tls::detail::server_handshake(*sock, *hs);
            if (!tls_res) co_return;
            tls::detail::ApplicationConnection<io::tcp_socket> conn(*sock, std::move(tls_res->records), std::move(tls_res->unread));
            tls::detail::ByteStream<io::tcp_socket> stream(conn);
            auto dl = Clock::now() + std::chrono::seconds(8);
            std::string req; std::vector<std::uint8_t> extra;
            if (!co_await read_http_headers(stream, req, extra, dl)) co_return;
            constexpr std::string_view kUp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n";
            if (!co_await stream.send({reinterpret_cast<std::uint8_t const*>(kUp.data()), kUp.size()}, dl)) co_return;
            // Send DERP FrameServerKey: type(1)=0x01, len(4)=40, magic(8), key(32)
            auto pub = *derp_priv.public_key();
            auto hdr = *derp::encode_header(derp::Type::server_key, 40);
            std::array<std::uint8_t, 5 + 8 + 32> sk_frame{};
            std::ranges::copy(hdr, sk_frame.begin());
            constexpr std::array<std::uint8_t, 8> kMagic{0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91};
            std::ranges::copy(kMagic, sk_frame.begin() + 5);
            std::ranges::copy(pub, sk_frame.begin() + 13);
            if (!co_await stream.send(sk_frame, dl)) co_return;
            // Read client_info frame
            derp::Decoder dec;
            std::size_t off = 0;
            std::array<std::uint8_t, 1024> rbuf{};
            std::optional<derp::Frame> client_frame;
            while (!client_frame) {
                if (off < extra.size()) {
                    auto f = dec.feed(std::span(extra).subspan(off));
                    off += f.consumed;
                    if (f.error) co_return;
                    if (f.ready) { client_frame = dec.frame(); break; }
                }
                auto n = co_await stream.read(rbuf, dl);
                if (!n || *n == 0) co_return;
                extra.assign(rbuf.begin(), rbuf.begin() + static_cast<std::ptrdiff_t>(*n));
                off = 0;
            }
            if (client_frame->type != derp::Type::client_info || client_frame->payload.size() < 56) co_return;
            derp::Key client_pub{};
            std::copy_n(client_frame->payload.begin(), 32, client_pub.begin());
            auto shared = tailscale::box::SharedKey::derive(mesh_fixture::keys(),derp_priv.view(),client_pub);
            if (!shared) co_return;
            derp::Nonce nonce{};
            require(crypto::random_bytes(nonce).has_value(), "derp nonce");
            constexpr std::string_view kInfo = R"({"version":2})";
            std::vector<std::uint8_t> ct(kInfo.size() + tailscale::box::tag_size);
            if (!shared->seal_to(ct, nonce, {reinterpret_cast<std::uint8_t const*>(kInfo.data()), kInfo.size()})) co_return;
            auto ihdr = *derp::encode_header(derp::Type::server_info, nonce.size() + ct.size());
            std::vector<std::uint8_t> si_frame;
            si_frame.insert(si_frame.end(), ihdr.begin(), ihdr.end());
            si_frame.insert(si_frame.end(), nonce.begin(), nonce.end());
            si_frame.insert(si_frame.end(), ct.begin(), ct.end());
            if (!co_await stream.send(si_frame, dl)) co_return;
            derp_handshakes.fetch_add(1, std::memory_order_release);
            notify();
            // Keep DERP alive until stop
            while (!stop_flag.load(std::memory_order_acquire)) {
                auto n = co_await stream.read(rbuf, Clock::now() + std::chrono::milliseconds(200), tls::detail::ReadTimeoutPolicy::preserve_connection);
                if (!n && n.error() == tls::detail::ByteStreamError::timeout) continue;
                if (!n || *n == 0) break;
            }
        }

        auto accept_ctrl() -> capy::task<> {
            while (!stop_flag.load(std::memory_order_acquire)) {
                auto sock = std::make_shared<io::tcp_socket>(io_ctx);
                auto [ec] = co_await ctrl_acc.accept(*sock);
                if (ec) break;
                capy::run_async(io_ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(handle_ctrl(std::move(sock)));
            }
        }

        auto make_map_json(bool is_b, std::string_view client_node_key) const -> std::string {
            auto peer_priv = *crypto::X25519Private::generate();
            auto peer_pub = hex_of(*peer_priv.public_key());
            std::string dom = is_b ? "tailnet-b.ts.net" : "tailnet-a.ts.net";
            std::string self_name = is_b ? "node-b.tailnet-b.ts.net." : "node-a.tailnet-a.ts.net.";
            std::string self_v4 = is_b ? "100.64.20.1/32" : "100.64.10.1/32";
            std::string self_v6 = is_b ? "fd7a:115c:a1e0::20:1/128" : "fd7a:115c:a1e0::10:1/128";
            std::string peer_name = is_b ? "peer-b.tailnet-b.ts.net." : "peer-a.tailnet-a.ts.net.";
            std::string peer_v4 = is_b ? "100.64.20.2/32" : "100.64.10.2/32";
            std::string peer_v6 = is_b ? "fd7a:115c:a1e0::20:2/128" : "fd7a:115c:a1e0::10:2/128";
            std::string cert_dom = is_b ? "node-b.tailnet-b.ts.net" : "node-a.tailnet-a.ts.net";
            return std::format(R"({{
                "MapSessionHandle":"sess-{}","Seq":1,
                "Node":{{"ID":1,"Name":"{}","Key":"{}","Addresses":["{}","{}"],"HomeDERP":901,"MachineAuthorized":true,"CertDomains":["{}"]}},
                "Peers":[{{"ID":2,"Name":"{}","Key":"nodekey:{}","Addresses":["{}","{}"],"HomeDERP":901,"MachineAuthorized":true}}],
                "DERPMap":{{"Regions":{{"901":{{"RegionID":901,"RegionCode":"loc","RegionName":"Local","Nodes":[{{"Name":"901a","RegionID":901,"CertName":"localhost","IPv4":"127.0.0.1","DERPPort":{},"STUNPort":0}}]}}}}}},
                "Domain":"{}",
                "DNSConfig":{{"Proxied":true,"Domains":["{}","corp.internal"],"CertDomains":["{}"],"Resolvers":[{{"Addr":"127.0.0.1:{}"}}],"Routes":{{"corp.internal":[{{"Addr":"127.0.0.1:{}"}}]}}}},
                "PacketFilter":[]
            }})", is_b ? "b" : "a", self_name, client_node_key, self_v4, self_v6, cert_dom,
                  peer_name, peer_pub, peer_v4, peer_v6, derp_port, dom, dom, cert_dom, dns_port, dns_port);
        }

        auto handle_ctrl(std::shared_ptr<io::tcp_socket> sock) -> capy::task<> {
            auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
            auto cloned = cred.clone();
            if (!cloned) co_return;
            auto hs = tls::ServerHandshakeIo::create(std::move(*cloned), now_ms, now_ms + 8000, "http/1.1");
            if (!hs) co_return;
            auto tls_res = co_await tls::detail::server_handshake(*sock, *hs);
            if (!tls_res) co_return;
            tls::detail::ApplicationConnection<io::tcp_socket> conn(*sock, std::move(tls_res->records), std::move(tls_res->unread));
            tls::detail::ByteStream<io::tcp_socket> stream(conn);
            auto dl = Clock::now() + std::chrono::seconds(8);
            std::string req; std::vector<std::uint8_t> extra;
            if (!co_await read_http_headers(stream, req, extra, dl)) co_return;
            if (req.starts_with("GET /key")) {
                key_fetches.fetch_add(1, std::memory_order_release);
                notify();
                auto ctrl_pub = ctrl_priv.public_key();
                require(ctrl_pub.has_value(), "ctrl public key");
                auto body = std::format(R"({{"publicKey":"mkey:{}"}})", hex_of(ctrl_pub->view()));
                auto resp = std::format("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        body.size(), body);
                (void)co_await stream.send({reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()}, dl);
                co_return;
            }
            if (!req.starts_with("POST /ts2021")) co_return;
            auto hpos = req.find("X-Tailscale-Handshake: ");
            if (hpos == std::string::npos) co_return;
            auto hend = req.find("\r\n", hpos);
            auto b64 = std::string_view(req).substr(hpos + 23, hend - (hpos + 23));
            auto init_bytes = encoding::decode_base64_flexible(b64);
            if (!init_bytes || init_bytes->size() != noise::initiation_size) co_return;
            noise::ServerHandshake nhs(mesh_fixture::port(),ctrl_priv, Clock::now(), dl);
            auto eph = noise::EphemeralPrivate::generate(mesh_fixture::keys());
            if (!eph) co_return;
            auto init_span = std::span<std::uint8_t const>{
                reinterpret_cast<std::uint8_t const*>(init_bytes->data()), init_bytes->size()};
            auto resp_msg = nhs.respond(init_span, std::move(*eph), Clock::now());
            if (!resp_msg) co_return;
            auto keys = nhs.take_transport();
            if (!keys) co_return;
            noise::Records records(mesh_fixture::keys());
            if (!records.install(std::move(*keys))) co_return;
            constexpr std::string_view k101 =
                "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n";
            std::vector<std::uint8_t> up(k101.begin(), k101.end());
            up.insert(up.end(), resp_msg->begin(), resp_msg->end());
            if (!co_await stream.send(up, dl)) co_return;

            // Run HTTP/2 ServerStreams over Noise records
            auto h2 = http2::ServerStreams::create();
            if (!h2) co_return;
            auto flush_h2 = [&]() -> capy::task<bool> {
                std::array<std::uint8_t, noise::max_record_plaintext> plain{};
                std::array<std::uint8_t, noise::max_record_wire> wire{};
                for (;;) {
                    auto out = (*h2)->output(plain);
                    if (!out) co_return false;
                    if (*out == 0) co_return true;
                    auto sealed = records.seal_to(wire, std::span(plain).first(*out));
                    if (!sealed) co_return false;
                    if (!co_await stream.send(std::span(wire).first(*sealed), Clock::now() + std::chrono::seconds(5))) co_return false;
                    if (!records.sent()) co_return false;
                }
            };
            if (!co_await flush_h2()) co_return; // Send server SETTINGS so client EarlyPreface completes!

            noise::RecordDecoder rdec;
            std::array<std::uint8_t, 8192> rbuf{};
            std::array<std::uint8_t, noise::max_record_plaintext> plain{};
            std::size_t off = 0;
            bool is_endpoint_b = false;
            std::string client_node_key;
            struct ActiveStream { http2::StreamTicket t; std::string path; std::string body; bool responded = false; };
            std::vector<ActiveStream> active;

            while (!stop_flag.load(std::memory_order_acquire)) {
                while (off < extra.size()) {
                    auto n = rdec.feed(std::span(extra).subspan(off));
                    if (!n) co_return;
                    off += *n;
                    if (rdec.ready()) {
                        auto opened = records.open_to(plain, rdec.wire());
                        if (!opened || !rdec.consume()) co_return;
                        if (!(*h2)->receive(std::span(plain).first(*opened))) co_return;
                    }
                }
                while (auto ticket = (*h2)->accept()) {
                    auto info = (*h2)->inspect(*ticket);
                    std::string path;
                    if (info) for (auto const& h : info->headers) if (h.name == ":path") path = h.value;
                    active.push_back({*ticket, std::move(path), {}, false});
                }
                for (auto& st : active) {
                    std::array<std::uint8_t, 4096> btmp{};
                    for (;;) {
                        auto pulled = (*h2)->pull(st.t, btmp);
                        if (!pulled || !*pulled || **pulled == 0) break;
                        st.body.append(reinterpret_cast<char const*>(btmp.data()), **pulled);
                    }
                    auto info = (*h2)->inspect(st.t);
                    if (!info || !info->remote_end || st.responded) continue;
                    st.responded = true;
                    constexpr std::array<http2::FieldView, 1> kOk{{http2::FieldView{":status", "200"}}};
                    if (st.path.contains("/machine/register")) {
                        if (st.body.contains("ts-b")) is_endpoint_b = true;
                        if (auto kp = st.body.find("nodekey:"); kp != std::string::npos && kp + 72 <= st.body.size())
                            client_node_key = st.body.substr(kp, 72);
                        constexpr std::string_view kReg = R"({"MachineAuthorized":true,"NodeKeyExpired":false})";
                        (void)(*h2)->respond(st.t, kOk, false);
                        (void)(*h2)->provide(st.t, {{reinterpret_cast<std::uint8_t const*>(kReg.data()), kReg.size()}, true});
                    } else if (st.path.contains("/machine/map")) {
                        if (!st.body.contains("\"Stream\":true")) {
                            (void)(*h2)->respond(st.t, kOk, true);
                        } else {
                            auto map_bytes = frame_map_json(make_map_json(is_endpoint_b, client_node_key));
                            (void)(*h2)->respond(st.t, kOk, false);
                            (void)(*h2)->provide(st.t, {map_bytes, false}); // keep map stream open
                            map_sent.fetch_add(1, std::memory_order_release);
                            notify();
                        }
                    } else if (st.path.contains("/machine/set-dns")) {
                        {
                            std::lock_guard lk(mu);
                            last_set_dns_body = st.body;
                        }
                        set_dns_count.fetch_add(1, std::memory_order_release);
                        notify();
                        constexpr std::string_view kEmpty = "{}";
                        (void)(*h2)->respond(st.t, kOk, false);
                        (void)(*h2)->provide(st.t, {{reinterpret_cast<std::uint8_t const*>(kEmpty.data()), kEmpty.size()}, true});
                    }
                }
                if (!co_await flush_h2()) co_return;
                auto r = co_await stream.read(rbuf, Clock::now() + std::chrono::milliseconds(100),
                                              tls::detail::ReadTimeoutPolicy::preserve_connection);
                if (!r && r.error() == tls::detail::ByteStreamError::timeout) continue;
                if (!r || *r == 0) break;
                extra.assign(rbuf.begin(), rbuf.begin() + static_cast<std::ptrdiff_t>(*r));
                off = 0;
            }
        }
    };
