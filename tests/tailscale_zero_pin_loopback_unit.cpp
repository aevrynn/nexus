// Wave 4B-2 end-to-end loopback test:
// 1) Tailscale zero-pin auto-bootstrap (dynamic DNS control_address, HTTPS GET /key?v=148,
//    TS2021 Noise + H2 /machine/register & /machine/map, dynamic DERPMap + zero-pin TLS DERP, port 0).
// 2) Multiple inline tailscale endpoints ("ts-a", "ts-b") with isolated DNS & CertCoordinator.
// 3) Live dns type "tailscale" (MagicDNS A/AAAA, search-domain, split-DNS, default resolvers)
//    + "openvpn" / "openconnect" DNS hook + collect_active_dns_context.
// 4) Live certificate-provider "tailscale" + TS2021 /machine/set-dns DNS-01 + AtomicServerCredential.
import std;
import capy;
import corosio;
import config;
import crypto;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import encoding.base64;
import http2.client_types;
import http2.headers;
import http2.server_streams;
import logging;
import logging.cli;
import memory.budget;
import platform.ip_address;
import relay;
import rules;
import tailscale.box;
import tailscale.control;
import tailscale.control_key_fetch;
import tailscale.derp;
import tailscale.derp_messages;
import tls.byte_stream;
import tls.connector;
import tls.corosio_application;
import tls.corosio_server_handshake;
import tls.server_credential;
import tls.server_handshake_io;
import cli.dns_endpoint_transports;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_services;
import cli.tailscale_bootstrap;
import cli.tailscale_endpoint;
import tailscale.derp_selector;
import cli.tailscale_outbound;
import cli.tailscale_registry;
import cli.tailscale_relay_runner;
#include "tailscale_edge_case_tests.hpp"

namespace {
    namespace io = ::corosio;
    namespace noise = tailscale::control;
    namespace derp = tailscale::derp;
    using Clock = std::chrono::steady_clock;

    auto require(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL [tailscale-zero-pin-loopback]: " << msg << '\n';
            std::exit(1);
        }
    }

    auto test_resolver(io::io_context& ctx, bool& done) -> capy::task<> {
        namespace ts = cli::tailscale_endpoint;
        tailscale::derp_selector::DerpTarget target;
        target.host_name = "relay.test";
        target.port = 8443;
        target.ipv4 = "127.0.0.1";
        target.ipv6 = "::1";
        auto deadline = Clock::now() + std::chrono::seconds(5);
        auto first = tls::detail::dial_deadline(deadline, 2);
        require(first > Clock::now() && first < deadline && tls::detail::dial_deadline(deadline, 1) == deadline,
                "first dial leaves time for fallback, last receives remaining budget");
        unsigned lookups = 0;
        auto lookup = std::make_shared<ts::BootstrapLookupFn>(
            [&](io::io_context&, std::string_view, std::uint16_t port, Clock::time_point)
                -> capy::task<std::expected<std::vector<io::endpoint>, int>> {
                ++lookups;
                co_return std::vector<io::endpoint>{io::endpoint(io::ipv4_address::loopback(), port),
                                                    io::endpoint(io::ipv6_address::loopback(), port)};
            });
        auto resolver = ts::bootstrap_detail::make_derp_resolver(ctx, target, {}, lookup);
        resolver.on_resolved = [](std::vector<io::endpoint>& eps) {
            require(eps.size() == 2 && !eps[0].is_v6() && eps[1].is_v6(), "protect both DERP addresses");
            eps.erase(eps.begin());
            return true;
        };
        auto eps = co_await resolver(deadline);
        require(eps && eps->size() == 1 && eps->front().is_v6() && !lookups, "static IPv6 fallback without DNS");
        resolver.cancel();
        require(!(co_await resolver(deadline)), "canceled resolver");
        target.ipv4.reset();
        target.ipv6.reset();
        target.ipv4_disabled = true;
        auto dns = ts::bootstrap_detail::make_derp_resolver(ctx, target, {}, lookup);
        eps = co_await dns(deadline);
        require(lookups == 1 && eps && eps->size() == 1 && eps->front().is_v6(), "disabled family excluded after DNS");
        done = true;
    }

#include "tailscale_zero_pin_mock_servers.hpp"
    struct DnsTestReply {
        std::uint16_t rcode = 0;
        std::vector<std::vector<std::uint8_t>> answers;
    };

    auto run_dns_query(cli::DnsProtection const& prot, std::string_view qname, std::uint16_t qtype = 1)
        -> std::optional<DnsTestReply> {
        io::io_context ctx;
        dns::QueryMessage qmsg{0x1234, 0x0100, dns::Question{std::string(qname), qtype, 1}, std::nullopt};
        dns::InputBudget budget(4096);
        std::optional<DnsTestReply> result;
        bool done = false;
        capy::run_async(ctx.get_executor(), [&]() noexcept { done = true; ctx.stop(); },
            [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(
            [](io::io_context& c, cli::DnsProtection const& p, dns::QueryMessage const& q,
               dns::InputBudget& b, std::optional<DnsTestReply>& dst) -> capy::task<> {
                auto rep = co_await (*p)(c, io::endpoint{}, q, 0x1234,
                    Clock::now() + std::chrono::seconds(4), b, std::stop_token{});
                if (rep) {
                    DnsTestReply out{rep->rcode, {}};
                    for (auto const& rec : rep->records) {
                        if (rec.section == dns::Section::answer &&
                            rec.data_offset + rec.data_length <= rep->wire.size()) {
                            auto rdata = std::span(rep->wire).subspan(rec.data_offset, rec.data_length);
                            out.answers.emplace_back(rdata.begin(), rdata.end());
                        }
                    }
                    dst.emplace(std::move(out));
                }
            }(ctx, prot, qmsg, budget, result));
        while (!done) { ctx.restart(); ctx.run(); }
        return result;
    }
}

auto main() -> int {
    {
        io::io_context ctx;
        bool done = false;
        capy::run_async(ctx.get_executor())(test_resolver(ctx, done));
        ctx.run();
        require(done, "resolver checks completed");
    }
    auto env = make_temp_env();
    auto cert_bytes = read_bytes(env.cert_file);
    auto key_bytes = read_bytes(env.key_file);
    auto cred = tls::ServerCredential::create_file_contents(cert_bytes, key_bytes);
    crypto::cleanse(key_bytes);
    require(cred.has_value(), "load server credential");
    auto ctrl_priv = noise::ControlPrivate::generate();
    auto derp_priv = crypto::X25519Private::generate();
    require(ctrl_priv.has_value() && derp_priv.has_value(), "generate keys");

    MockDnsServer mock_dns;
    mock_dns.records["control.ts.test"] = {127, 0, 0, 1};
    mock_dns.records["localhost"] = {127, 0, 0, 1};
    mock_dns.records["app.corp.internal"] = {10, 88, 0, 42};
    mock_dns.records["global.example.test"] = {198, 51, 100, 77};
    mock_dns.records["svc.vpn.corp"] = {10, 77, 0, 9};
    mock_dns.records["api.oc.corp"] = {10, 66, 0, 8};
    mock_dns.start();

    MockTailscaleServers ts_srv(std::move(*cred), std::move(*ctrl_priv), std::move(*derp_priv), mock_dns.port);
    ts_srv.start();

    // Parse ONE KDL config with TWO inline zero-pin Tailscale endpoints (ts-a, ts-b),
    // tailscale/openvpn/openconnect DNS servers, and tailscale certificate-provider!
    auto kdl = std::format(R"kdl(
        certificate-providers {{
            tailscale "ts-cert" endpoint="ts-a"
        }}
        dns {{
            servers {{
                udp "local-dns" host="127.0.0.1" port={}
                tailscale "ts-dns-a" endpoint="ts-a" accept-default-resolvers=#true accept-search-domain=#true
                tailscale "ts-dns-b" endpoint="ts-b" accept-default-resolvers=#false accept-search-domain=#true
            }}
            final "ts-dns-a"
        }}
        inbounds {{
            inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}
        }}
        outbounds {{
            outbound "direct" type="direct"
            selector "exits" {{
                member "ts-a" exit-node="exit-a"
                member "ts-a" exit-node="exit-b"
                selected "ts-a" exit-node="exit-b"
            }}
        }}
        routing {{
            final "direct"
        }}
        endpoints {{
            tailscale "ts-a" {{
                control-url "https://control.ts.test:{}"
                ca-file "{}"
                auth-key-file "{}"
                state-dir "{}"
                hostname "ts-a"
                ephemeral #true
                domain-resolver "local-dns"
            }}
            tailscale "ts-b" {{
                control-url "https://control.ts.test:{}"
                ca-file "{}"
                auth-key-file "{}"
                state-dir "{}"
                hostname "ts-b"
                ephemeral #true
                domain-resolver "local-dns"
            }}
        }}
    )kdl", mock_dns.port, ts_srv.ctrl_port, env.cert_file, env.auth_file, env.state_a,
           ts_srv.ctrl_port, env.cert_file, env.auth_file, env.state_b);

    auto cfg = config::parse_kdl(kdl);
    require(cfg.has_value(), cfg ? "" : cfg.error());
    require(cfg->endpoints.size() == 4 && cfg->certificate_providers.size() == 1, "two identities plus two exit views");

    auto dns_transports = cli::prepare_dns_transports(*cfg);
    require(dns_transports.has_value() && dns_transports->size() == 3,
            dns_transports ? "expected 3 DNS transports" : dns_transports.error());

    auto server = relay::Server::create_routing_only();
    require(server.has_value(), "create routing server");
    auto out_ok = cli::configure_outbounds(**server, *cfg, *dns_transports);
    require(out_ok.has_value(), out_ok ? "" : out_ok.error());

    // Wait for BOTH zero-pin endpoints to discover /key, complete TS2021 MapResponse, and zero-pin TLS DERP handshake!
    {
        std::unique_lock lk(ts_srv.mu);
        bool ready = ts_srv.cv.wait_for(lk, std::chrono::seconds(10), [&] {
            auto a = cli::tailscale_endpoint::EndpointRegistry::instance().find("ts-a");
            auto b = cli::tailscale_endpoint::EndpointRegistry::instance().find("ts-b");
            return ts_srv.key_fetches.load() >= 2 && ts_srv.map_sent.load() >= 2 &&
                   ts_srv.derp_handshakes.load() >= 2 && a && b &&
                   a->control_key_discovered() && b->control_key_discovered() &&
                   a->home_derp() == 901 && b->home_derp() == 901 &&
                   a->dns_engine() && a->dns_engine()->ready() &&
                   b->dns_engine() && b->dns_engine()->ready();
        });
        require(ready, "both zero-pin Tailscale endpoints bootstrapped control + DERP + DNS");
        require(ts_srv.key_fetches.load() == 2 &&
                !cli::tailscale_endpoint::EndpointRegistry::instance().find(cfg->endpoints.back().name),
                "exit views share the parent control session and never register a second identity");
    }

    // Verify independent multi-endpoint MagicDNS, search-domain, split-DNS, and default-resolver forwarding!
    auto rep_a = run_dns_query((*dns_transports)[1], "peer-a.tailnet-a.ts.net", 1);
    require(rep_a && rep_a->rcode == 0 && rep_a->answers.size() == 1 && rep_a->answers[0].size() == 4 &&
            rep_a->answers[0][0] == 100 && rep_a->answers[0][2] == 10 && rep_a->answers[0][3] == 2,
            "ts-a MagicDNS A record 100.64.10.2");

    auto rep_a6 = run_dns_query((*dns_transports)[1], "peer-a.tailnet-a.ts.net", 28);
    require(rep_a6 && rep_a6->rcode == 0 && rep_a6->answers.size() == 1 && rep_a6->answers[0].size() == 16 &&
            rep_a6->answers[0][15] == 2, "ts-a MagicDNS AAAA record");

    auto rep_short = run_dns_query((*dns_transports)[1], "peer-a", 1);
    require(rep_short && rep_short->rcode == 0 && rep_short->answers.size() == 1 &&
            rep_short->answers[0][2] == 10 && rep_short->answers[0][3] == 2,
            "ts-a short-name search-domain resolution");

    auto rep_b = run_dns_query((*dns_transports)[2], "peer-b.tailnet-b.ts.net", 1);
    require(rep_b && rep_b->rcode == 0 && rep_b->answers.size() == 1 &&
            rep_b->answers[0][2] == 20 && rep_b->answers[0][3] == 2,
            "ts-b isolated MagicDNS A record 100.64.20.2");

    // B-H4: split-DNS and default-resolver forwarding MUST fail closed without a tunnel Server (zero host socket leak!).
    auto rep_split = run_dns_query((*dns_transports)[1], "app.corp.internal", 1);
    require(!rep_split.has_value() && mock_dns.non_bootstrap_queries.load() == 0,
            "B-H4 ts-a split-DNS fails closed without tunnel Server (zero host leak)");

    auto rep_def = run_dns_query((*dns_transports)[1], "global.example.test", 1);
    require(!rep_def.has_value() && mock_dns.non_bootstrap_queries.load() == 0,
            "B-H4 ts-a default-resolver fails closed without tunnel Server (zero host leak)");

    // Verify VPN (openvpn + openconnect) DNS runtime hook & search-domain expansion via parsed KDL!
    auto vpn_kdl = std::format(R"kdl(
        dns {{
            servers {{
                tailscale "ts-dns-a" endpoint="ts-a" accept-default-resolvers=#true accept-search-domain=#true
                openvpn "ovpn-dns" endpoint="ovpn-1" accept-search-domain=#true
                openconnect "oc-dns" endpoint="oc-1" accept-search-domain=#true
            }}
            final "ts-dns-a"
        }}
        inbounds {{
            inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}
        }}
        outbounds {{ outbound "direct" type="direct"; }}
        routing {{ final "direct"; }}
        endpoints {{
            tailscale "ts-a" {{ hostname "ts-a"; ephemeral #true; }}
            openvpn-client "ovpn-1" {{
                server host="127.0.0.1" port=1194
                transport "udp"
                tls {{ server-name "localhost"; ca-file "{}"; }}
            }}
            openconnect "oc-1" {{
                server host="127.0.0.1" port=443
                tls {{ server-name "localhost"; ca-file "{}"; client-cert-file "{}"; client-key-file "{}"; }}
            }}
        }}
    )kdl", env.cert_file, env.cert_file, env.cert_file, env.key_file);
    auto vpn_cfg = config::parse_kdl(vpn_kdl);
    require(vpn_cfg.has_value(), vpn_cfg ? "" : vpn_cfg.error());
    auto vpn_transports = cli::prepare_dns_transports(*vpn_cfg);
    require(vpn_transports.has_value() && vpn_transports->size() == 3,
            vpn_transports ? "expected 3 VPN/TS DNS transports" : vpn_transports.error());

    auto loopback_ip = *platform::parse_ip_address("127.0.0.1");
    cli::register_vpn_dns_lookup([port = mock_dns.port, loopback_ip](config::DnsServerKind kind, std::string_view tag)
        -> std::optional<cli::VpnDnsSnapshotData> {
        if (kind == config::DnsServerKind::openvpn && tag == "ovpn-1")
            return cli::VpnDnsSnapshotData{{{loopback_ip, port}}, {"vpn.corp"}};
        if (kind == config::DnsServerKind::openconnect && tag == "oc-1")
            return cli::VpnDnsSnapshotData{{{loopback_ip, port}}, {"oc.corp"}};
        return std::nullopt;
    });
    auto rep_ovpn = run_dns_query((*vpn_transports)[1], "svc", 1);
    require(!rep_ovpn.has_value() && mock_dns.non_bootstrap_queries.load() == 0,
            "B-H4 openvpn DNS fails closed without tunnel Server (zero host leak)");
    auto rep_oc = run_dns_query((*vpn_transports)[2], "api", 1);
    require(!rep_oc.has_value() && mock_dns.non_bootstrap_queries.load() == 0,
            "B-H4 openconnect DNS fails closed without tunnel Server (zero host leak)");

    auto active_ctx = cli::collect_active_dns_context(*vpn_cfg->dns);
    auto has_domain = [&](std::string_view d) {
        return std::ranges::any_of(active_ctx.search_domains, [&](auto const& s) { return s.domain == d; });
    };
    auto has_loopback = std::ranges::any_of(active_ctx.server_addresses, [](auto const& a) {
        return a.address.size == 4 && a.address.bytes[0] == 127 && a.address.bytes[3] == 1;
    });
    require(has_domain("tailnet-a.ts.net") && has_domain("vpn.corp") && has_domain("oc.corp") && has_loopback,
            "collect_active_dns_context aggregates tailscale + openvpn + openconnect metadata");
    cli::clear_vpn_dns_lookup();

    // Verify Tailscale certificate-provider: live CertDomains + live /machine/set-dns + AtomicServerCredential!
    logging::Runtime logs;
    cli::CertificateProviderScope cert_scope;
    require(cert_scope.prepare(cfg->certificate_providers).has_value(), "prepare certificate-provider scope");
    auto resolved_cred = cli::resolve_certificate_provider("ts-cert");
    require(resolved_cred != nullptr, "resolve ts-cert credential");
    auto cert_handle = cli::init_tailscale_certificate_provider(cfg->certificate_providers[0], logs, resolved_cred);
    require(cert_handle.has_value(), cert_handle ? "" : cert_handle.error());
    auto domains = cli::tailscale_cert_provider_domains(*cert_handle);
    require(domains.size() == 1 && domains[0] == "node-a.tailnet-a.ts.net", "discovered CertDomains from MapResponse");

    std::promise<std::expected<void, std::string>> dns01_prom;
    auto dns01_fut = dns01_prom.get_future();
    cli::tailscale_cert_provider_set_dns01(*cert_handle, "node-a.tailnet-a.ts.net", "wave4b2-acme-txt",
        Clock::now() + std::chrono::seconds(8),
        [p = std::move(dns01_prom)](std::expected<void, std::string> r) mutable { p.set_value(std::move(r)); });
    auto dns01 = dns01_fut.get();
    require(dns01.has_value(), dns01 ? "" : dns01.error());
    require(ts_srv.set_dns_count.load() == 1, "mock control received POST /machine/set-dns");
    {
        std::lock_guard lk(ts_srv.mu);
        require(ts_srv.last_set_dns_body.contains("node-a.tailnet-a.ts.net") &&
                ts_srv.last_set_dns_body.contains("wave4b2-acme-txt"),
                "TS2021 /machine/set-dns JSON body verified");
    }

    auto now_epoch = static_cast<std::int64_t>(std::time(nullptr));
    auto installed = cli::tailscale_cert_provider_install_pem(*cert_handle, "node-a.tailnet-a.ts.net",
        env.cert_pem, env.key_pem, now_epoch - 60, now_epoch + 86400);
    require(installed.has_value() && cli::tailscale_cert_provider_generation(*cert_handle) == 1,
            installed ? "cert generation bumped" : installed.error());

    // Fresh providers reuse the authorized certificate held by the endpoint.
    {
        auto fresh_cred = std::make_shared<tls::AtomicServerCredential>();
        auto fresh_h = cli::init_tailscale_certificate_provider(cfg->certificate_providers[0], logs, fresh_cred);
        require(fresh_h.has_value() && fresh_cred->generation() >= 1 &&
                cli::tailscale_cert_provider_generation(*fresh_h) >= 1,
                "fresh provider reuses endpoint credential");
    }

    // B-H3: WakeCallback safe across concurrent submit_set_dns + detach!
    {
        struct TestBridge {
            std::atomic<int> wakes{0};
            auto notify() noexcept -> void { wakes.fetch_add(1, std::memory_order_relaxed); }
        };
        auto svc = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-b-h3");
        auto bridge = std::make_shared<TestBridge>();
        cli::tailscale_endpoint::WakeCallback wake_cb = [bridge]() noexcept { bridge->notify(); };
        svc->attach_dns01_wake(wake_cb);
        std::jthread t1([&] {
            for (int i = 0; i < 64; ++i)
                svc->submit_set_dns("node.ts.net", "tok", Clock::now() + std::chrono::seconds(1), [](auto) {});
        });
        std::jthread t2([&] {
            for (int i = 0; i < 32; ++i) { svc->attach_dns01_wake({}); svc->attach_dns01_wake(wake_cb); }
            svc->attach_dns01_wake({});
        });
        t1.join(); t2.join();
        int before = bridge->wakes.load();
        svc->submit_set_dns("node.ts.net", "after-detach", Clock::now() + std::chrono::seconds(1), [](auto) {});
        require(bridge->wakes.load() == before, "B-H3 detached WakeBridge not invoked after detach");
    }

    // B-M1: ScopedRegistryStaging abort preserves live endpoint; commit promotes & stale registration dtor is a no-op!
    {
        auto& reg = cli::tailscale_endpoint::EndpointRegistry::instance();
        auto s1 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-stage-test");
        auto s2 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-stage-test");
        auto s3 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-stage-test");
        std::optional<cli::tailscale_endpoint::EndpointRegistry::Registration> r1 = reg.register_endpoint("ts-stage-test", s1);
        {
            cli::tailscale_outbound::ScopedRegistryStaging aborted;
            auto r2 = reg.register_endpoint("ts-stage-test", s2);
            require(reg.find("ts-stage-test") == s1, "B-M1 staged candidate does not overwrite active entry before commit");
        }
        require(reg.find("ts-stage-test") == s1, "B-M1 aborted reload staging leaves live entry intact");
        std::optional<cli::tailscale_endpoint::EndpointRegistry::Registration> r3;
        {
            cli::tailscale_outbound::ScopedRegistryStaging committed;
            r3 = reg.register_endpoint("ts-stage-test", s3);
            require(reg.find("ts-stage-test") == s1, "B-M1 still active until commit()");
            committed.commit();
        }
        require(reg.find("ts-stage-test") == s3, "B-M1 commit() promotes staged entry");
        r1.reset();
        require(reg.find("ts-stage-test") == s3, "B-M1 stale generation dtor does not evict newer entry");
        r3.reset();
        require(reg.find("ts-stage-test") == nullptr, "B-M1 matching generation dtor unregisters cleanly");
    }

    // B-M12: Tailscale system=true is rejected as a userspace mesh outbound in prepare_one (uses make_system_service).
    {
        config::TailscaleEndpoint sys_ep{};
        sys_ep.l3.system = true;
        auto sys_srv = relay::Server::create_routing_only();
        require(sys_srv.has_value(), "routing server for B-M12");
        auto ok = cli::tailscale_outbound::prepare_one(**sys_srv, sys_ep, "ts-sys", nullptr);
        require(!ok.has_value(), "B-M12 reject Tailscale system=true in userspace prepare_one");
    }

    // B-M9: reanchor_search_response preserves CNAME targets, TXT/MX/A, class, RDATA decompression & NODATA SOA!
    {
        dns::Question exp_q{"svc.corp.internal", 1, 1};
        auto w = *dns::make_query(0x5555, exp_q);
        w[2] = 0x81; w[3] = 0x80; w[7] = 4; // 4 answers
        auto enc_name = [](std::string_view d) {
            auto q = *dns::make_query(0, {std::string(d), 1});
            return dns::Bytes(q.begin() + 12, q.end() - 4);
        };
        // 1) CNAME svc.corp.internal -> target.corp.internal (compressed suffix ptr 0xc0 0x10 -> "corp.internal")
        auto push_rr = [&](dns::Bytes const& owner, std::uint16_t type, std::uint16_t klass, dns::Bytes const& rdata) {
            w.insert(w.end(), owner.begin(), owner.end());
            w.insert(w.end(), {static_cast<std::uint8_t>(type >> 8), static_cast<std::uint8_t>(type),
                static_cast<std::uint8_t>(klass >> 8), static_cast<std::uint8_t>(klass), 0, 0, 0, 60,
                static_cast<std::uint8_t>(rdata.size() >> 8), static_cast<std::uint8_t>(rdata.size())});
            w.insert(w.end(), rdata.begin(), rdata.end());
        };
        push_rr({0xc0, 0x0c}, 5, 1, {6, 't', 'a', 'r', 'g', 'e', 't', 0xc0, 0x10});
        push_rr(enc_name("target.corp.internal"), 1, 1, {10, 88, 0, 42});
        push_rr({0xc0, 0x0c}, 16, 3 /*CH*/, {3, 'v', '=', '1'});
        push_rr({0xc0, 0x0c}, 15, 1, {0, 10, 4, 'm', 'a', 'i', 'l', 0xc0, 0x10});
        auto parsed = dns::parse_response(w, 0x5555, exp_q);
        require(parsed.has_value(), "B-M9 parse fixture");
        dns::QueryMessage orig_q{0x6666, 0x0100, dns::Question{"svc", 1, 1}, std::nullopt};
        auto re = cli::reanchor_search_response(*parsed, "svc.corp.internal", orig_q, 0x6666);
        require(re.has_value() && re->records.size() == 4, "B-M9 all 4 records preserved");
        require(re->records[0].name == "svc" && re->records[0].type == 5 && re->records[0].cname == "target.corp.internal",
                "B-M9 CNAME owner rewritten & compressed target decompressed");
        require(re->records[1].name == "target.corp.internal" && re->records[1].type == 1 &&
                re->wire[re->records[1].data_offset + 3] == 42,
                "B-M9 CNAME target A record owner NOT overwritten");
        require(re->records[2].name == "svc" && re->records[2].type == 16 && re->records[2].klass == 3 &&
                re->records[2].data_length == 4, "B-M9 TXT record & original class preserved");
        require(re->records[3].name == "svc" && re->records[3].type == 15 && re->records[3].data_length > 6,
                "B-M9 MX record preserved with decompressed exchange");
        // NODATA SOA preservation
        auto nodata_w = build_dns_reply(*dns::make_query(0x7777, exp_q), std::nullopt, 28, 0);
        auto nodata_p = dns::parse_response(nodata_w, 0x7777, exp_q);
        require(nodata_p.has_value(), "B-M9 parse NODATA");
        auto re_nd = cli::reanchor_search_response(*nodata_p, "svc.corp.internal",
            dns::QueryMessage{0x8888, 0x0100, dns::Question{"svc", 28, 1}, std::nullopt}, 0x8888);
        require(re_nd.has_value() && re_nd->rcode == 0 && re_nd->records.size() == 1 &&
                re_nd->records[0].type == 6 && re_nd->records[0].section == dns::Section::authority,
                "B-M9 NODATA SOA authority preserved");
    }

    // Clean shutdown
    server->reset();
    ts_srv.stop();
    mock_dns.stop();
    tailscale_r2_b2_detail::run_tailscale_r2_b2_tests(env.cert_pem, env.key_pem, require, run_dns_query);
    std::cout << "tailscale-zero-pin-loopback-unit: PASS\n";
    return 0;
}
