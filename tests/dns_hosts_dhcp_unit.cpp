import std;
import capy;
import corosio;
import proxy.v4;
import config;
import cli.dns_transports;
import dns.corosio_query;
import dns.corosio_resolver;
import dns.dhcp_upstream;
import dns.input_budget;
import dns.local_config;
import dns.message;
import dns.message_program;
import dns.quic_query;
import dns.tls_query;
import tls.certificate_trust;
import tls.profiles;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); }
    }
}

int main() {
    // 1. System trust bundle fallback works with empty ca-file.
    auto trust = tls::load_system_trust_bundle();
    require(trust.has_value(), "system trust bundle");
    auto tls_profile = tls::ClientProfile::load("example.com", "");
    require(tls_profile.has_value(), "tls profile with system CA fallback");

    std::random_device rd;
    auto const run_tag = std::format("{}_{:08x}_{:08x}", std::chrono::steady_clock::now().time_since_epoch().count(), rd(), rd());
    // 2. Config parsing for hosts, dhcp, mdns, DoH/DoT without ca-file, and detoured plain DNS.
    auto hosts_path = std::filesystem::temp_directory_path() / ("nexus_dns_hosts_" + run_tag + ".txt");
    {
        std::ofstream out(hosts_path);
        out << "192.0.2.55 app.localtest app-alias.localtest\n";
        out << "2001:db8::55 v6.localtest\n";
    }
    std::string kdl = std::format(R"kdl(
schema-version 1
role "client"
inbounds {{
    inbound "socks" type="socks5" {{
        listen host="127.0.0.1" port=1080
        authentication "none"
    }}
}}
outbounds {{
    outbound "direct" type="direct"
    outbound "proxy" type="socks5" {{
        server host="127.0.0.1" port=1081
        udp #true
    }}
}}
dns {{
    servers {{
        server "h" type="hosts" file="{}" {{
            entry host="inline.example" ip="198.51.100.7,2001:db8::7"
        }}
        server "d" type="dhcp" interface="eth0"
        server "m" type="mdns" interface="wlan0"
        server "doh" type="https" host="1.1.1.1" server-name="cloudflare-dns.com" path="/dns-query"
        server "plain-detour" type="udp" host="8.8.8.8" port=53 detour="proxy"
    }}
    final "h"
}}
routing {{
    final "proxy"
}}
)kdl", hosts_path.string());

    auto cfg = config::parse_kdl(kdl);
    require(cfg.has_value(), cfg ? "" : cfg.error());
    require(cfg->dns && cfg->dns->servers.size() == 5, "5 DNS servers parsed");
    require(cfg->dns->servers[0].kind == config::DnsServerKind::hosts, "hosts kind");
    require(cfg->dns->servers[1].kind == config::DnsServerKind::dhcp, "dhcp kind");
    require(cfg->dns->servers[2].kind == config::DnsServerKind::mdns, "mdns kind");
    require(cfg->dns->servers[3].upstream && cfg->dns->servers[3].upstream->tls && cfg->dns->servers[3].upstream->tls->ca_file.empty(), "empty ca_file");
    require(cfg->dns->servers[4].upstream && cfg->dns->servers[4].upstream->detour == std::optional<std::string>("proxy"), "detour proxy");

    // 3. Transport preparation + executing hosts queries (A, AAAA, NODATA, NXDOMAIN) + mDNS non-.local fast NXDOMAIN.
    auto transports = cli::prepare_dns_transports(*cfg);
    std::filesystem::remove(hosts_path);
    require(transports.has_value() && transports->size() == 5, transports ? "5 transports" : transports.error());
    require((*transports)[0] != nullptr && (*transports)[1] != nullptr && (*transports)[2] != nullptr, "extra transports prepared");

    corosio::io_context io;
    auto run_query = [&](std::size_t idx, std::string name, std::uint16_t type) {
        std::optional<std::expected<dns::Response, dns::detail::UdpError>> outcome;
        auto& qfn = *(*transports)[idx];
        auto task = [&]() -> capy::task<> {
            dns::QueryMessage msg{42, 0x0100, {name, type}, std::nullopt};
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            outcome = co_await qfn(io, corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 53),
                msg, 42, deadline, dns::default_upstream_receive_budget(), {});
        };
        capy::run_async(io.get_executor())(task());
        io.run();
        io.restart();
        require(outcome.has_value(), "query completed");
        return std::move(*outcome);
    };

    auto r1 = run_query(0, "inline.example", 1), r2 = run_query(0, "v6.localtest", 28), r3 = run_query(0, "app-alias.localtest", 28);
    auto r4 = run_query(0, "missing.localtest", 1), r5 = run_query(2, "example.com", 1);
    require(r1 && r1->rcode == 0 && r1->records.size() == 1 && r2 && r2->rcode == 0 && r2->records.size() == 1, "hosts inline A and file AAAA");
    require(r3 && r3->rcode == 0 && r3->records.size() == 1 &&
            r3->records.front().section == dns::Section::authority && r3->records.front().type == 6,
            "hosts NODATA has only an authority SOA");
    require(r4 && r4->rcode == 3, "missing hosts name returns NXDOMAIN");
    require(r5 && r5->rcode == 3, "non-.local mDNS query returns NXDOMAIN");

    // 3. Batch 169: DoQ/DoT stop_quic_queries/stop_tls_queries complete pending queries < 500ms
    {
        auto quic_q = dns::make_quic_query("example.com", "", {});
        auto tls_q = dns::make_tls_query("example.com", "", {});
        require(quic_q.has_value() && tls_q.has_value(), "create DoQ & DoT query transports");
        corosio::io_context stop_io;
        bool q_done = false, t_done = false;
        auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        dns::QueryMessage msg{99, 0x0100, {"stop.test", 1}, std::nullopt};
        auto unreach = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 65432);
        std::stop_source ss;
        auto run_q = [&]() -> capy::task<> {
            (void)co_await (*quic_q)(stop_io, unreach, msg, 99, dl, dns::default_upstream_receive_budget(), ss.get_token());
            q_done = true;
        };
        auto run_t = [&]() -> capy::task<> {
            (void)co_await (*tls_q)(stop_io, unreach, msg, 99, dl, dns::default_upstream_receive_budget(), ss.get_token());
            t_done = true;
        };
        capy::run_async(stop_io.get_executor())(run_q());
        capy::run_async(stop_io.get_executor())(run_t());
        auto t0 = std::chrono::steady_clock::now();
        stop_io.run_for(std::chrono::milliseconds(25));
        dns::stop_quic_queries(stop_io);
        dns::stop_tls_queries(stop_io);
        ss.request_stop();
        stop_io.restart();
        stop_io.run_for(std::chrono::milliseconds(450));
        auto elapsed = std::chrono::steady_clock::now() - t0;
        require(q_done && t_done && elapsed < std::chrono::milliseconds(500), "DoQ & DoT abort cleanly under 500ms");
    }

    // 4. Batch 169: stop_system_local_snapshots + lazy restart
    {
        auto s1 = dns::system_local_snapshots().acquire();
        require(static_cast<bool>(s1), "initial local snapshot");
        dns::stop_system_local_snapshots();
        auto s2 = dns::system_local_snapshots().acquire();
        require(static_cast<bool>(s2), "local snapshot restarts cleanly after stop");
        dns::stop_system_local_snapshots();
    }

    // 5. DoT dead reused connection 2s liveness timeout + 1-shot retry & DNS exchange failure classification.
    {
        require(!dns::should_warn_resolve_error(dns::detail::ResolveError::canceled) && !dns::should_warn_resolve_error(dns::detail::ResolveError::policy_rejected) &&
            !dns::should_warn_resolve_error(dns::detail::ResolveError::policy_dropped) && !dns::should_warn_resolve_error(dns::detail::ResolveError::no_data) &&
            !dns::should_warn_resolve_error(dns::detail::ResolveError::name_not_found), "skip expected resolve errors");
        require(dns::should_warn_resolve_error(dns::detail::ResolveError::transport) && dns::should_warn_resolve_error(dns::detail::ResolveError::timeout) &&
            dns::describe_resolve_error(dns::detail::ResolveError::timeout) == "timeout", "warn on transport/timeout");

        struct FakeDotStream {
            bool blackhole_second = false, canceled = false;
            int sends = 0;
            capy::async_event wake;
            std::deque<std::uint8_t> rx;
            explicit FakeDotStream(bool bh) : blackhole_second(bh) {}
            auto start(std::chrono::steady_clock::time_point) -> capy::task<bool> { co_return true; }
            auto send(std::span<std::uint8_t const> bytes, std::chrono::steady_clock::time_point) -> capy::task<bool> {
                if (++sends >= 2 && blackhole_second) co_return true;
                if (bytes.size() < 14) co_return false;
                if (!blackhole_second && (bytes[12] != 0 || bytes[13] != 0)) co_return false; // retry after OPT blackhole must omit OPT
                std::vector<std::uint8_t> resp(bytes.begin() + 2, bytes.end());
                resp[2] = 0x81; resp[3] = 0x80;
                rx.push_back(static_cast<std::uint8_t>(resp.size() >> 8)); rx.push_back(static_cast<std::uint8_t>(resp.size()));
                rx.insert(rx.end(), resp.begin(), resp.end()); wake.set(); co_return true;
            }
            auto read(std::span<std::uint8_t> out) -> capy::task<std::size_t> {
                while (rx.empty() && !canceled) { wake.clear(); auto [ec] = co_await wake.wait(); if (ec) co_return 0; }
                if (canceled && rx.empty()) co_return 0;
                auto n = std::min(out.size(), rx.size());
                for (std::size_t i = 0; i < n; ++i) { out[i] = rx.front(); rx.pop_front(); }
                co_return n;
            }
            auto cancel() noexcept -> void { canceled = true; wake.set(); }
        };
        auto opens = std::make_shared<int>(0);
        auto dot = dns::make_routed_tls_query([opens](corosio::io_context&, corosio::endpoint) -> dns::TlsDnsStream {
            int n = ++(*opens);
            return pro::make_proxy<dns::TlsDnsStreamFacade, FakeDotStream>(n == 1);
        }, std::chrono::seconds(2));
        require(dot.has_value(), "create routed DoT query");
        corosio::io_context dot_io;
        auto ep = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 853);
        dns::QueryMessage q{0x1234, 0x0100, {"liveness.test", 1}, std::nullopt};
        bool ok1 = false, ok2 = false;
        std::chrono::milliseconds retry_ms{0};
        auto run_dot = [&]() -> capy::task<> {
            auto r1 = co_await (*dot)(dot_io, ep, q, 0x1234, std::chrono::steady_clock::now() + std::chrono::seconds(5),
                dns::default_upstream_receive_budget(), {});
            ok1 = r1.has_value() && r1->rcode == 0;
            auto t0 = std::chrono::steady_clock::now();
            auto r2 = co_await (*dot)(dot_io, ep, q, 0x1235, t0 + std::chrono::seconds(8),
                dns::default_upstream_receive_budget(), {});
            retry_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0);
            ok2 = r2.has_value() && r2->rcode == 0;
            dns::stop_tls_queries(dot_io);
        };
        capy::run_async(dot_io.get_executor())(run_dot());
        dot_io.run();
        require(ok1 && ok2 && *opens == 2 && retry_ms >= std::chrono::milliseconds(1800) && retry_ms < std::chrono::milliseconds(6000),
            "DoT reused connection blackhole triggers 2s liveness timeout and 1-shot retry");
    }

    // 6. DoT RFC 7828 EDNS0 TCP Keepalive negotiation, stripping, timeout=0 non-reuse, custom idle expiry, and ECS preservation.
    {
        struct KeepaliveDotStream {
            std::shared_ptr<int> saw_keepalive_opt;
            std::uint16_t reply_timeout_units = 0;
            bool add_padding = false, echo_ecs = false, canceled = false;
            capy::async_event wake;
            std::deque<std::uint8_t> rx;
            KeepaliveDotStream(std::shared_ptr<int> saw, std::uint16_t units, bool pad, bool ecs)
                : saw_keepalive_opt(std::move(saw)), reply_timeout_units(units), add_padding(pad), echo_ecs(ecs) {}
            auto start(std::chrono::steady_clock::time_point) -> capy::task<bool> { co_return true; }
            auto send(std::span<std::uint8_t const> bytes, std::chrono::steady_clock::time_point) -> capy::task<bool> {
                if (bytes.size() < 14) co_return false;
                auto parsed = dns::parse_query(bytes.subspan(2));
                if (!parsed || !parsed->edns) co_return false;
                bool has_ka = false; dns::Bytes ecs_data;
                for (auto const& opt : parsed->edns->options) {
                    if (opt.code == dns::edns_option_tcp_keepalive && opt.data.empty()) has_ka = true;
                    if (opt.code == 8) ecs_data = opt.data;
                }
                if (has_ka) ++(*saw_keepalive_opt);
                auto base = dns::make_query(parsed->id, parsed->question);
                if (!base) co_return false;
                (*base)[2] = 0x81; (*base)[3] = 0x80; (*base)[10] = 0x00; (*base)[11] = 0x01;
                dns::Bytes rdata;
                if (echo_ecs && !ecs_data.empty()) {
                    rdata.insert(rdata.end(), {0, 8, static_cast<std::uint8_t>(ecs_data.size() >> 8), static_cast<std::uint8_t>(ecs_data.size())});
                    rdata.insert(rdata.end(), ecs_data.begin(), ecs_data.end());
                }
                rdata.insert(rdata.end(), {0, 11, 0, 2, static_cast<std::uint8_t>(reply_timeout_units >> 8), static_cast<std::uint8_t>(reply_timeout_units)});
                if (add_padding) rdata.insert(rdata.end(), {0, 12, 0, 4, 0, 0, 0, 0});
                base->insert(base->end(), {0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, static_cast<std::uint8_t>(rdata.size() >> 8), static_cast<std::uint8_t>(rdata.size())});
                base->insert(base->end(), rdata.begin(), rdata.end());
                rx.push_back(static_cast<std::uint8_t>(base->size() >> 8)); rx.push_back(static_cast<std::uint8_t>(base->size()));
                rx.insert(rx.end(), base->begin(), base->end()); wake.set(); co_return true;
            }
            auto read(std::span<std::uint8_t> out) -> capy::task<std::size_t> {
                while (rx.empty() && !canceled) { wake.clear(); auto [ec] = co_await wake.wait(); if (ec) co_return 0; }
                if (canceled && rx.empty()) co_return 0;
                auto n = std::min(out.size(), rx.size());
                for (std::size_t i = 0; i < n; ++i) { out[i] = rx.front(); rx.pop_front(); }
                co_return n;
            }
            auto cancel() noexcept -> void { canceled = true; wake.set(); }
        };

        // 6a. Server advertises timeout=0 + EDNS0 Padding to a non-EDNS caller -> synthesized OPT stripped & reuse disabled.
        {
            auto opens = std::make_shared<int>(0), saw_ka = std::make_shared<int>(0);
            auto dot = dns::make_routed_tls_query([opens, saw_ka](corosio::io_context&, corosio::endpoint) -> dns::TlsDnsStream {
                ++(*opens); return pro::make_proxy<dns::TlsDnsStreamFacade, KeepaliveDotStream>(saw_ka, 0, true, false);
            }, std::chrono::seconds(2));
            require(dot.has_value(), "create keepalive=0 DoT query");
            corosio::io_context ka_io;
            auto ep = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 853);
            dns::QueryMessage q{0x2201, 0x0100, {"ka0.test", 1}, std::nullopt};
            bool ok = false;
            auto run_ka0 = [&]() -> capy::task<> {
                auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
                auto r1 = co_await (*dot)(ka_io, ep, q, 0x2201, dl, dns::default_upstream_receive_budget(), {});
                auto r2 = co_await (*dot)(ka_io, ep, q, 0x2202, dl, dns::default_upstream_receive_budget(), {});
                ok = r1 && r2 && !r1->edns && !r2->edns && r1->records.empty() && r2->records.empty();
                dns::stop_tls_queries(ka_io);
            };
            capy::run_async(ka_io.get_executor())(run_ka0()); ka_io.run();
            require(ok && *saw_ka == 2 && *opens == 2, "DoT timeout=0 strips synthesized OPT/padding and disables reuse");
        }

        // 6b. Server advertises timeout=20 (2s -> 1.8s effective) with ECS -> ECS preserved, option 11 stripped, expires after 1.8s.
        {
            auto opens = std::make_shared<int>(0), saw_ka = std::make_shared<int>(0);
            auto dot = dns::make_routed_tls_query([opens, saw_ka](corosio::io_context&, corosio::endpoint) -> dns::TlsDnsStream {
                ++(*opens); return pro::make_proxy<dns::TlsDnsStreamFacade, KeepaliveDotStream>(saw_ka, 20, false, true);
            }, std::chrono::seconds(2));
            require(dot.has_value(), "create keepalive=20 DoT query");
            corosio::io_context ka_io;
            auto ep = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 853);
            dns::QueryMessage q{0x2301, 0x0100, {"ka20.test", 1}, dns::QueryEdns{1232, 0, false, {{8, {0, 1, 24, 0, 198, 51, 100}}}}};
            bool ok = false; int opens_after_2 = 0, opens_after_reap = 0;
            auto run_ka20 = [&]() -> capy::task<> {
                auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
                auto r1 = co_await (*dot)(ka_io, ep, q, 0x2301, dl, dns::default_upstream_receive_budget(), {});
                auto r2 = co_await (*dot)(ka_io, ep, q, 0x2302, dl, dns::default_upstream_receive_budget(), {});
                opens_after_2 = *opens;
                dns::reap_idle_tls_queries(ka_io, std::chrono::steady_clock::now() + std::chrono::milliseconds(1900));
                auto r3 = co_await (*dot)(ka_io, ep, q, 0x2303, dl, dns::default_upstream_receive_budget(), {});
                opens_after_reap = *opens;
                ok = r1 && r2 && r3 && r1->edns && r1->edns->option_count == 1 && dns::validate_response_ecs(q, *r1).has_value();
                dns::stop_tls_queries(ka_io);
            };
            capy::run_async(ka_io.get_executor())(run_ka20()); ka_io.run();
            require(ok && *saw_ka == 3 && opens_after_2 == 1 && opens_after_reap == 2,
                "DoT keepalive=20 preserves ECS, strips option 11, reuses before 1.8s, and evicts after 1.8s");
        }

        // 6c. EDNS-intolerant DoT server returns header-only (QDCOUNT=0) or full FORMERR -> 1-shot retry without OPT & sticky disable;
        //     also mismatched-question response with TIMEOUT=0 must NOT retire subsequent queries on the connection.
        {
            struct EdgeDotStream {
                std::shared_ptr<int> saw_edns, saw_plain;
                int mode = 0, seq = 0; // 0=FORMERR+OPT, 1=hdr FORMERR, 2=bad-q TIMEOUT=0, 3=caller EDNS0, 4=qless+OPT, 5=silent EDNS drop, 6=650ms timely reply
                bool canceled = false; capy::async_event wake; std::deque<std::uint8_t> rx;
                std::optional<std::chrono::steady_clock::time_point> delay_until;
                EdgeDotStream(std::shared_ptr<int> e, std::shared_ptr<int> p, int m) : saw_edns(std::move(e)), saw_plain(std::move(p)), mode(m) {}
                auto start(std::chrono::steady_clock::time_point) -> capy::task<bool> { co_return true; }
                auto send(std::span<std::uint8_t const> bytes, std::chrono::steady_clock::time_point) -> capy::task<bool> {
                    if (bytes.size() < 14) co_return false;
                    auto parsed = dns::parse_query(bytes.subspan(2)); if (!parsed) co_return false;
                    ++seq; dns::Bytes resp;
                    if (mode == 2 && seq == 1) {
                        auto wrong = dns::make_query(parsed->id, {"wrong.test", 1}); if (!wrong) co_return false;
                        (*wrong)[2] = 0x81; (*wrong)[3] = 0x80; (*wrong)[10] = 0; (*wrong)[11] = 1;
                        wrong->insert(wrong->end(), {0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 6, 0, 11, 0, 2, 0, 0});
                        resp = std::move(*wrong);
                    } else if (parsed->edns && mode != 2 && mode != 6 && (mode != 3 || std::ranges::any_of(parsed->edns->options, [](auto const& o){ return o.code == dns::edns_option_tcp_keepalive; }))) {
                        ++(*saw_edns);
                        if (mode == 5) co_return true; // silent blackhole of EDNS keepalive
                        if (mode == 1) {
                            resp = {static_cast<std::uint8_t>(parsed->id >> 8), static_cast<std::uint8_t>(parsed->id), 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0};
                        } else if (mode == 4) {
                            resp = {static_cast<std::uint8_t>(parsed->id >> 8), static_cast<std::uint8_t>(parsed->id), 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 1,
                                    0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0}; // questionless FORMERR + OPT
                        } else {
                            auto r = dns::make_query(parsed->id, parsed->question); if (!r) co_return false;
                            (*r)[2] = 0x81; (*r)[3] = 0x81; (*r)[10] = 0; (*r)[11] = 1;
                            r->insert(r->end(), {0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0}); resp = std::move(*r);
                        }
                    } else {
                        if (mode == 3 && !(parsed->edns && parsed->edns->options.size() == 1 && parsed->edns->options[0].code == 65001 && parsed->edns->options[0].data == dns::Bytes{0xca, 0xfe}))
                            co_return false;
                        ++(*saw_plain);
                        auto r = dns::make_query(parsed->id, parsed->question); if (!r) co_return false;
                        (*r)[2] = 0x81; (*r)[3] = 0x80;
                        if (mode == 3) { (*r)[10] = 0; (*r)[11] = 1; r->insert(r->end(), {0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0}); }
                        resp = std::move(*r);
                        if (mode == 6) delay_until = std::chrono::steady_clock::now() + std::chrono::milliseconds(650);
                    }
                    rx.push_back(static_cast<std::uint8_t>(resp.size() >> 8)); rx.push_back(static_cast<std::uint8_t>(resp.size()));
                    rx.insert(rx.end(), resp.begin(), resp.end()); wake.set(); co_return true;
                }
                auto read(std::span<std::uint8_t> out) -> capy::task<std::size_t> {
                    while (rx.empty() && !canceled) { wake.clear(); auto [ec] = co_await wake.wait(); if (ec) co_return 0; }
                    if (delay_until && !canceled) { wake.clear(); (void)co_await corosio::timeout(wake.wait(), *delay_until); delay_until.reset(); }
                    if (canceled && rx.empty()) co_return 0;
                    auto n = std::min(out.size(), rx.size());
                    for (std::size_t i = 0; i < n; ++i) { out[i] = rx.front(); rx.pop_front(); } co_return n;
                }
                auto cancel() noexcept -> void { canceled = true; wake.set(); }
            };
            for (int mode : {0, 1, 3, 4}) {
                auto saw_edns = std::make_shared<int>(0), saw_plain = std::make_shared<int>(0);
                auto dot = dns::make_routed_tls_query([saw_edns, saw_plain, mode](corosio::io_context&, corosio::endpoint) -> dns::TlsDnsStream {
                    return pro::make_proxy<dns::TlsDnsStreamFacade, EdgeDotStream>(saw_edns, saw_plain, mode);
                }, std::chrono::seconds(2));
                require(dot.has_value(), "create no-edns DoT query");
                corosio::io_context ne_io; auto ep = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 853);
                std::optional<dns::QueryEdns> q_edns; if (mode == 3) q_edns = dns::QueryEdns{1232, 0, false, {{65001, {0xca, 0xfe}}, {11, {0, 5}}}};
                dns::QueryMessage q{0x2401, 0x0100, {"noedns.test", 1}, std::move(q_edns)}; bool ok = false;
                auto run_ne = [&]() -> capy::task<> {
                    auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
                    auto r1 = co_await (*dot)(ne_io, ep, q, 0x2401, dl, dns::default_upstream_receive_budget(), {});
                    auto r2 = co_await (*dot)(ne_io, ep, q, 0x2402, dl, dns::default_upstream_receive_budget(), {});
                    ok = r1 && r2 && r1->rcode == 0 && r2->rcode == 0 && (mode == 3 ? (r1->edns && r2->edns) : (!r1->edns && !r2->edns));
                    dns::stop_tls_queries(ne_io);
                };
                capy::run_async(ne_io.get_executor())(run_ne()); ne_io.run();
                require(ok && *saw_edns == 1 && *saw_plain == 2, "DoT FORMERR (with/without OPT & caller EDNS0) falls back cleanly");
            }
            for (int mode : {2, 5, 6}) {
                auto opens = std::make_shared<int>(0), saw_e = std::make_shared<int>(0), saw_p = std::make_shared<int>(0);
                auto dot = dns::make_routed_tls_query([opens, saw_e, saw_p, mode](corosio::io_context&, corosio::endpoint) -> dns::TlsDnsStream {
                    ++(*opens); return pro::make_proxy<dns::TlsDnsStreamFacade, EdgeDotStream>(saw_e, saw_p, mode);
                }, std::chrono::seconds(2));
                require(dot.has_value(), "create edge DoT query");
                corosio::io_context br_io; auto ep = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 853);
                dns::QueryMessage q{0x2410, 0x0100, {"good.test", 1}, std::nullopt}; bool ok = false;
                auto run_br = [&]() -> capy::task<> {
                    auto now = std::chrono::steady_clock::now();
                    auto dl1 = now + (mode == 5 ? std::chrono::milliseconds(200) : mode == 6 ? std::chrono::milliseconds(1000) : std::chrono::seconds(4));
                    auto r1 = co_await (*dot)(br_io, ep, q, 0x2410, dl1, dns::default_upstream_receive_budget(), {});
                    auto elapsed1 = std::chrono::steady_clock::now() - now;
                    if (mode == 6) ok = r1 && r1->rcode == 0 && *opens == 1;
                    else {
                        auto r2 = co_await (*dot)(br_io, ep, q, 0x2411, std::chrono::steady_clock::now() + std::chrono::seconds(4), dns::default_upstream_receive_budget(), {});
                        ok = !r1 && r1.error() == (mode == 5 ? dns::detail::UdpError::timeout : dns::detail::UdpError::protocol) && (mode != 5 || elapsed1 >= std::chrono::milliseconds(170)) && r2 && r2->rcode == 0;
                    }
                    dns::stop_tls_queries(br_io);
                };
                capy::run_async(br_io.get_executor())(run_br()); br_io.run();
                require(ok && (mode != 2 || *opens == 1) && (mode != 5 || (*saw_e == 1 && *saw_p == 1)), "DoT edge deadline, silent-drop opt-11 disable & bad-q reuse");
            }
        }

        // 6d. EDNSv1/BADVERS keepalive ignored; OPT removal preserves post-OPT opaque RDATA with pointer-like bytes into OPT & retargets OPT root ptr.
        {
            auto base = dns::make_query(0x2501, {"optptr.test", 1});
            require(base.has_value(), "make_query optptr");
            (*base)[2] = 0x81; (*base)[3] = 0x80;
            (*base)[10] = 0x00; (*base)[11] = 0x03; // ARCOUNT=3: OPT, opaque RR after OPT, TXT pointing at OPT root
            auto const opt_off = static_cast<std::uint8_t>(base->size());
            base->insert(base->end(), {0x00, 0x00, 41, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 11, 0x00, 0x02, 0x00, 0x0a});
            // Post-OPT unknown opaque RR (type 65530) whose RDATA contains {0x02, 0xc0, opt_off, 0xff} mimicking a ptr into removed OPT.
            base->insert(base->end(), {0xc0, 0x0c, 0xff, 0xfa, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 0x02, 0xc0, opt_off, 0xff});
            // Post-OPT TXT whose owner NAME points directly to OPT's root label at opt_off.
            base->insert(base->end(), {0xc0, opt_off, 0x00, 16, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 3, 'a', 'b', 'c'});
            auto parsed = dns::parse_response(*base, 0x2501, {"optptr.test", 1});
            require(parsed.has_value(), "parse response with post-OPT opaque RR & ptr to OPT root");
            auto ka = dns::strip_response_tcp_keepalive(*parsed, 0x2501, {"optptr.test", 1}, true, true);
            require(ka.has_value() && ka->present && ka->timeout == std::chrono::milliseconds(1000), "strip OPT + keepalive");
            require(!parsed->edns && parsed->records.size() == 2 && parsed->records[1].name == ".", "OPT root ptr retargeted");
            auto const& r0 = parsed->records[0];
            std::array<std::uint8_t, 4> want_rdata{0x02, 0xc0, opt_off, 0xff};
            require(r0.data_length == 4 && std::ranges::equal(std::span(parsed->wire).subspan(r0.data_offset, 4), want_rdata),
                "post-OPT opaque binary RDATA untouched during OPT removal");
            auto v1 = *base; v1[opt_off + 6] = 1; // EDNS version = 1
            auto p_v1 = dns::parse_response(v1, 0x2501, {"optptr.test", 1});
            require(p_v1 && !dns::strip_response_tcp_keepalive(*p_v1, 0x2501, {"optptr.test", 1}, false, true)->present, "ignore EDNSv1 keepalive");
            auto badvers = *base; badvers[opt_off + 5] = 1; // extended rcode = 1 => BADVERS (16)
            auto p_bv = dns::parse_response(badvers, 0x2501, {"optptr.test", 1});
            require(p_bv && !dns::strip_response_tcp_keepalive(*p_bv, 0x2501, {"optptr.test", 1}, false, true)->present, "ignore BADVERS keepalive");
            auto unsol_ecs = *base; unsol_ecs[opt_off + 10] = 8; unsol_ecs[opt_off + 12] = 8; unsol_ecs[opt_off + 14] = 4; // ECS(8) len=4
            unsol_ecs.insert(unsol_ecs.begin() + opt_off + 17, {0x00, 0x00});
            auto p_ecs = dns::parse_response(unsol_ecs, 0x2501, {"optptr.test", 1});
            require(p_ecs && !dns::strip_response_tcp_keepalive(*p_ecs, 0x2501, {"optptr.test", 1}, true, true), "reject unsolicited ECS before stripping synthesized OPT");
        }
    }

    // 7. DHCP DNS per-lease retention (>24h, expire never, independent TTLs, A->B->A non-rearm, dhclient expire).
    {
        using Clock = std::chrono::steady_clock;
        auto parsed_flat = dns::parse_dhcp_lease_text("DNS=192.0.2.10\nLIFETIME_SEC=45\n"), no_ttl_flat = dns::parse_dhcp_lease_text("DNS=192.0.2.11\n");
        auto bad_never = dns::parse_dhcp_lease_text("lease {\n  interface \"eth0\";\n  option domain-name-servers 192.0.2.12;\n  expire never\n}\n");
        require(parsed_flat.size() == 1 && parsed_flat[0].has_explicit_ttl && parsed_flat[0].lease_ttl_seconds == 45 && no_ttl_flat.size() == 1 && no_ttl_flat[0].lease_stamp != 0 && !no_ttl_flat[0].lease_unlimited && (bad_never.size() == 1 && !bad_never[0].lease_unlimited && bad_never[0].expire_epoch_seconds == std::optional<std::int64_t>(0)),
            "LIFETIME_SEC applies to earlier DNS, no-TTL flat DNS carries non-zero finite stamp, and semicolon-less expire never is rejected");
        auto lease_path = std::filesystem::temp_directory_path() / ("nexus_dns_dhclient_" + run_tag + ".leases");
        {
            std::ofstream out(lease_path);
            out << "lease {\n  interface \"eth0\";\n  option domain-name-servers 192.0.2.21;\n  expire\t3 2020/01/01 00:00:00;\n}\n"
                << "lease {\n  interface \"eth2\";\n  option domain-name-servers 192.0.2.23;\n  expire epoch 1577836800;\n}\n"
                << "lease {\n  interface \"eth3\";\n  option domain-name-servers 192.0.2.24;\n  expire; # bare comment\n}\n"
                << "lease {\n  interface \"wlan0\";\n  option domain-name-servers 192.0.2.21;\n  expire 4 2099/01/01 00:00:00;\n}\n"
                << "lease {\n  interface \"eth1\";\n  option domain-name-servers 192.0.2.22;\n  option dhcp-lease-time 1;\n  expire\tnever;\n}\n"
                << "lease6 {\n  interface \"eth6\";\n  ia-na \"x\" {\n    starts 1577836800;\n    iaaddr 2001:db8::1 {\n      starts 1577836800;\n      max-life 3600;\n    }\n  }\n  option dhcp6.name-servers 2001:db8::53;\n}\n";
        }
        std::string lease_s = lease_path.string(); std::array<std::string_view, 1> paths{lease_s}; bool eth6_ae = false, eth1_ae = false;
        auto eth0_svrs = dns::discover_dhcp_dns_servers(paths, "eth0"), eth2_svrs = dns::discover_dhcp_dns_servers(paths, "eth2");
        auto eth3_svrs = dns::discover_dhcp_dns_servers(paths, "eth3"), wlan0_svrs = dns::discover_dhcp_dns_servers(paths, "wlan0");
        auto eth6_svrs = dns::discover_dhcp_dns_servers(paths, "eth6", &eth6_ae), all_svrs = dns::discover_dhcp_dns_servers(paths);
        std::filesystem::remove(lease_path);
        require(eth0_svrs.empty() && eth2_svrs.empty() && eth3_svrs.empty() && eth6_svrs.empty() && eth6_ae && wlan0_svrs.size() == 1 && wlan0_svrs[0].lease_ttl_seconds > 86400u && !wlan0_svrs[0].lease_unlimited, "expired v4/v6 max-life rejected with authoritative_empty and >24h lease preserves TTL");
        require(all_svrs.size() == 2 && all_svrs[0].address.bytes[3] == 21 && all_svrs[1].lease_unlimited, "expired eth0 does not shadow live wlan0 and tab expire never marks unlimited");
        { std::ofstream out(lease_path); out << "lease {\n  interface \"eth0\";\n  option domain-name-servers 192.0.2.25;\n  option dhcp-lease-time 60;\n}\nlease {\n  interface \"eth1\";\n  fixed-address 10.0.0.2;\n}\n"; }
        auto shared_svrs = dns::discover_dhcp_dns_servers(paths, "eth0"), eth1_none = dns::discover_dhcp_dns_servers(paths, "eth1", &eth1_ae);
        std::filesystem::remove(lease_path);
        require(shared_svrs.empty() && eth1_none.empty() && eth1_ae, "non-DNS lease on eth1 prevents shared-file mtime refresh and marks authoritative empty");
        { std::ofstream out(lease_path); out << "lease {\n  interface \"eth0\";\n  option domain-name-servers 192.0.2.26;\n  expire never;\n}\nlease {\n  interface \"eth"; }
        bool partial_ae = false, partial_fail = false, flat_ae = false, flat_fail = false; auto partial_svrs = dns::discover_dhcp_dns_servers(paths, "eth0", &partial_ae, &partial_fail);
        { std::ofstream out(lease_path); out << "DNS=192.0.2.27\nLIFETIME_SEC="; }
        auto flat_trunc = dns::discover_dhcp_dns_servers(paths, {}, &flat_ae, &flat_fail); std::filesystem::remove(lease_path);
        require(partial_svrs.empty() && !partial_ae && partial_fail && flat_trunc.empty() && !flat_ae && flat_fail, "truncated block/flat LIFETIME_SEC= suppress emission and flag partial_failure");
        auto mk_srv = [](std::uint8_t last, std::uint32_t ttl, std::uint64_t stamp, bool unlim = false) {
            dns::DhcpServerEntry e{}; e.address.size = 4; e.address.bytes = {192, 0, 2, last};
            e.lease_ttl_seconds = ttl; e.lease_stamp = stamp; e.lease_unlimited = unlim; return e;
        };
        dns::DhcpRetentionState st{}; auto t0 = Clock::now();
        std::array initial{mk_srv(10, 30, 111), mk_srv(20, 604800, 222), mk_srv(30, 3600, 333, true)};
        dns::reconcile_dhcp_retention(st, initial, t0); require(st.active.size() == 3, "3 leases active initially");
        dns::prune_dhcp_retention(st, t0 + std::chrono::seconds(35));
        require(st.active.size() == 2 && st.active[0].server.address.bytes[3] == 20 && st.active[1].server.address.bytes[3] == 30, "lease A expired independently");
        std::array only_b{mk_srv(20, 604800, 222)}, back_to_a{mk_srv(10, 30, 111)};
        dns::reconcile_dhcp_retention(st, only_b, t0 + std::chrono::seconds(40)); dns::reconcile_dhcp_retention(st, back_to_a, t0 + std::chrono::seconds(70));
        require(st.active.empty(), "A->B->A cannot rearm expired lease A");
        std::array long_bc{mk_srv(20, 604800, 222), mk_srv(30, 3600, 333, true)};
        dns::reconcile_dhcp_retention(st, long_bc, t0 + std::chrono::hours(48)); require(st.active.size() == 2, ">24h lease B and expire-never C remain active after 48h");
        dns::reconcile_dhcp_retention(st, {}, t0 + std::chrono::hours(48) + std::chrono::seconds(10));
        require(st.active.size() == 2 && !st.active[0].unlimited && !st.active[1].unlimited, "empty refresh bounds all >1h leases to 1h grace");
        dns::prune_dhcp_retention(st, t0 + std::chrono::hours(49) + std::chrono::seconds(15)); require(st.active.empty(), "1h grace expires");
        auto ep_e = mk_srv(40, 3600, 444); ep_e.expire_epoch_seconds = st.max_observed_utc + 100;
        st.active.push_back({ep_e, t0 + std::chrono::hours(50), false}); st.max_observed_utc += 200;
        dns::prune_dhcp_retention(st, t0 + std::chrono::hours(49)); require(st.active.empty(), "UTC expiry prunes retained lease");
        dns::reconcile_dhcp_retention(st, long_bc, t0 + std::chrono::hours(50));
        dns::reconcile_dhcp_retention(st, only_b, t0 + std::chrono::hours(50) + std::chrono::seconds(1), false, true);
        require(st.active.size() == 2 && !st.active[1].unlimited, "partial_failure preserves still-valid retained lease C alongside B with 1h grace");
        dns::reconcile_dhcp_retention(st, {}, t0 + std::chrono::hours(50) + std::chrono::seconds(2), true); require(st.active.empty(), "authoritative empty clears retained leases");
    }
    std::cout << "BATCH 166 EXTRA DNS TRANSPORTS UNIT TESTS PASSED\n"; return 0;
}
