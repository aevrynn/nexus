import std;
import capy;
import corosio;
import cli.dns_transports;
import policy.explain_query;
import config;
import dns.corosio_query;
import dns.corosio_resolver;
import dns.input_budget;
import dns.local_config;
import dns.message;
import dns.message_cache;
import dns.message_program;
import dns.policy;
import dns.predefined;
import dns.response_match;
import dns.reverse;
import platform.ip_address;
import relay;
import rules;
import rules.kdl_predicate;
import rules.regex;
import sniff.route_tcp;
import sniff.tcp;
import sniff.tls;

auto nexus_rule_explain(int argc, char** argv) -> int;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); }
    }

    auto make_tls_client_hello(std::string_view sni, std::vector<std::uint16_t> const& ciphers,
        std::vector<std::uint16_t> const& ext_types) -> std::vector<std::uint8_t> {
        auto push_u16 = [](std::vector<std::uint8_t>& out, std::uint16_t v) {
            out.push_back(static_cast<std::uint8_t>(v >> 8)); out.push_back(static_cast<std::uint8_t>(v & 0xff));
        };
        std::vector<std::uint8_t> exts;
        if (!sni.empty()) {
            push_u16(exts, 0); push_u16(exts, static_cast<std::uint16_t>(sni.size() + 5));
            push_u16(exts, static_cast<std::uint16_t>(sni.size() + 3));
            exts.push_back(0); push_u16(exts, static_cast<std::uint16_t>(sni.size()));
            exts.insert(exts.end(), sni.begin(), sni.end());
        }
        for (auto et : ext_types) { push_u16(exts, et); push_u16(exts, 0); }
        std::vector<std::uint8_t> body;
        push_u16(body, 0x0303); body.insert(body.end(), 32, 0x11); body.push_back(0);
        push_u16(body, static_cast<std::uint16_t>(ciphers.size() * 2));
        for (auto cs : ciphers) push_u16(body, cs);
        body.push_back(1); body.push_back(0);
        push_u16(body, static_cast<std::uint16_t>(exts.size()));
        body.insert(body.end(), exts.begin(), exts.end());
        std::vector<std::uint8_t> rec{22, 3, 1, 0, 0};
        auto hs_len = body.size() + 4;
        rec[3] = static_cast<std::uint8_t>(hs_len >> 8); rec[4] = static_cast<std::uint8_t>(hs_len & 0xff);
        rec.push_back(1); rec.push_back(static_cast<std::uint8_t>(body.size() >> 16));
        rec.push_back(static_cast<std::uint8_t>(body.size() >> 8)); rec.push_back(static_cast<std::uint8_t>(body.size() & 0xff));
        rec.insert(rec.end(), body.begin(), body.end());
        return rec;
    }

    auto run_hosts_query(dns::detail::ProtectedQuery const& qfn, corosio::io_context& io,
        std::string name, std::uint16_t type) -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
        dns::QueryMessage msg{42, 0x0100, {std::move(name), type}, std::nullopt};
        co_return co_await qfn(io, corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 53),
            msg, 42, std::chrono::steady_clock::now() + std::chrono::seconds(2), dns::default_upstream_receive_budget(), {});
    }

    auto run_msg_program(corosio::io_context& io, std::span<policy::DnsRule const> rules,
        std::span<dns::MessageUpstream const> upstreams, std::size_t fallback, dns::MessageCache* cache,
        std::string qname, std::uint16_t qtype, policy::DnsContext ctx, dns::ReverseCache* reverse = nullptr)
        -> capy::task<std::expected<dns::Bytes, dns::detail::ResolveError>> {
        dns::MessageProgram prog(io, rules, upstreams, fallback, cache, false, {}, nullptr, {}, reverse);
        dns::QueryMessage query{77, 0x0100, {std::move(qname), qtype}, std::nullopt};
        co_return co_await prog.run(std::move(query), std::chrono::steady_clock::now() + std::chrono::seconds(2), ctx);
    }

    template<class T>
    auto sync_run(corosio::io_context& io, capy::task<T> task) -> T {
        std::optional<T> out;
        auto wrapper = [](capy::task<T> t, std::optional<T>* dst) -> capy::task<> { *dst = co_await std::move(t); };
        capy::run_async(io.get_executor())(wrapper(std::move(task), &out));
        io.run(); io.restart();
        require(out.has_value(), "async task completed");
        return std::move(*out);
    }

    auto make_mock_a_upstream(std::atomic<unsigned>& hits, std::array<std::uint8_t, 4> ip)
        -> std::shared_ptr<dns::detail::ProtectedQuery const> {
        return std::make_shared<dns::detail::ProtectedQuery>([&hits, ip](corosio::io_context&, corosio::endpoint,
            dns::QueryMessage const& query, std::uint16_t id, std::chrono::steady_clock::time_point,
            dns::InputBudget&, std::stop_token) -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            ++hits;
            policy::PredefinedResponse def{.rcode = 0};
            if (query.question.type == 1) def.records.push_back({policy::ResponseSection::answer, "@", 1, 1, 60, {ip[0], ip[1], ip[2], ip[3]}});
            auto built = dns::predefined_response(def, query.question);
            if (!built) co_return std::unexpected(dns::detail::UdpError::protocol);
            auto wire = dns::encode_response(*built, id, {});
            if (!wire) co_return std::unexpected(dns::detail::UdpError::protocol);
            auto parsed = dns::parse_owned_response(std::move(*wire), id, query.question);
            if (!parsed) co_return std::unexpected(dns::detail::UdpError::protocol);
            co_return std::move(*parsed);
        });
    }

    auto make_mock_cname_upstream(std::atomic<unsigned>& hits) -> std::shared_ptr<dns::detail::ProtectedQuery const> {
        return std::make_shared<dns::detail::ProtectedQuery>([&hits](corosio::io_context&, corosio::endpoint,
            dns::QueryMessage const& query, std::uint16_t id, std::chrono::steady_clock::time_point,
            dns::InputBudget&, std::stop_token) -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            ++hits;
            policy::PredefinedResponse def{.rcode = 0};
            def.records.push_back({policy::ResponseSection::answer, "@", 5, 1, 120,
                {4, 'e', 'd', 'g', 'e', 3, 'c', 'd', 'n', 4, 't', 'e', 's', 't', 0}});
            def.records.push_back({policy::ResponseSection::answer, "edge.cdn.test", 1, 1, 60, {93, 184, 216, 34}});
            auto built = dns::predefined_response(def, query.question);
            if (!built) co_return std::unexpected(dns::detail::UdpError::protocol);
            auto wire = dns::encode_response(*built, id, {});
            if (!wire) co_return std::unexpected(dns::detail::UdpError::protocol);
            auto parsed = dns::parse_owned_response(std::move(*wire), id, query.question);
            if (!parsed) co_return std::unexpected(dns::detail::UdpError::protocol);
            co_return std::move(*parsed);
        });
    }

    auto test_predicates_and_config() -> void {
        rules::RuleSet set{};
        set.rules = {
            {"network-type", "wifi"}, {"network-is-expensive", "true"}, {"network-is-constrained", "false"},
            {"wifi-ssid", "CorpNet"}, {"wifi-bssid", "00:11:22:33:44:55"}, {"default-interface-address", "10.0.0.0/24"},
            {"ip-accept-any", "true"}, {"source-ip-accept-any", "true"}, {"source-gid", "1001"},
            {"source-user", "alice"}, {"package-name", "com.example.app"}, {"client", "chromium"},
            {"route-mode", "global"}, {"dns-server-address", "100.100.100.100/32"}, {"dns-search-domain", "ts-dns=corp.ts.net"},
        };
        auto matcher = rules::Matcher::compile(set);
        require(matcher.has_value(), matcher ? "" : matcher.error().message);
        std::array<rules::ProgramAddress, 1> def_if{rules::ProgramAddress{{10, 0, 0, 5}, 4}};
        std::array<rules::DnsServerAddress, 1> dns_addrs{rules::DnsServerAddress{"ts-dns", rules::ProgramAddress{{100, 100, 100, 100}, 4}}};
        std::array<rules::DnsSearchDomain, 1> dns_search{rules::DnsSearchDomain{"ts-dns", "corp.ts.net"}};
        rules::MatchInput full{
            .ip = "1.1.1.1", .source_ip = "192.168.1.10", .source_interface = "wlan0",
            .route_mode = rules::RouteMode::global, .network_type = rules::NetworkType::wifi,
            .network_is_expensive = true, .network_is_constrained = false,
            .wifi_ssid = "CorpNet", .wifi_bssid = rules::MacAddress{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
            .default_interface_addresses = def_if, .dns_server_addresses = dns_addrs, .dns_search_domains = dns_search,
            .source_gid = 1001, .source_user = "alice", .package_name = "com.example.app", .client = "chromium",
        };
        require(*matcher->match(full) == 0, "network-type wifi matches");
        require(*matcher->match({.network_is_expensive = true}) == 1, "expensive true matches");
        require(*matcher->match({.network_is_constrained = false}) == 2, "constrained false matches");
        require(*matcher->match({.wifi_ssid = "CorpNet"}) == 3, "wifi-ssid matches");
        require(*matcher->match({.wifi_bssid = rules::MacAddress{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}}) == 4, "wifi-bssid matches");
        require(*matcher->match({.default_interface_addresses = def_if}) == 5, "default-interface-address matches");
        require(*matcher->match({.ip = "8.8.8.8"}) == 6, "ip-accept-any matches");
        require(*matcher->match({.source_ip = "10.1.1.1"}) == 7, "source-ip-accept-any matches");
        require(*matcher->match({.source_gid = 1001}) == 8, "source-gid matches");
        require(*matcher->match({.source_user = "alice"}) == 9, "source-user matches");
        require(*matcher->match({.package_name = "com.example.app"}) == 10, "package-name matches");
        require(*matcher->match({.client = "Chromium"}) == 11, "client case-insensitive matches");
        require(*matcher->match({.route_mode = rules::RouteMode::global}) == 12, "route-mode global matches");
        require(*matcher->match({.dns_server_addresses = dns_addrs}) == 13, "dns-server-address matches");
        require(*matcher->match({.dns_search_domains = dns_search}) == 14, "dns-search-domain tagged matches");
        require(!rules::Matcher::compile(rules::RuleSet{{{"clash-mode", "global"}}}), "legacy clash-mode alias rejected");

        auto cfg = config::parse_kdl(R"kdl(
inbounds { inbound "socks" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
outbounds { outbound "direct" type="direct"; outbound "proxy" type="socks5" { server host="127.0.0.1" port=1081; }; }
dns {
    servers { server "main" type="local"; server "doh" type="udp" host="127.0.0.1" port=5353; }
    rules {
        - domain-regex="^api-[0-9]+\\.test$" action="route" to="doh" query-type="A" client="chromium" package-name="com.example.app"
        - domain="blocked.test" action="reject" rcode="NXDOMAIN"
        - "domain-regex" "^v6only\\.test$" action="route" to="main" query-type="AAAA"
        - dns-server-address="100.100.100.100/32" dns-search-domain="corp.ts.net" action="route" to="doh"
    }
    final "main"
}
routing {
    rules sniff-timeout-ms=300 unknown="skip" udp=#true {
        - sniff sniffer="http,tls" override-destination=#true sniff-timeout-ms=250
        - resolve strategy="prefer-ipv4" server="doh" disable-cache=#true rewrite-ttl=180 client-subnet="198.51.100.5/24"
        - route-options udp-disable-domain-unmapping=#true fallback-delay="350ms"
        - client "chromium" to="proxy"
        - network-type "wifi" to="proxy"
        - package-name "com.example.app" to="proxy"
        - route-mode "direct" action="bypass"
    }
    final "proxy"
}
)kdl");
        require(cfg.has_value(), cfg ? "" : cfg.error());
        require(!config::parse_kdl("inbounds { socks5 \"s\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\noutbounds { direct \"direct\"; }\ndns { independent-cache #true; servers { local \"l\"; }; final \"l\"; }\nrouting { final \"direct\"; }\n").has_value(), "deleted independent-cache rejected");
        require(!config::parse_kdl("inbounds { socks5 \"s\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\noutbounds { direct \"direct\"; }\nrouting { rules { - route-options fallback-delay=300; }; final \"direct\"; }\n").has_value(), "numeric fallback-delay rejected");
        require(cfg->dns && cfg->dns->rules.size() == 4, "dns rules incl. dns-server-address & dns-search-domain parsed");
        require(cfg->dns->rules[0].pattern == policy::DnsPattern::regex, "dns domain-regex parsed");
        require(cfg->dns->rules[0].query_type == 1 && cfg->dns->rules[2].query_type == 28, "dns query types parsed");
        require(cfg->dns->rules[1].reject_rcode == std::optional<std::uint8_t>{3}, "dns rcode NXDOMAIN parsed");
        require(cfg->ordered_tcp && cfg->ordered_tcp->rules.size() == 7 &&
            cfg->ordered_tcp->rules[2].fallback_delay_ms == 350 &&
            cfg->ordered_tcp->rules[6].action == config::OrderedTcpAction::bypass, "ergonomic routing rules + fallback-delay + bypass parsed");
        auto const& sniff_act = cfg->ordered_tcp->rules[0].extra;
        require(sniff_act.sniff_override_destination && sniff_act.sniff_timeout_ms == 250 &&
            (sniff_act.sniff_protocols & rules::protocol_mask(rules::Protocol::tls)) &&
            !(sniff_act.sniff_protocols & rules::protocol_mask(rules::Protocol::ssh)), "sniff options parsed");
        auto const& res_act = cfg->ordered_tcp->rules[1].extra;
        require(res_act.resolve_strategy == rules::DnsRuleStrategy::prefer_ipv4 && res_act.resolve_server == 1 &&
            res_act.resolve_disable_cache == true && res_act.resolve_rewrite_ttl == 180 &&
            res_act.resolve_client_subnet && res_act.resolve_client_subnet->bits == 24 &&
            res_act.resolve_client_subnet->address[3] == 0, "resolve options & bound server parsed");
        require(cfg->ordered_tcp->rules[2].extra.udp_disable_domain_unmapping, "udp-disable-domain-unmapping parsed");
    }

    auto test_sniff_fingerprints() -> void {
        auto ch_chrome = make_tls_client_hello("app.test", {0x0a0au, 0x1301u}, {0x44cdu});
        { sniff::TcpSniffer sn; auto st = sn.feed(ch_chrome);
          require(st.status == sniff::TcpStatus::matched && st.protocol == sniff::TcpProtocol::tls && st.domain == "app.test" && st.client == "chromium", "TLS chromium"); }
        auto ch_safari = make_tls_client_hello("saf.test", {0x2a2au, 0x1301u}, {0x0010u});
        { sniff::TcpSniffer sn; auto st = sn.feed(ch_safari); require(st.status == sniff::TcpStatus::matched && st.client == "safari", "TLS safari"); }
        auto ch_ff = make_tls_client_hello("ff.test", {0x1301u}, {0x001cu});
        { sniff::TcpSniffer sn; auto st = sn.feed(ch_ff); require(st.status == sniff::TcpStatus::matched && st.client == "firefox", "TLS firefox"); }
        { sniff::TcpSniffer sn; sn.set_allowed_protocols(sniff::TcpSniffer::protocol_bit(sniff::TcpProtocol::http));
          require(sn.feed(ch_chrome).status == sniff::TcpStatus::not_recognized, "HTTP-only allowlist ignores TLS"); }
        auto feed_text = [&](std::string_view s) {
            sniff::TcpSniffer sn;
            return sn.feed(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(s.data()), s.size()));
        };
        require(feed_text("GET / HTTP/1.1\r\nHost: ex.test\r\nUser-Agent: curl/8.5.0\r\n\r\n").client == "curl", "HTTP curl");
        require(feed_text("GET / HTTP/1.1\r\nHost: ex.test\r\nUser-Agent: Go-http-client/1.1\r\n\r\n").client == "go-http", "HTTP go-http");
        require(feed_text("GET / HTTP/1.1\r\nHost: ex.test\r\nUser-Agent: Mozilla/5.0 Firefox/124.0\r\n\r\n").client == "firefox", "HTTP firefox");
        require(feed_text("GET / HTTP/1.1\r\nHost: ex.test\r\nUser-Agent: Version/17.0 Safari/605.1.15\r\n\r\n").client == "safari", "HTTP safari");
        require(feed_text("SSH-2.0-OpenSSH_9.6\r\n").client == "openssh", "SSH openssh");
        require(feed_text("SSH-2.0-PuTTY_Release_0.80\r\n").client == "putty", "SSH putty");
        require(feed_text("SSH-2.0-Go\r\n").client == "golang-ssh", "SSH golang-ssh");
        require(feed_text("SSH-2.0-libssh_0.10.6\r\n").client == "libssh", "SSH libssh");
        require(feed_text(std::string("\x13" "BitTorrent protocol")).client == "bittorrent", "BT client");
    }

#include "support/dns_hosts.hpp"
    auto test_dns_engine_and_hosts() -> void {
        corosio::io_context io;
        auto cfg = config::parse_kdl(R"kdl(
inbounds { inbound "socks" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
outbounds { outbound "direct" type="direct"; }
dns {
    servers { server "hosts" type="hosts" {
        entry host="exact.wild.test" ip="192.0.2.1"
        entry host="*.wild.test" ip="192.0.2.2"
        entry host=".sfx.test" ip="192.0.2.3,2001:db8::3"
        entry host="alias.test" cname="sub.wild.test"
        entry host=".wild.test" ip="192.0.2.4"
        entry host=".a.wild.test" ip="192.0.2.5"
        entry host="*.a.wild.test" ip="192.0.2.6"
        entry host="*.a.wild.test" ip="192.0.2.7"
    }; }
    final "hosts"
}
routing { final "direct" }
)kdl");
        require(cfg.has_value(), cfg ? "" : cfg.error());
        auto transports = cli::prepare_dns_transports(*cfg);
        require(transports.has_value() && (*transports)[0], "hosts prepared");
        auto const& hq = *(*transports)[0];
        check_hosts_priority(hq, io);
        auto r_exact = sync_run(io, run_hosts_query(hq, io, "exact.wild.test", 1));
        require(r_exact && r_exact->rcode == 0 && r_exact->records.size() == 1 && r_exact->wire.size() >= 4, "exact overrides wildcard");
        auto r_wild = sync_run(io, run_hosts_query(hq, io, "sub.wild.test", 1));
        require(r_wild && r_wild->rcode == 0 && r_wild->records.size() == 1, "wildcard matched");
        auto r_sfx = sync_run(io, run_hosts_query(hq, io, "sfx.test", 28));
        require(r_sfx && r_sfx->rcode == 0 && r_sfx->records.size() == 1, "suffix AAAA matched base");
        auto r_cname = sync_run(io, run_hosts_query(hq, io, "alias.test", 1));
        require(r_cname && r_cname->rcode == 0 && r_cname->records.size() == 2 &&
            r_cname->records[0].type == 5 && r_cname->records[0].cname == std::optional<std::string>("sub.wild.test") &&
            r_cname->records[1].type == 1, "hosts CNAME chased to A record");

        policy::ResponseCondition cname_cond;
        cname_cond.cname.push_back({"cdn.test", policy::DnsPattern::name, true, false, {}});
        auto re = rules::BoundedRegex::compile("^edge\\.cdn\\.");
        require(re.has_value(), "compile cname regex");
        cname_cond.cname.push_back({"^edge\\.cdn\\.", policy::DnsPattern::regex, false, false, std::move(*re)});
        std::atomic<unsigned> hits{0};
        auto mock_q = make_mock_cname_upstream(hits);
        dns::QueryMessage sample{1, 0x0100, {"alias.test", 1}, std::nullopt};
        auto mock_resp = sync_run(io, (*mock_q)(io, corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 53),
            sample, 1, std::chrono::steady_clock::now() + std::chrono::seconds(1), dns::default_upstream_receive_budget(), {}));
        require(mock_resp.has_value(), "mock cname response");
        require(dns::match_response(cname_cond, &*mock_resp) == dns::ResponseTruth::yes, "CNAME suffix + regex match");

        hits.store(0);
        std::vector<policy::DnsRule> drules;
        {
            policy::DnsRule nodata{.domain = "^shared\\.test$", .query_type = 28, .pattern = policy::DnsPattern::regex,
                .action = policy::DnsAction::predefined, .predefined = policy::PredefinedResponse{.rcode = 0}};
            nodata.context.push_back({"client", "chromium"}); require(policy::normalize_dns_rule(nodata, 1), "norm nodata");
            drules.push_back(std::move(nodata));
            policy::DnsRule r0{.domain = "^shared\\.test$", .server = 0, .pattern = policy::DnsPattern::regex};
            r0.context.push_back({"client", "chromium"}); require(policy::normalize_dns_rule(r0, 1), "norm r0");
            drules.push_back(std::move(r0));
            policy::DnsRule r1{.domain = "^shared\\.test$", .server = 0, .pattern = policy::DnsPattern::regex, .action = policy::DnsAction::route};
            r1.context.push_back({"client", "curl"}); require(policy::normalize_dns_rule(r1, 1), "norm r1");
            drules.push_back(std::move(r1));
            policy::DnsRule r2{.domain = "nx.test", .action = policy::DnsAction::reject, .reject_rcode = std::uint8_t{3}};
            require(policy::normalize_dns_rule(r2, 1), "norm r2"); drules.push_back(std::move(r2));
        }
        std::array<dns::MessageUpstream, 1> upstreams{dns::MessageUpstream{
            .endpoint = corosio::endpoint(corosio::ipv4_address({127, 0, 0, 1}), 53),
            .tcp = false, .local = nullptr, .host = "", .port = 53, .resolver = {}, .protection = mock_q}};
        auto cache = std::make_shared<dns::MessageCache>(std::chrono::seconds(0), 64);

        auto w_nx = sync_run(io, run_msg_program(io, drules, upstreams, 0, cache.get(), "nx.test", 1, {}));
        require(w_nx.has_value() && (w_nx->at(3) & 0x0f) == 3 && hits.load() == 0, "rcode NXDOMAIN synthetic reply");
        auto w_nodata = sync_run(io, run_msg_program(io, drules, upstreams, 0, cache.get(), "shared.test", 28, {.client = "chromium"}));
        require(w_nodata.has_value() && (w_nodata->at(3) & 0x0f) == 0 && w_nodata->at(7) == 0 && hits.load() == 0, "typed predefined NODATA on AAAA");
        auto w1 = sync_run(io, run_msg_program(io, drules, upstreams, 0, cache.get(), "shared.test", 1, {.client = "chromium"}));
        require(w1.has_value() && hits.load() == 1, "r0 miss -> upstream");
        auto w2 = sync_run(io, run_msg_program(io, drules, upstreams, 0, cache.get(), "shared.test", 1, {.client = "chromium"}));
        require(w2.has_value() && hits.load() == 1, "r0 second query hits cache");
        auto w3 = sync_run(io, run_msg_program(io, drules, upstreams, 0, cache.get(), "shared.test", 1, {.client = "curl"}));
        require(w3.has_value() && hits.load() == 1, "r1 shares upstream cache");

        {
            policy::DnsRule proc_rule{.domain = "shared-proc.test", .server = 1};
            proc_rule.context.push_back(rules::Rule{.type = "process-name", .value = "worker-bin"});
            require(policy::normalize_dns_rule(proc_rule, 2), "norm multi-holder dns rule");
            std::array<std::string, 2> holders{"/usr/bin/launcher", "/opt/app/worker-bin"};
            policy::DnsContext ctx{.process_path = std::string_view(holders[0]), .process_paths = std::span<std::string const>(holders)};
            require(policy::select_question_dns_action(std::span(&proc_rule, 1), "shared-proc.test", 1, 0, false, ctx).server == 1, "multi-holder matches");
            std::array<std::string, 2> other_holders{"/usr/bin/launcher", "/usr/bin/other"};
            policy::DnsContext miss_ctx{.process_path = std::string_view(other_holders[0]), .process_paths = std::span<std::string const>(other_holders)};
            require(policy::select_question_dns_action(std::span(&proc_rule, 1), "shared-proc.test", 1, 0, false, miss_ctx).server == 0, "multi-holder fallback");
        }
        {
            dns::ReverseCache reverse(64, 1, {0x123456789abcdef0ULL, 0xfedcba9876543210ULL});
            auto now_ms = [] { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()); };
            policy::DnsRule predef{.domain = "predef.test", .action = policy::DnsAction::predefined};
            policy::PredefinedResponse p_resp{.rcode = 0};
            p_resp.records.push_back({policy::ResponseSection::answer, "@", 1, 1, 60, {198, 51, 100, 77}});
            predef.predefined = std::move(p_resp); require(policy::normalize_dns_rule(predef, 1), "norm predef");
            auto many=predef;
            many.predefined->records.resize(300,predef.predefined->records.front());
            require(policy::normalize_dns_rule(many,1),"valid large record set");
            auto reply=dns::predefined_response(*many.predefined,{"predef.test",1});
            require(reply && reply->records.size()==300 && reply->wire.size()>4096,"large response round trip");
            many.predefined->records.front().data.resize(65535);
            require(!policy::normalize_dns_rule(many,1),"oversized wire response rejected");
            std::vector<policy::DnsRule> rev_rules; rev_rules.push_back(std::move(predef));
            auto opt_cache = std::make_shared<dns::MessageCache>(std::chrono::seconds(600), 64);
            require(sync_run(io, run_msg_program(io, rev_rules, upstreams, 0, opt_cache.get(), "predef.test", 1, {}, &reverse)).has_value(), "predef answer");
            require(!reverse.lookup(0, dns::Address{.bytes = {198, 51, 100, 77}, .size = 4}, now_ms()).has_value(), "predef skips ReverseCache");
            dns::Question stale_q{"stale.test", 1}; auto qwire = dns::make_query(0, stale_q);
            policy::PredefinedResponse stale_def{.rcode = 0};
            stale_def.records.push_back({policy::ResponseSection::answer, "@", 1, 1, 60, {198, 51, 100, 88}});
            auto built_stale = dns::predefined_response(stale_def, stale_q); require(qwire && built_stale, "build stale");
            auto rwire = dns::encode_response(*built_stale, 0, {}); require(rwire.has_value(), "encode stale");
            dns::MessageCache::View view(0, upstreams[0].endpoint, false, {}, 0, 0);
            require(opt_cache->restore(view, *qwire, *rwire, 60, 0, std::chrono::steady_clock::now() - std::chrono::seconds(120)), "seed stale");
            require(sync_run(io, run_msg_program(io, rev_rules, upstreams, 0, opt_cache.get(), "stale.test", 1, {}, &reverse)).has_value(), "stale hit");
            require(!reverse.lookup(0, dns::Address{.bytes = {198, 51, 100, 88}, .size = 4}, now_ms()).has_value(), "stale skips ReverseCache");
            require(sync_run(io, run_msg_program(io, rev_rules, upstreams, 0, opt_cache.get(), "fresh.test", 1, {}, &reverse)).has_value(), "fresh answer");
            auto looked = reverse.lookup(0, dns::Address{.bytes = {93, 184, 216, 34}, .size = 4}, now_ms());
            require(looked.has_value() && looked->view() == "fresh.test", "fresh populates ReverseCache");
        }

        std::array args_storage{
            std::string("network-type=wifi"), std::string("wifi-ssid=Office"), std::string("client=chromium"),
            std::string("package-name=com.example.app"), std::string("route-mode=global"),
            std::string("default-interface-address=10.0.0.2"), std::string("source-gid=1001"),
            std::string("source-user=alice"), std::string("network-is-expensive=false"),
            std::string("network-is-constrained=false"), std::string("wifi-bssid=00:11:22:33:44:55"), std::string("process-name=curl")
        };
        std::vector<std::string_view> options(args_storage.begin(), args_storage.end());
        auto parsed_q = diagnostics::parse_query_args("tcp", "example.com:443", options);
        require(parsed_q.has_value() && parsed_q->input.network_type == rules::NetworkType::wifi &&
            parsed_q->input.client == "chromium" && parsed_q->input.route_mode == rules::RouteMode::global &&
            parsed_q->default_if_addrs.size() == 1 && parsed_q->input.source_gid == 1001, "rule explain metadata parsed");
    }

    auto test_bypass_and_dns_context_runtime() -> void {
        // 1. dns-search-domain case-insensitive suffix/boundary matching + leading-dot normalization + dns-server-address CIDR/tag/validation.
        rules::RuleSet ctx_set{};
        ctx_set.rules = {
            {"dns-search-domain", "corp=.corp.ts.net."},
            {"dns-server-address", "corp=100.100.100.0/24"},
            {"dns-server-address", "2001:db8:53::/48"},
        };
        auto m = rules::Matcher::compile(ctx_set);
        require(m.has_value(), "compile dns-context matcher");
        std::array<rules::DnsSearchDomain, 1> sub_dom{rules::DnsSearchDomain{"corp", "ENG.CORP.TS.NET."}};
        std::array<rules::DnsSearchDomain, 1> bad_bnd{rules::DnsSearchDomain{"corp", "notcorp.ts.net"}};
        std::array<rules::DnsSearchDomain, 1> wrong_srv{rules::DnsSearchDomain{"other", "eng.corp.ts.net"}};
        std::array<rules::DnsServerAddress, 1> v4_srv{rules::DnsServerAddress{"corp", rules::ProgramAddress{{100, 100, 100, 42}, 4}}};
        std::array<rules::DnsServerAddress, 1> v6_srv{rules::DnsServerAddress{"pub", rules::ProgramAddress{{0x20, 0x01, 0x0d, 0xb8, 0x00, 0x53, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 16}}};
        std::array<rules::DnsServerAddress, 1> invalid_srv{rules::DnsServerAddress{"corp", rules::ProgramAddress{{1, 2, 3}, 3}}};
        require(*m->match({.dns_search_domains = sub_dom}) == 0, "dns-search-domain case-insensitive suffix match");
        require(!(*m->match({.dns_search_domains = bad_bnd})).has_value(), "dns-search-domain respects dot boundary");
        require(!(*m->match({.dns_search_domains = wrong_srv})).has_value(), "dns-search-domain respects server tag");
        require(*m->match({.dns_server_addresses = v4_srv}) == 1, "dns-server-address IPv4 CIDR + tag match");
        require(*m->match({.dns_server_addresses = v6_srv}) == 2, "dns-server-address IPv6 CIDR untagged match");
        require(!m->match({.dns_server_addresses = invalid_srv}).has_value(), "invalid DNS server address size rejected");

        // 2. RouteProgram::compile_policy forwards dns_server_addresses/dns_search_domains and marks MatchedRoute::bypassed.
        auto rprog = rules::RouteProgram::compile_policy(std::vector<rules::ProgramRule>{
            {rules::RuleSet{{{"dns-server-address", "corp=100.100.100.0/24"}}}, {rules::ProgramActionKind::bypass, 0, 2500}},
            {rules::RuleSet{{{"dns-search-domain", "corp.ts.net"}}}, {rules::ProgramActionKind::bypass, 2}},
        }, 1, 3);
        require(rprog.has_value() && rprog->uses_dns_context(), "RouteProgram tracks uses_dns_context");
        auto mr0 = rprog->match_with_rule({.dns_server_addresses = v4_srv});
        require(mr0 && mr0->outbound == 0 && mr0->bypassed && mr0->rule == std::optional<std::size_t>{0}, "RouteProgram bypass -> direct");
        auto mr1 = rprog->match_with_rule({.dns_search_domains = sub_dom});
        require(mr1 && mr1->outbound == 2 && mr1->bypassed && mr1->rule == std::optional<std::size_t>{1}, "RouteProgram bypass -> explicit proxy");
        auto pf0 = rprog->preflight(rules::MatchInput{.dns_server_addresses = v4_srv});
        require(pf0 && *pf0 == std::optional<std::size_t>{0}, "RouteProgram preflight respects dns_server_addresses");

        // 3. DnsContextRequirements + StackDnsContextScratch (configured servers, static active, dynamic provider, local resolv).
        policy::DnsRule dr_ctx{.domain = "svc.internal", .server = 1, .action = policy::DnsAction::route};
        dr_ctx.context.push_back({"dns-server-address", "corp=100.100.100.0/24"});
        dr_ctx.context.push_back({"dns-search-domain", "corp.ts.net"});
        require(policy::normalize_dns_rule(dr_ctx, 2), "norm dns context rule");
        auto reqs = policy::dns_context_requirements(std::span(&dr_ctx, 1));
        require(reqs.dns_context, "DnsContextRequirements sets dns_context=true");

        std::atomic<unsigned> hits0{0}, hits1{0};
        relay::DnsRouting routing;
        routing.servers.push_back(relay::DnsServer{.address = {127, 0, 0, 1}, .ipv6 = false, .port = 53, .protection = make_mock_a_upstream(hits0, {198, 51, 100, 10}), .name = "default"});
        routing.servers.push_back(relay::DnsServer{.address = {100, 100, 100, 100}, .ipv6 = false, .port = 53, .protection = make_mock_a_upstream(hits1, {10, 20, 30, 40}), .name = "corp", .search_domains = {"eng.corp.ts.net"}});
        routing.rules.push_back(dr_ctx);
        routing.final = 0;
        bool dynamic_on = true;
        auto dyn_snap = std::make_shared<relay::ActiveDnsContextSnapshot>();
        dyn_snap->search_domains.push_back({"dyn", "team.vpn.local"});
        routing.active_dns_context = [&dynamic_on, dyn_snap]() -> std::shared_ptr<relay::ActiveDnsContextSnapshot const> {
            return dynamic_on ? dyn_snap : nullptr;
        };
        dns::LocalConfig local_cfg{};
        local_cfg.search = {"home.lan"};
        relay::StackDnsContextScratch scratch;
        policy::DnsContext live_ctx{};
        scratch.populate(live_ctx, routing, &local_cfg);
        require(live_ctx.dns_server_addresses && live_ctx.dns_server_addresses->size() == 2, "scratch collected IP DNS servers");
        require(live_ctx.dns_search_domains && live_ctx.dns_search_domains->size() == 3, "scratch collected server + dynamic + local search domains");
        require(policy::select_question_dns_action(routing.rules, "svc.internal", 1, 0, false, live_ctx).server == 1, "DNS context routes to corp server");

        // Live relay::Server::set_dns_routing validates & wires DNS context into Session::resolve_destination.
        auto shared_io = relay::make_shared_io_context();
        require(shared_io.has_value(), "make shared io");
        auto srv = relay::Server::create_shared(**shared_io);
        require(srv.has_value(), "create relay server");
        relay::DnsRouting bad_routing = routing;
        bad_routing.active_server_addresses.push_back({"corp", rules::ProgramAddress{{1, 2, 3}, 3}});
        require(!(*srv)->set_dns_routing(std::move(bad_routing)).has_value(), "Server::set_dns_routing rejects invalid active DNS server address");
        require((*srv)->set_dns_routing(routing).has_value(), "Server::set_dns_routing accepts valid DNS context metadata");

        // 4. `rule explain` CLI trace for action="bypass" (default direct with route-options + explicit to="proxy").
        auto tmp_cfg = std::filesystem::temp_directory_path() /
            ("nexus-w4b2-explain-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".kdl");
        struct RmFile { std::filesystem::path p; ~RmFile() { std::error_code ec; std::filesystem::remove(p, ec); } } rm{tmp_cfg};
        {
            std::ofstream out(tmp_cfg, std::ios::binary | std::ios::trunc);
            out << R"kdl(
inbounds { inbound "socks" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
outbounds {
    outbound "direct" type="direct"
    outbound "proxy" type="socks5" { server host="127.0.0.1" port=1081; }
}
routing {
    rules unknown="skip" {
        - ip-cidr "10.0.0.0/8" action="bypass" connect-timeout-ms=2500
        - ip-cidr "192.0.2.0/24" action="bypass" to="proxy"
    }
    final "proxy"
}
)kdl";
        }
        auto run_explain = [&](std::vector<std::string> args) -> std::pair<int, std::string> {
            std::vector<char*> ptrs;
            for (auto& a : args) ptrs.push_back(a.data());
            std::ostringstream cap;
            auto* prev = std::cout.rdbuf(cap.rdbuf());
            struct Restore { std::streambuf* p; ~Restore() { std::cout.rdbuf(p); } } restore{prev};
            int rc = nexus_rule_explain(static_cast<int>(ptrs.size()), ptrs.data());
            return {rc, cap.str()};
        };
        auto [rc1, out1] = run_explain({"explain", tmp_cfg.string(), "socks", "tcp", "10.1.2.3:443", "--expect-action=bypass", "--expect-outbound=direct"});
        require(rc1 == 0 && out1.contains("bypass ") && out1.contains("connect-timeout-ms=2500") && out1.contains("outbound=direct"),
            "rule explain traces bypass direct + connect-timeout-ms: " + out1);
        auto [rc2, out2] = run_explain({"explain", tmp_cfg.string(), "socks", "tcp", "192.0.2.10:443", "--oneline", "--expect-action=bypass", "--expect-outbound=proxy"});
        require(rc2 == 0 && out2.contains("action=bypass") && out2.contains("outbound=proxy"),
            "rule explain --oneline traces bypass explicit proxy: " + out2);
        std::cout << "  [PASS] action=bypass + dns-server-address + dns-search-domain runtime & rule explain trace\n";
    }
}

int main() {
    test_predicates_and_config();
    test_sniff_fingerprints();
    test_dns_engine_and_hosts();
    test_bypass_and_dns_context_runtime();
    std::cout << "BATCH 188 FINE-GRAINED RULES & DNS UNIT TESTS PASSED\n";
    return 0;
}
