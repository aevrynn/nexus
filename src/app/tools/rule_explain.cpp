import std;
import cli.proxy_providers;
import policy.explain;
import rulefile;

auto nexus_rule_explain(int argc,char** argv) -> int {
    constexpr std::string_view usage=
        "usage: nexus rule explain <config> <inbound> <tcp|udp|icmp> <host[:port]> "
        "[--oneline] [dns-qtype=TYPE] [--expect-outbound=NAME] [--expect-action=ACTION] [--expect-dns=RESULT] "
        "[source-ip=IP] [source-port=PORT] [source-uid=UID] [source-gid=GID] [source-user=NAME] "
        "[process-name=NAME] [process-path=PATH] [package-name=NAME] [source-interface=NAME] "
        "[network-type=wifi|cellular|ethernet|other] [network-is-expensive=true|false] [network-is-constrained=true|false] "
        "[wifi-ssid=NAME] [wifi-bssid=MAC] [default-interface-address=IP] [route-mode=rule|global|direct] "
        "[resolved-ip=IP] [auth-user=NAME] [protocol=http|tls|dns|ssh|stun|quic|bittorrent|dtls|rdp|ntp|wireguard|tailscale-disco] [client=NAME] "
        "[tls-ech=true|false] [dscp=0..63] [source-mac=MAC] [gateway-mac=MAC] [sniffed-domain=NAME|-] [fakeip-domain=NAME|-] [reverse-domain=NAME|-]\n";

    if (argc==2 && std::string_view(argv[1])=="--help") { std::cout << usage; return 0; }
    if (argc<5) { std::cerr << usage; return 2; }
    auto fail=[](std::string_view error) { std::cerr << "rule explain: " << error << '\n'; return 1; };
    bool oneline = false;
    std::optional<std::string_view> expect_outbound, expect_action, expect_dns;
    std::vector<std::string_view> metadata;
    for (int i = 5; i < argc; ++i) {
        std::string_view option(argv[i]);
        if (option == "--oneline") { oneline = true; continue; }
        if (!option.starts_with("--")) { metadata.push_back(option); continue; }
        auto tail = option.find('=');
        auto key = option.substr(0, tail);
        if (tail == option.npos || tail + 1 == option.size()) return fail("expected option=value");
        auto value = option.substr(tail + 1);
        if (key == "--expect-outbound" && !expect_outbound) expect_outbound = value;
        else if (key == "--expect-action" && !expect_action) expect_action = value;
        else if (key == "--expect-dns" && !expect_dns) expect_dns = value;
        else return fail("unknown or duplicate option");
    }
    auto query = diagnostics::parse_query_args(argv[3], argv[4], metadata);
    if (!query) return fail(query.error());
    auto show_dns = oneline || expect_dns.has_value() || query->show_dns;
    query->show_dns = show_dns;

    auto data=::rulefile::read_regular_file(argv[1]);
    if (!data) return fail(data.error());
    cli::ProxyProviderManager providers;
    auto expanded=providers.prepare_readonly(*data,argv[1],true);
    if (!expanded) return fail(expanded.error());
    auto result = diagnostics::explain(expanded->expanded_kdl, argv[1], argv[2], std::move(*query),
        oneline ? nullptr : &std::cout);
    if (!result) return fail(result.error());
    auto const& out = *result;
    if (oneline) {
        std::cout << "dns=" << out.dns << " route=" << out.route_label()
                  << " action=" << out.action << " outbound=" << out.outbound;
        if (out.udp_timeout_ms) std::cout << " udp-timeout-ms=" << out.udp_timeout_ms;
        std::cout << '\n';
    } else if (show_dns) {
        std::cout << "dns=" << out.dns << '\n';
    }
    if (expect_dns && *expect_dns != out.dns)
        return fail("expected dns=" + std::string(*expect_dns) + " got " + out.dns);
    if (expect_action && *expect_action != out.action)
        return fail("expected action=" + std::string(*expect_action) + " got " + out.action);
    if (expect_outbound && *expect_outbound != out.outbound)
        return fail("expected outbound=" + std::string(*expect_outbound) + " got " + out.outbound);
    return 0;
}
