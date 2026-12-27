import std;
import relay;

auto main() -> int {
    auto server = relay::Server::create();
    if (!server) return 1;

    // The public API exists in each configuration. A disabled protocol
    // reports that fact; an enabled one reaches its normal validation.
    auto invalid_exchange = static_cast<relay::TlsKeyExchange>(-1);
    auto vless = (*server)->add_vless("127.0.0.1", 443, "", "localhost", "", invalid_exchange);
    if (vless) return 2;
#if defined(NEXUS_ENABLE_VLESS) || defined(MCPP_FEATURE_VLESS)
    if (vless.error() != "invalid TLS key exchange") return 3;
    constexpr auto vless_start_error = std::errc::invalid_argument;
#else
    if (vless.error() != "VLESS outbound is not yet available in this build") return 4;
    constexpr auto vless_start_error = std::errc::operation_not_supported;
#endif
    auto vless_start = (*server)->start(0, relay::Inbound::vless);
    if (vless_start || vless_start.error() != vless_start_error) return 5;

    auto shadowsocks = (*server)->add_shadowsocks("", 0, {});
    if (shadowsocks) return 6;
#if defined(NEXUS_ENABLE_SS2022) || defined(MCPP_FEATURE_SS2022)
    if (shadowsocks.error() != "invalid Shadowsocks 2022 server or key") return 7;
    constexpr auto ss_start_error = std::errc::invalid_argument;
#else
    if (shadowsocks.error() != "Shadowsocks 2022 outbound is not available in this build") return 8;
    constexpr auto ss_start_error = std::errc::operation_not_supported;
#endif
    auto ss_start = (*server)->start(0, relay::Inbound::shadowsocks);
    if (ss_start || ss_start.error() != ss_start_error) return 9;
    auto trojan=(*server)->add_trojan("127.0.0.1",443,"","localhost","",invalid_exchange);
    if (trojan) return 45;
#if defined(NEXUS_ENABLE_TROJAN) || defined(MCPP_FEATURE_TROJAN)
    if (trojan.error()!="invalid TLS key exchange") return 46;
    constexpr auto trojan_start_error=std::errc::invalid_argument;
#else
    if (trojan.error()!="Trojan outbound is not available in this build") return 47;
    constexpr auto trojan_start_error=std::errc::operation_not_supported;
#endif
    auto trojan_start=(*server)->start(0,relay::Inbound::trojan);
    if (trojan_start || trojan_start.error()!=trojan_start_error) return 48;
    if ((*server)->prepare_trojan_inbound("","",{})) return 49;
    auto anytls=(*server)->add_anytls("127.0.0.1",443,"","localhost","",invalid_exchange);
    if (anytls) return 50;
#if defined(NEXUS_ENABLE_ANYTLS) || defined(MCPP_FEATURE_ANYTLS)
    if (anytls.error()!="invalid TLS key exchange") return 51;
    constexpr auto anytls_start_error=std::errc::invalid_argument;
#else
    if (anytls.error()!="AnyTLS outbound is not available in this build") return 52;
    constexpr auto anytls_start_error=std::errc::operation_not_supported;
#endif
    auto anytls_start=(*server)->start(0,relay::Inbound::anytls);
    if (anytls_start || anytls_start.error()!=anytls_start_error) return 53;
    if ((*server)->prepare_anytls_inbound("","",{})) return 54;

    // Several DNS nodes can share a prerequisite; a rejected replacement must
    // leave the previous routing configuration usable.
    relay::DnsRouting dns;
    relay::DnsServer first; first.host="first.test"; first.port=53; first.resolver=2;
    relay::DnsServer second; second.host="second.test"; second.port=53; second.resolver=2;
    dns.servers={first,second,{}}; dns.final=0;
    if (!(*server)->set_dns_routing(dns)) return 11;
    auto bad=dns; bad.servers[2].host="cycle.test"; bad.servers[2].port=53; bad.servers[2].resolver=0;
    if ((*server)->set_dns_routing(bad)) return 12;
    bad=dns; bad.servers[0].resolver=3;
    if ((*server)->set_dns_routing(bad)) return 13;
    bad=dns; bad.servers[2].resolver=0;
    if ((*server)->set_dns_routing(bad)) return 14;
    dns.rules={{"EXAMPLE.test",true,1,28},{"",false,2,1}};
    if (!(*server)->set_dns_routing(dns)) return 30;
    bad=dns; bad.rules[0].query_type=0;
    if ((*server)->set_dns_routing(bad)) return 31;
    bad=dns; bad.rules[1].query_type.reset();
    if ((*server)->set_dns_routing(bad)) return 32;
    bad=dns; bad.rules[0].server=3;
    if ((*server)->set_dns_routing(bad)) return 33;
    dns.rules.push_back({.action=::policy::DnsAction::reject,.match_all=true});
    if (!(*server)->set_dns_routing(dns)) return 35;
    bad=dns; bad.rules.back().server=1;
    if ((*server)->set_dns_routing(bad)) return 36;
    bad=dns; bad.rules.back().action=static_cast<::policy::DnsAction>(255);
    if ((*server)->set_dns_routing(bad)) return 37;
    bad=dns; bad.rules.back().query_type=1;
    if ((*server)->set_dns_routing(bad)) return 38;
    dns.rules.insert(dns.rules.begin(),{.action=::policy::DnsAction::route_options,.match_all=true,.disable_cache=true});
    if (!(*server)->set_dns_routing(dns)) return 39;
    bad=dns; bad.rules.front().disable_cache.reset();
    if ((*server)->set_dns_routing(bad)) return 40;
    bad=dns; bad.rules.front().server=1;
    if ((*server)->set_dns_routing(bad)) return 41;
    dns.rules.insert(dns.rules.begin(),{.domain="context.test",.server=1,
        .context={{"source-ip-cidr","192.0.2.0/24"},{"source-port-range","1000-2000"},{"network","udp"},{"inbound","edge"},{"auth-user","alice"}}});
    if (!(*server)->set_dns_routing(dns)) return 42;
    bad=dns; bad.rules.front().context[0].value="bad";
    if ((*server)->set_dns_routing(bad)) return 43;
    bad=dns; bad.rules.front().context[0].type="domain";
    if ((*server)->set_dns_routing(bad)) return 44;

    if (!(*server)->set_outbound_detours({})) return 15;
    relay::TcpSocketOptions invalid_tcp; invalid_tcp.keepalive_idle_seconds=0;
    if ((*server)->set_direct_tcp_options(invalid_tcp)) return 23;
    relay::TcpSocketOptions tcp{true,17,3,5};
    if (!(*server)->set_direct_tcp_options(tcp)) return 24;
    std::array invalid_detour{relay::OutboundDetour{2,0}};
    if ((*server)->set_outbound_detours(invalid_detour)) return 16;
#if defined(NEXUS_ENABLE_SS2022) || defined(MCPP_FEATURE_SS2022)
    std::array<std::uint8_t,16> key{};
    for (unsigned i=0;i<3;++i) if (!(*server)->add_shadowsocks("127.0.0.1",443,key)) return 17;
    std::array detours{relay::OutboundDetour{4,3},relay::OutboundDetour{3,2}};
    if (!(*server)->set_outbound_detours(detours)) return 18;
    for (auto edge:{relay::OutboundDetour{2,2},{2,1},{2,5},{1,0}}) {
        std::array edges{edge};
        if ((*server)->set_outbound_detours(edges)) return 19;
    }
    std::array cycle{detours[0],detours[1],relay::OutboundDetour{2,4}};
    if ((*server)->set_outbound_detours(cycle)) return 20;
    std::array duplicates{detours[0],detours[0]};
    if ((*server)->set_outbound_detours(duplicates)) return 21;
    if ((*server)->add_shadowsocks("127.0.0.1",443,key,{},false,10000,invalid_tcp)) return 25;
    auto physical=(*server)->add_shadowsocks("127.0.0.1",443,key,{},false,10000,tcp);
    if (!physical) return 26;
    std::array invalid_socket_detour{relay::OutboundDetour{*physical,0}};
    if ((*server)->set_outbound_detours(invalid_socket_detour)) return 27;
    std::array use_physical{relay::OutboundDetour{4,*physical}};
    if (!(*server)->set_outbound_detours(use_physical)) return 28;
#endif

    // A standalone server creates its own DNS generation. Repeated starts with
    // different worker counts must release and recreate its reader bindings.
    for (unsigned workers : {1U, 2U, 1U, 3U}) {
        auto port = (*server)->start(0, relay::Inbound::socks5, workers);
        if (!port || !*port) return 10;
        if ((*server)->set_outbound_detours({})) return 22;
        if ((*server)->set_direct_tcp_options({})) return 29;
        if ((*server)->set_dns_routing(dns)) return 34;
        (*server)->stop();
    }

    // Shared immutable outbound factory table across multiple listeners:
    // separate io_contexts, shared io_context with partial teardown, and multi-worker inheritance.
    {
        auto builder = relay::Server::create_routing_only();
        if (!builder) return 60;
        if (!(*builder)->set_dns_routing(dns)) return 61;
#if defined(NEXUS_ENABLE_SS2022) || defined(MCPP_FEATURE_SS2022)
        std::array<std::uint8_t,16> key{};
        for (unsigned i = 0; i < 4; ++i)
            if (!(*builder)->add_shadowsocks("127.0.0.1", static_cast<std::uint16_t>(443 + i), key, 0)) return 62;
        std::array shared_detours{relay::OutboundDetour{5, 4}, relay::OutboundDetour{4, 3}};
        if (!(*builder)->set_outbound_detours(shared_detours)) return 63;
#endif
        auto shared = (*builder)->share_outbounds(41);
        if (!shared || !*shared || (*shared)->config_generation()!=41) return 64;
        // Idempotent share returns the exact same immutable handle.
        auto shared_again = (*builder)->share_outbounds();
        if (!shared_again || shared_again->get() != shared->get() || (*shared_again)->config_generation()!=41) return 65;
        // Immutable once shared: further outbound mutation is rejected.
        if ((*builder)->set_outbound_detours({})) return 66;
        // Separate io_context listeners (e.g. mixed + tun) share the same factory table.
        auto sep_a = relay::Server::create();
        auto sep_b = relay::Server::create();
        if (!sep_a || !sep_b) return 67;
        // Bootstrap validation must reject missing DNS when shared outbounds use bootstrap index.
#if defined(NEXUS_ENABLE_SS2022) || defined(MCPP_FEATURE_SS2022)
        if ((*sep_a)->use_shared_outbounds(*shared)) return 68;
#endif
        if (!(*sep_a)->set_dns_routing(dns) || !(*sep_b)->set_dns_routing(dns)) return 69;
        if (!(*sep_a)->use_shared_outbounds(*shared) || !(*sep_b)->use_shared_outbounds(*shared)) return 70;
        if ((*sep_a)->shared_outbounds_handle().get() != (*sep_b)->shared_outbounds_handle().get()) return 71;
#if defined(NEXUS_ENABLE_SS2022) || defined(MCPP_FEATURE_SS2022)
        if (!(*sep_a)->has_packet_outbound(5) || (*sep_a)->has_packet_outbound(6)) return 72;
        if (!(*sep_a)->set_indexed_routes({}, 5) || !(*sep_b)->set_indexed_routes({}, 5)) return 73;
        if (!(*sep_a)->compile_route_snapshot({}, 5, {}, {})) return 74;
#endif
        auto port_a = (*sep_a)->start(0, relay::Inbound::socks5, 2);
        auto port_b = (*sep_b)->start(0, relay::Inbound::mixed, 1);
        if (!port_a || !port_b) return 75;
        (*sep_a)->poll(std::chrono::milliseconds(5));
        (*sep_b)->poll(std::chrono::milliseconds(5));
        (*sep_a)->stop();
        (*sep_b)->stop();

        // Two listeners sharing BOTH the same SharedOutboundsHandle AND the same io_context:
        // stopping the first must leave the second running and healthy until it stops too.
        auto shared_io = relay::make_shared_io_context();
        if (!shared_io) return 76;
        auto sh_a = relay::Server::create_shared(**shared_io);
        auto sh_b = relay::Server::create_shared(**shared_io);
        if (!sh_a || !sh_b) return 77;
        if (!(*sh_a)->set_dns_routing(dns) || !(*sh_b)->set_dns_routing(dns)) return 78;
        if (!(*sh_a)->use_shared_outbounds(*shared) || !(*sh_b)->use_shared_outbounds(*shared)) return 79;
        auto sh_port_a = (*sh_a)->start(0, relay::Inbound::socks5, 1);
        auto sh_port_b = (*sh_b)->start(0, relay::Inbound::http, 1);
        if (!sh_port_a || !sh_port_b) return 80;
        (*sh_a)->stop();
        sh_a->reset(); // Destroy S0 while S1 is still running on shared_io!
        if (!(*sh_b)->healthy()) return 81;
        (*sh_b)->poll(std::chrono::milliseconds(5));
        (*sh_b)->stop();
    }

    std::println("Proxy feature APIs, shared outbounds and standalone worker-count restarts passed");
}
