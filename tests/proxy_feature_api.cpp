import std;
import relay;
import config;
import relay.module_loader;
import platform.os_fs;
#include "support/stream_credentials.hpp"

auto main() -> int {
    auto server = relay::Server::create();
    if (!server) return 1;

    using Traffic = relay::TrafficProtocol;
    using Protocol = config::TcpProxyProtocol;
    // Distinguish an unavailable module from a malformed configuration. A
    // failed admission must leave this same server available for later use.
    auto invalid_setup = [&](std::string const& library) {
        config::PluginSpec spec{.library=library};
        auto descriptor = relay::plugin_descriptor(library, {}, 0);
        config::TcpProxyOutbound proxy{.protocol=Protocol::plugin,
            .tls=config::TcpProxyTls{.server_name="localhost"}, .plugin=spec, .host="127.0.0.1", .port=443};
        auto invalid = (*server)->add_tcp_proxy(proxy);
        if (invalid || invalid.error().empty() || (!descriptor && invalid.error() != descriptor.error())) return false;
        auto admission = (*server)->prepare_admission(spec, {}, Traffic::plugin, Traffic::plugin_udp, nullptr);
        if (admission || admission.error().empty()) return false;
        auto started = (*server)->start(0, relay::Inbound::admission);
        auto expected = admission.error() == "TLS stream admission is unavailable in this build"
            ? std::errc::operation_not_supported : std::errc::invalid_argument;
        return !started && started.error() == expected;
    };
    if (!invalid_setup("module:vless")) return 2;
    if (!invalid_setup("module:trojan")) return 45;
    if (!invalid_setup("module:anytls")) return 50;
    config::TcpProxyOutbound malformed_tls{.protocol=Protocol::http_connect,
        .tls=config::TcpProxyTls{.server_name="localhost", .key_exchange=static_cast<config::TlsKeyExchange>(-1)},
        .host="127.0.0.1", .port=443};
    auto exchange = (*server)->add_tcp_proxy(malformed_tls);
    if (exchange || exchange.error() != "invalid TLS key exchange") return 3;

    config::PluginSpec spec{.library="module:shadowsocks", .options="2022-blake3-aes-128-gcm"};
    auto invalid = (*server)->add_tcp_proxy({.protocol=Protocol::plugin, .plugin=spec});
    if (invalid || invalid.error() != "invalid TCP proxy outbound options") return 6;
    auto bad_key = (*server)->prepare_keyed_inbound(spec, {}, Traffic::plugin, Traffic::plugin_udp);
    if (bad_key || bad_key.error().empty()) return 7;
    auto ss_start = (*server)->start(0, relay::Inbound::plugin);
    if (ss_start || ss_start.error() != std::errc::invalid_argument) return 9;
#ifdef MCPP_FEATURE_SS2022
    stream_test::Credential key("AAAAAAAAAAAAAAAAAAAAAA==");
    spec.host.emplace().key_files.push_back(key.path.string());
    auto add_stream = [&](relay::Server& target, std::uint16_t port, std::optional<std::size_t> bootstrap = {},
                          relay::TcpSocketOptions options = {}) {
        return target.add_tcp_proxy({.protocol=Protocol::plugin, .udp=true, .plugin=spec, .host="127.0.0.1",
            .port=port, .bootstrap_index=bootstrap, .tcp_options=options});
    };
    auto listener = relay::Server::create();
    if (!listener || !(*listener)->prepare_keyed_inbound(spec, {}, Traffic::plugin, Traffic::plugin_udp))
        return 8;
    if ((*listener)->prepare_keyed_inbound(spec, {}, Traffic::plugin, Traffic::plugin_udp)) return 4;
#else
    auto builtin = relay::plugin_descriptor(spec.library, {}, 0);
    auto missing = (*server)->add_tcp_proxy({.protocol=Protocol::plugin, .plugin=spec, .host="127.0.0.1", .port=443});
    if (missing || missing.error().empty() || (!builtin && missing.error() != builtin.error())) return 8;
#endif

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
#ifdef MCPP_FEATURE_SS2022
    for (unsigned i=0;i<3;++i) if (!add_stream(**server,443)) return 17;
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
    if (add_stream(**server,443,{},invalid_tcp)) return 25;
    auto physical=add_stream(**server,443,{},tcp);
    if (!physical) return 26;
    std::array invalid_socket_detour{relay::OutboundDetour{*physical,0}};
    if ((*server)->set_outbound_detours(invalid_socket_detour)) return 27;
    std::array use_physical{relay::OutboundDetour{4,*physical}};
    if (!(*server)->set_outbound_detours(use_physical)) return 28;
#endif

    // A standalone server creates its own DNS generation. Repeated starts with
    // different worker counts must release and recreate its reader bindings.
    for (unsigned workers : {1U, 2U, 1U, 3U}) {
        if (!(*server)->set_proxy_request("module:socks5")) std::abort();
        auto port = (*server)->start(0, relay::Inbound::request, workers);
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
#ifdef MCPP_FEATURE_SS2022
        for (unsigned i = 0; i < 4; ++i)
            if (!add_stream(**builder, static_cast<std::uint16_t>(443 + i), 0)) return 62;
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
#ifdef MCPP_FEATURE_SS2022
        if ((*sep_a)->use_shared_outbounds(*shared)) return 68;
#endif
        if (!(*sep_a)->set_dns_routing(dns) || !(*sep_b)->set_dns_routing(dns)) return 69;
        if (!(*sep_a)->use_shared_outbounds(*shared) || !(*sep_b)->use_shared_outbounds(*shared)) return 70;
        if ((*sep_a)->shared_outbounds_handle().get() != (*sep_b)->shared_outbounds_handle().get()) return 71;
#ifdef MCPP_FEATURE_SS2022
        if (!(*sep_a)->has_packet_outbound(5) || (*sep_a)->has_packet_outbound(6)) return 72;
        if (!(*sep_a)->set_indexed_routes({}, 5) || !(*sep_b)->set_indexed_routes({}, 5)) return 73;
        if (!(*sep_a)->compile_route_snapshot({}, 5, {}, {})) return 74;
#endif
        if (!(*sep_a)->set_proxy_request("module:socks5")) std::abort();
        auto port_a = (*sep_a)->start(0, relay::Inbound::request, 2);
        if (!(*sep_b)->set_proxy_request("module:socks5")) std::abort();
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
        if (!(*sh_a)->set_proxy_request("module:socks5")) std::abort();
        auto sh_port_a = (*sh_a)->start(0, relay::Inbound::request, 1);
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
