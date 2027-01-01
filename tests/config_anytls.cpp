import std;
import config;
import config.kdl_common;

namespace {
    constexpr std::string_view incoming = R"(anytls "in" {
 listen host="::1" port=8443;
 authentication { user "alice" password-file="/tmp/password"; }
 tls { certificate-file "/tmp/cert"; private-key-file "/tmp/key"; }
})";
    constexpr std::string_view connection = R"(server host="remote.test" port=443;
authentication { password-file "/tmp/password"; }
tls { server-name "remote.test"; ca-file "/tmp/ca"; verify #true; }
)";
    auto document(std::string_view options = {}, std::string_view extra_outbounds = {},
                  std::string_view inbound = incoming, std::string_view extra_top = {},
                  std::string_view carrier = connection) -> std::expected<config::Config, std::string> {
        return config::parse_kdl(std::format(R"(
inbounds {{ {} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "edge" type="anytls" {{ {} {} }}
    {}
}}
{}
routing {{ final "edge"; }}
)", inbound, carrier, options, extra_outbounds, extra_top));
    }
}

auto main() -> int {
    auto defaults = document();
    if (!defaults || defaults->default_outbound != 2 || defaults->tunnel_count() != 1 ||
        defaults->inbounds.size() != 1 || defaults->tcp_proxy_outbounds.size() != 1) return 1;
    auto const& in = defaults->inbounds.front();
    if (in.type != config::Inbound::admission || !in.admission || !in.listen_ipv6 || !in.plugin ||
        in.plugin->library != "builtin:anytls" || in.admission->users.size() != 1 ||
        in.admission->users.front().name != "alice" ||
        in.admission->users.front().password_file != "/tmp/password") return 2;
    auto const& out = defaults->tcp_proxy_outbounds.front().config;
    if (out.protocol != config::TcpProxyProtocol::plugin || !out.udp || !out.tls || !out.plugin ||
        out.plugin->library != "builtin:anytls" || !out.plugin->host || !out.plugin->options.empty() ||
        out.plugin->structured_options ||
        out.plugin->host->password_file != "/tmp/password" || out.tls->server_name != "remote.test") return 3;
    for (auto flag : {"#true", "#false"}) {
        auto fast = document(std::string("tcp-fast-open ") + flag + ";");
        if (!fast || fast->tcp_proxy_outbounds.front().config.tcp_options.tcp_fast_open !=
                     (std::string_view(flag) == "#true")) return 4;
    }
    for (auto bad : {"tcp-fast-open 1;", "tcp-fast-open #true; tcp-fast-open #false;",
                     "tcp-fast-open #true; detour \"direct\";", "detour \"edge\"", "detour \"missing\"",
                     "domain-resolver \"missing\"", "password \"inline\"", "fallback \"other\"",
                     "transport \"xhttp\"", "tls { verify #false; }", "udp #false", "udp-mode \"native\"",
                     "host-password-file \"/tmp/override\"", "options { pool {} }", "multiplex { enabled #true; }"})
        if (document(bad)) return 5;

    auto configured = document(R"(pool { max-sessions 8; min-idle 2; idle-timeout-ms 60000; check-interval-ms 1000; }
connect-timeout-ms 12000;
domain-resolver "dns";
detour "lower";
)", R"(outbound "lower" type="trojan" {
server host="127.0.0.1" port=443;
authentication { password-file "/tmp/password"; }
tls { server-name "localhost"; ca-file "/tmp/ca"; verify #true; }
})", incoming, R"(dns { servers { server "dns" type="udp" host="127.0.0.1"; }; })");
    if (!configured || configured->tunnel_count() != 2 || configured->tcp_proxy_outbounds.size() != 2) return 6;
    auto edge = config::configured_outbound_index(*configured, "edge");
    auto lower = config::configured_outbound_index(*configured, "lower");
    if (!edge || !lower || *edge < 2 || *edge > 3 || *edge == *lower || configured->default_outbound != *edge)
        return 7;
    auto const& value = configured->tcp_proxy_outbounds[*edge - 2].config;
    if (value.detour_index != lower || value.bootstrap_index != 0 || value.connect_timeout_ms != 12000 ||
        !value.plugin || !value.plugin->structured_options || !value.plugin->options.empty()) return 8;
    auto options = value.plugin->structured_options.nodes();
    if (options.size() != 1 || options.front().name != "pool") return 9;
    auto const& fields = options.front().children;
    if (fields.size() != 4 || fields.front().name != "max-sessions" || config::kdl::integer(fields[0]) != 8 ||
        config::kdl::integer(fields[1]) != 2 || config::kdl::integer(fields[2]) != 60000 ||
        config::kdl::integer(fields[3]) != 1000) return 10;

    auto grpc = document(R"(transport "grpc" { service-name "svc"; authority "remote.test"; };)");
    if (!grpc || !grpc->tcp_proxy_outbounds.front().config.grpc) return 11;
    auto tls = [](std::string_view extra) {
        return std::format(R"(server host="remote.test" port=443;
authentication {{ password-file "/tmp/password"; }}
tls {{ server-name "remote.test"; ca-file "/tmp/ca"; verify #true; {} }}
)", extra);
    };
    for (auto bad : {"record-size-limit 63;", "record-size-limit 16386;", "record-size-limit 64; record-size-limit 65;",
                     "fingerprint \"tls12\"; record-size-limit 1024;", "fingerprint \"tls12\"; key-exchange \"x25519-mlkem768\";"})
        if (document({}, {}, incoming, {}, tls(bad))) return 12;
    auto alpn = document(R"(transport "grpc" { service-name "svc"; authority "remote.test"; };)",
                         {}, incoming, {}, tls(R"(record-size-limit 16385; alpn "h2" "http/1.1";)"));
    if (!alpn || !alpn->tcp_proxy_outbounds.front().config.tls ||
        alpn->tcp_proxy_outbounds.front().config.tls->record_size_limit != 16385 ||
        alpn->tcp_proxy_outbounds.front().config.tls->alpn != std::vector<std::string>{"h2", "http/1.1"}) return 13;
    for (auto bad : {R"(anytls "in" { listen host="127.0.0.1" port=8443; authentication "none"; })",
        R"(anytls "in" { listen host="127.0.0.1" port=8443; authentication { user "x" password-file="relative"; } tls { certificate-file "/tmp/cert"; private-key-file "/tmp/key"; } })",
        R"(anytls "in" { listen host="127.0.0.1" port=8443; authentication { user "x" password-file="/tmp/a"; user "x" password-file="/tmp/b"; } tls { certificate-file "/tmp/cert"; private-key-file "/tmp/key"; } })"})
        if (document({}, {}, bad)) return 14;
    if (document({}, std::format(R"(outbound "edge" type="trojan" {{ {} }})", connection))) return 15;
    if (document("detour \"lower\";", std::format(R"(outbound "lower" type="trojan" {{ {} detour "edge"; }})", connection)))
        return 16;

    auto alias = config::parse_kdl(R"(
libraries { library "custom" builtin="anytls"; }
inbounds {
    custom "in" {
        listen host="::1" port=8443
        authentication { user "alice" password-file="/tmp/password"; }
        tls { certificate-file "/tmp/cert"; private-key-file "/tmp/key"; }
    }
}
outbounds {
    direct
    custom "edge" {
        server host="remote.test" port=443
        host-password-file "/tmp/password"
        tls { server-name "remote.test"; ca-file "/tmp/ca"; verify #true; }
        udp #true
    }
}
routing { final "edge"; }
)");
    if (!alias || alias->inbounds.size() != 1 || !alias->inbounds.front().admission ||
        alias->inbounds.front().plugin != in.plugin || alias->tcp_proxy_outbounds.size() != 1 ||
        alias->tcp_proxy_outbounds.front().config.plugin != out.plugin) return 17;
    std::println("AnyTLS native and explicit TLS profiles, pool projection, bootstrap, detours and cycles passed");
}
