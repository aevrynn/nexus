import std;
import provider;

int main() {
    constexpr std::string_view yaml = R"(
proxies:
  - {name: default, type: naive, server: a.test, port: 443}
  - {name: explicit, type: naive, server: a.test, port: 443, protocol: https, network: quic}
  - {name: h3, type: naive, server: a.test, port: 443, protocol: quic, sni: edge.test, username: alice, password: example, udp: true}
  - {name: bad, type: naive, server: a.test, port: 443, protocol: unknown}
  - {name: legacy, type: naive, server: a.test, port: 443, network: quic}
)";
    auto doc = provider::parse_subscription(yaml, provider::ProviderFormat::clash_yaml);
    if (!doc || doc->proxies.size() != 4 || doc->warnings.size() != 1 || !doc->warnings[0].contains("bad")) return 1;
    auto const& nodes = doc->proxies;
    if (nodes[0].naive_protocol != "h2" || nodes[1].naive_protocol != "h2") return 2;
    if (nodes[2].naive_protocol != "h3" || nodes[3].naive_protocol != "h3") return 3;
    if (nodes[2].sni != "edge.test" || nodes[2].username != "alice" || nodes[2].secret != "example") return 4;
    for (auto const& node : nodes)
        if (node.protocol != provider::ProxyProtocol::naive || node.udp || !node.tls_enabled) return 5;
    constexpr auto format = provider::ProviderFormat::singbox_json;
    auto parsed = provider::parse_subscription(R"({"outbounds":[{"type":"naive","tag":"n","server":"edge.test",
        "server_port":443,"username":"u","password":"example","quic":true,"stream_receive_window":"128 KB",
        "connection_receive_window":"2MB","tls":{"enabled":true}}]})", format);
    if (!parsed || parsed->proxies.size() != 1) return 6;
    auto const& proxy = parsed->proxies.front();
    if (proxy.naive_protocol != "h3" || proxy.naive_stream_window != 131072 ||
        proxy.naive_connection_window != 2097152) return 7;
    auto secret = [](std::string_view, std::string_view value) -> std::expected<std::string, std::string> {
        if (value != "example") return std::unexpected("unexpected secret");
        return "/run/nexus/provider-password";
    };
    auto generated = provider::emit_outbound_kdl(proxy, secret, "/etc/nexus/ca.pem");
    if (!generated || !generated->contains(R"(protocol "h3")") ||
        !generated->contains("stream-receive-window 131072") ||
        !generated->contains("connection-receive-window 2097152") ||
        !generated->contains(R"(password-file="/run/nexus/provider-password")") ||
        generated->contains(R"("example")")) return 9;
    if (provider::emit_outbound_kdl(nodes.front(), secret, "/etc/nexus/ca.pem")) return 10;
    for (auto bad : {
        R"("network":"udp")", R"("quic":1)", R"("quic_session_receive_window":"1MB")",
        R"("stream_receive_window":"128KB")", R"("stream_receive_window":"32KB","connection_receive_window":"2MB")",
        R"("stream_receive_window":"4MB","connection_receive_window":"2MB")",
        R"("stream_receive_window":65536,"connection_receive_window":"4097MB")"}) {
        std::string text = R"({"outbounds":[{"type":"direct","tag":"d"},{"type":"naive","tag":"n","server":"edge.test","server_port":443,)";
        if (provider::parse_subscription(text + bad + "}]}", format)) return 8;
    }
    return 0;
}
