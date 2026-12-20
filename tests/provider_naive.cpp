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
    return 0;
}
