#include "../include/nexus/protocol_quic_tunnel.h"
import std;
import config;
import relay.http3_datagrams.binding;

namespace h3 = relay::http3_datagrams;

auto replace(std::string text, std::string_view from, std::string_view to) -> std::string {
    auto at = text.find(from);
    if (at == text.npos) throw std::runtime_error("fixture");
    text.replace(at, from.size(), to);
    return text;
}

auto main() -> int {
    struct Secret {
        std::filesystem::path path;
        ~Secret() { std::error_code ec; std::filesystem::remove(path, ec); }
    } secret{std::filesystem::temp_directory_path() /
        ("masque-config-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))};
    std::ofstream(secret.path) << "approved\n";
    std::filesystem::permissions(secret.path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    auto directory = secret.path.parent_path().generic_string();
    auto text = std::format(R"(
inbounds {{
  inbound "masque" type="masque" {{
    listen host="127.0.0.1" port=9443
    authority "localhost"
    authentication {{ bearer-file "{0}"; }}
    tls {{ certificate-file "{1}/cert"; private-key-file "{1}/key"; }}
    allow cidr="127.0.0.0/8" first-port=1 last-port=65535
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
)", secret.path.generic_string(), directory);
    auto prepare = [](std::string_view input) -> std::expected<h3::Binding, std::string> {
        auto parsed = config::parse_kdl(input);
        if (!parsed) return std::unexpected(parsed.error());
        if (parsed->inbounds.size() != 1 || !parsed->inbounds.front().http3_datagrams) return std::unexpected("missing listener");
        auto const& spec = parsed->inbounds.front().http3_datagrams->application;
        if (!spec.structured_options || !spec.options.empty() || spec.library != "module:masque")
            return std::unexpected("missing MASQUE option block");
        return h3::Binding::load(spec, h3::Role::inbound);
    };
    auto valid = prepare(text);
    if (!valid || !(valid->settings.flags & NX_QUIC_FIXED_UDP) || valid->has_link()) return 1;
    for (auto const& invalid : {
        replace(text, "127.0.0.0/8", "127.0.0.1/8"),
        replace(text, "127.0.0.0/8", "127.0.0.0/33"),
        replace(text, "first-port=1", "first-port=0"),
        replace(text, secret.path.generic_string(), "relative"),
        replace(text, "    allow cidr=\"127.0.0.0/8\" first-port=1 last-port=65535\n", "")}) {
        auto result = prepare(invalid);
        if (result || result.error().contains(secret.path.generic_string())) return 2;
    }
    auto grouped = replace(text, "inbound \"masque\" type=\"masque\" {", "masque \"masque\" {");
    if (!prepare(grouped)) return 3;
    auto overlap = replace(text, "}\noutbounds", std::format(R"(  inbound "hy" type="hysteria2" {{
    listen host="127.0.0.1" port=9443
    authentication {{ user "a" password-file="{0}/pass"; }}
    tls {{ certificate-file "{0}/cert"; private-key-file "{0}/key"; }}
  }}
}}
outbounds)", directory));
    if (config::parse_kdl(overlap)) return 4;
    auto explicit_plugin = std::format(R"(
libraries {{ - "web-tunnel" module="masque"; }}
inbounds {{
  web-tunnel.masque "proxy" {{
    transport "http3-datagram"
    listen host="127.0.0.1" port=9443
    tls {{ certificate-file "{1}/cert"; private-key-file "{1}/key"; }}
    options {{
      authority "localhost"
      authentication {{ bearer-file "{0}"; }}
      allow cidr="127.0.0.0/8" first-port=1 last-port=65535
    }}
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
)", secret.path.generic_string(), directory);
    auto external = prepare(explicit_plugin);
    if (!external || external->settings.flags != valid->settings.flags) return 5;
    // The detached block keeps its nested bearer-file after the original
    // configuration is gone. Text must not override a structured block.
    auto detached = config::parse_kdl(explicit_plugin).value().inbounds.front().http3_datagrams->application;
    if (!h3::Binding::load(detached, h3::Role::inbound)) return 9;
    detached.options = "ambiguous";
    auto mixed = h3::Binding::load(detached, h3::Role::inbound);
    if (mixed || mixed.error() != config::PluginSpec::mixed_options_error) return 10;
    if (prepare(replace(explicit_plugin, "web-tunnel.masque", "web-tunnel.masque-client")) ||
        config::parse_kdl(replace(explicit_plugin, R"(web-tunnel.masque "proxy")",
            R"(inbound "proxy" type="plugin")"))) return 8;
    auto ip = replace(text, "    allow cidr=", R"(    connect-ip {
      interface-name "mq0"
      local-address "10.24.0.1/24"
      client-address "10.24.0.2/32"
      allow-ip "10.24.0.0/24"
    }
    allow cidr=)");
    auto prepared_ip = prepare(ip);
    if (!prepared_ip || !prepared_ip->has_link() || prepare(replace(ip, "10.24.0.2/32", "10.24.0.1/32")))
        return 6;
    // The host projects the network mode. The selected endpoint checks
    // whether host bits are legal in the requested client lease pool.
    auto server = std::format(R"(
endpoints {{
  masque-server "pool" {{
    listen "127.0.0.1:8443"
    authority "masque.example"
    authentication {{ bearer-file "{0}"; }}
    tls {{ certificate-file "{1}/cert"; private-key-file "{1}/key"; }}
    address "10.71.0.1/24"
    client-address "10.71.0.2/24"
    advertise-routes "10.71.0.0/24"
    allow-ip "10.71.0.0/24"
  }}
}}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
)", secret.path.generic_string(), directory);
    auto load_server = [](std::string_view input) -> std::expected<h3::Binding, std::string> {
        auto parsed = config::parse_kdl(input);
        if (!parsed) return std::unexpected(parsed.error());
        auto& ep = std::get<config::Http3ServerEndpoint>(parsed->endpoints.at(0).config);
        return h3::Binding::load(ep.application, h3::Role::server);
    };
    auto system = replace(server, "    listen", "    system #true\n    listen");
    auto bad_pool = load_server(system);
    if (bad_pool || !bad_pool.error().contains("client-address") || !load_server(server) ||
        !load_server(replace(system, "10.71.0.2/24", "10.71.0.2/32"))) return 7;
    std::println("MASQUE KDL role selection, policy and UDP overlap passed");
}
