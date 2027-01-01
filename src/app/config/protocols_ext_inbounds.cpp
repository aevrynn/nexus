// ShadowTLS inbound/outbound KDL configuration parsers.
module config;
import std;
import config.kdl_common;
import platform.ip_address;
import glaze;

namespace config {
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;
    auto parse_tcp_proxy_outbound(glaze::KdlNode&, TcpProxyProtocol, TcpProxyOutbound&)
        -> std::expected<void, std::string>;

    namespace {
        using namespace config::kdl;

        auto parse_ip_listen(Node const& child, std::array<std::uint8_t, 16>& addr, bool& ipv6,
                             std::string* out_host, std::string_view label) -> std::expected<std::uint16_t, std::string> {
            auto host = text_property(child, "host");
            auto val = property(child, "port");
            auto port = val ? integer(*val) : std::nullopt;
            if (child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size() != 2 ||
                !host || !port || !*port || *port > 65535)
                return error("invalid ", label, " listen");
            if (auto ip4 = dns_ipv4(*host)) { std::ranges::copy(*ip4, addr.begin()); ipv6 = false; }
            else if (auto ip6 = dns_ipv6(*host)) { addr = *ip6; ipv6 = true; }
            else return error(label, " listen requires numeric IP without zone");
            if (out_host) *out_host = *host;
            return static_cast<std::uint16_t>(*port);
        }

    }

    [[gnu::cold, clang::minsize]] auto parse_shadowtls_inbound(Node& node, InboundConfig& result)
        -> std::expected<std::uint16_t, std::string> {
        auto tag = argument(node);
        auto type = text_property(node, "type");
        if (!tag || !valid_name(*tag) || node.properties.size() != 1 || !type || *type != "shadowtls")
            return error("invalid ShadowTLS inbound");
        result.type = Inbound::plugin;
        glaze::KdlDocument options;
        for (auto& child : node.children) {
            if (child.name == "listen") {
                if (result.listen_address) return error("duplicate ShadowTLS listen");
                auto port = parse_ip_listen(child, result.listen_address.emplace(), result.listen_ipv6,
                                            &result.listen_host, "ShadowTLS");
                if (!port) return std::unexpected(std::move(port.error()));
                result.port = *port;
                continue;
            }
            // Retain names for user-limits before trusted plugin loading.
            // Credential interpretation and duplicate checks belong to the plugin.
            if (child.name == "authentication") {
                for (auto const& user : child.children) {
                    auto name = argument(user);
                    if (user.name != "user" || !name || !valid_name(*name))
                        return error("invalid ShadowTLS user");
                    result.user_limits.push_back({*name});
                }
            }
            options.push_back(std::move(child));
        }
        if (!result.port) return error("ShadowTLS inbound requires listen");
        auto& spec = result.plugin.emplace();
        spec.library = "builtin:shadowtls";
        spec.structured_options = std::move(options);
        return result.port;
    }

    [[gnu::cold, clang::minsize]] auto parse_shadowtls_outbound(Node& node, TcpProxyOutbound& out)
        -> std::expected<void, std::string> {
        Node carrier{.name = node.name, .arguments = node.arguments};
        carrier.children.push_back(Node{.name = "library", .arguments = {{std::string{"builtin:shadowtls"}, {}}}});
        Node options{.name = "options"};
        for (auto& field : node.children) {
            if (field.name == "authentication" || field.name == "strict-tls13") {
                options.children.push_back(std::move(field));
            } else if (field.name == "udp" || field.name == "udp-mode" || field.name == "transport" ||
                       field.name == "http-version" || field.name == "multiplex" ||
                       field.name == "finalmask" || PluginSpec::is_field(field.name)) {
                return error("unsupported ShadowTLS outbound field: ", field.name);
            } else {
                carrier.children.push_back(std::move(field));
            }
        }
        carrier.children.push_back(std::move(options));
        if (auto ok = parse_tcp_proxy_outbound(carrier, TcpProxyProtocol::plugin, out); !ok) return ok;
        if (!out.tls || out.tls->fingerprint == TlsFingerprint::tls12 || out.tls->ech != QuicEchOptions{} ||
            out.tls->tls_fragment != OutboundTlsFragment{} || out.tls->record_size_limit || out.tls->reality)
            return error("invalid ShadowTLS TLS settings");
        if (out.detour && out.tcp_options.tcp_fast_open)
            return error("tcp-fast-open belongs to the physical outbound");
        return {};
    }

}
