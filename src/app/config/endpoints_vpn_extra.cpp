// IP listener endpoint configuration and TLS policy.
module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using namespace config::kdl;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;
    auto parse_plugin_spec(Node&, std::optional<PluginSpec>&) -> std::expected<void, std::string>;
    auto parse_endpoint_l3_field(Node const&, EndpointL3Options&, std::uint16_t&, std::uint16_t, std::uint16_t, bool = false)
        -> std::expected<bool, std::string>;

    [[gnu::cold, clang::minsize]] auto parse_ip_listener_endpoint(Node& node, IpListenerEndpoint& out)
        -> std::expected<void, std::string> {
        auto type = text_property(node, "type");
        bool external = type && *type == "plugin";
        bool ls = false, tr = false, tls_s = false;
        std::uint16_t l3_seen = 0;
        glaze::KdlDocument options;
        for (auto& c : node.children) {
            auto parsed = parse_endpoint_l3_field(c, out.l3, l3_seen, external ? 68 : 576, external ? 65535 : 1500);
            if (!parsed) return std::unexpected(parsed.error());
            if (*parsed) continue;
            if (c.name == "listen") {
                auto h = text_property(c, "host");
                auto pv = property(c, "port");
                auto port = pv ? integer(*pv) : std::nullopt;
                auto network = external ? text_property(c, "network") : nullptr;
                if (ls || c.tag || !c.arguments.empty() || !c.children.empty() ||
                    c.properties.size() != 2u + bool(network) || !h || !port || !*port || *port > 65535)
                    return error("invalid IP listener address");
                if (auto a4 = dns_ipv4(*h)) std::ranges::copy(*a4, out.listen_address.begin());
                else if (auto a6 = dns_ipv6(*h)) { out.listen_address = *a6; out.listen_ipv6 = true; }
                else return error("IP listener host must be a numeric address");
                if (network && *network != "udp" && *network != "tcp") return error("invalid IP listener network");
                if (network) out.stream = *network == "tcp";
                out.listen_host = *h;
                out.listen_port = static_cast<std::uint16_t>(*port);
                ls = true;
            } else if (c.name == "transport") {
                auto value = scalar(c);
                if (std::exchange(tr, true) || !value ||
                    (external ? *value != "ip-listener" : *value != "udp" && *value != "tcp"))
                    return error("invalid IP listener transport");
                if (!external) out.stream = *value == "tcp";
            } else if (c.name == "tls") {
                if (tls_s || c.tag || !c.arguments.empty() || !c.properties.empty())
                    return error("invalid IP listener tls");
                bool vcc = false;
                for (auto const& tc : c.children) {
                    if (tc.name == "certificate-file") {
                        auto v = scalar(tc);
                        if (!out.certificate_file.empty() || !v || !absolute_path(*v)) return error("invalid IP listener certificate-file");
                        out.certificate_file = *v;
                    } else if (tc.name == "private-key-file") {
                        auto v = scalar(tc);
                        if (!out.private_key_file.empty() || !v || !absolute_path(*v)) return error("invalid IP listener private-key-file");
                        out.private_key_file = *v;
                    } else if (tc.name == "certificate-provider") {
                        return error("IP listener does not support certificate-provider; configure certificate-file and private-key-file");
                    } else if (tc.name == "client-ca-file") {
                        auto v = scalar(tc);
                        if (!out.client_ca_file.empty() || !v || !absolute_path(*v)) return error("invalid IP listener client-ca-file");
                        out.client_ca_file = *v;
                    } else if (tc.name == "verify-client-certificate") {
                        auto v = scalar(tc);
                        if (vcc || !v) return error("invalid IP listener verify-client-certificate");
                        if (*v == "require") out.verify_client_certificate = ClientCertVerify::require;
                        else if (*v == "optional") out.verify_client_certificate = ClientCertVerify::optional;
                        else if (*v == "none") out.verify_client_certificate = ClientCertVerify::none;
                        else return error("verify-client-certificate must be require, optional, or none");
                        vcc = true;
                    } else return error("unsupported IP listener tls field: ", tc.name);
                }
                if (out.certificate_file.empty() || out.private_key_file.empty())
                    return error("IP listener tls requires certificate-file and private-key-file");
                tls_s = true;
            } else if (!external) {
                if (PluginSpec::is_field(c.name)) return error("unexpected library field on native IP listener");
                options.push_back(std::move(c));
            } else if (c.name != "options" && c.name != "library" && c.name != "protocol") {
                return error("unsupported IP listener field: ", c.name);
            }
        }
        if (!ls) return error("IP listener requires listen");
        if (!tls_s && !external) return error("openvpn-server requires tls");
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = external ? "nx0" : "ovpns0";
        if (external) {
            std::optional<PluginSpec> spec;
            if (auto ok = parse_plugin_spec(node, spec); !ok) return ok;
            if (!tr || !spec || spec->host) return error("invalid IP listener transport binding");
            out.application = std::move(*spec);
            return {};
        }
        out.application.library = "builtin:openvpn";
        // A static projection for the endpoint list. The module computes
        // actual gateway addresses and validates all pool constraints.
        for (auto const& option : options) if (option.name == "address")
            for (auto const& arg : option.arguments)
                if (auto value = string(arg)) out.addresses.push_back(*value);
        out.application.structured_options = std::move(options);
        return {};
    }
}
