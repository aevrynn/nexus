// TLS-backed IP endpoints share device, dial and certificate settings.
module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using namespace config::kdl;
    auto parse_outbound_tls_fragment(g::KdlNode const&, OutboundTlsFragment&) -> std::expected<void, std::string>;
    auto parse_tcp_dial_option(Node const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_endpoint_l3_field(Node const&, EndpointL3Options&, std::uint16_t&, std::uint16_t, std::uint16_t, bool = false)
        -> std::expected<bool, std::string>;
    auto parse_endpoint_dial_field(Node const&, std::optional<std::string>&, std::optional<std::string>&,
        TcpSocketOptions&, std::string_view) -> std::expected<void, std::string>;

    namespace {
        auto parse_client_tls(Node const& tls, TlsIpEndpoint& out, std::string_view label)
            -> std::expected<void, std::string> {
            if (tls.tag || !tls.arguments.empty() || !tls.properties.empty())
                return error(label, " tls takes children only");
            bool sni = false, ca = false, verify = false, kx_s = false, fp_s = false, frag_s = false;
            for (auto const& c : tls.children) {
                if (c.name == "server-name") {
                    auto v = scalar(c);
                    if (sni || !v || !endpoint_name(*v)) return error("invalid ", label, " server-name");
                    out.server_name = *v; sni = true;
                } else if (c.name == "ca-file") {
                    auto v = scalar(c);
                    if (ca || !v || !absolute_path(*v)) return error("invalid ", label, " ca-file");
                    out.ca_file = *v; ca = true;
                } else if (c.name == "verify") {
                    auto v = boolean(c);
                    if (verify || !v || !*v) return error(label, " TLS verify must be #true");
                    verify = true;
                } else if (c.name == "certificate-sha256") {
                    if (auto ok = parse_certificate_sha256(c, out.certificate_sha256); !ok) return std::unexpected(std::move(ok.error()));
                } else if (c.name == "key-exchange") {
                    auto v = scalar(c);
                    if (kx_s || !v) return error("invalid ", label, " key-exchange");
                    if (*v == "x25519") out.key_exchange = TlsKeyExchange::x25519;
                    else if (*v == "x25519-mlkem768") out.key_exchange = TlsKeyExchange::x25519_mlkem768;
                    else if (*v == "x25519-mlkem768-only") out.key_exchange = TlsKeyExchange::x25519_mlkem768_only;
                    else return error("invalid ", label, " key-exchange");
                    kx_s = true;
                } else if (c.name == "fingerprint") {
                    auto v = scalar(c);
                    auto parsed = v ? parse_tls_fingerprint(*v) : std::nullopt;
                    if (fp_s || !parsed) return error("invalid ", label, " fingerprint");
                    out.fingerprint = *parsed; fp_s = true;
                } else if (c.name == "client-cert-file") {
                    auto v = scalar(c);
                    if (out.client_cert_file || !v || !absolute_path(*v)) return error("invalid ", label, " client-cert-file");
                    out.client_cert_file = *v;
                } else if (c.name == "client-key-file") {
                    auto v = scalar(c);
                    if (out.client_key_file || !v || !absolute_path(*v)) return error("invalid ", label, " client-key-file");
                    out.client_key_file = *v;
                } else if (c.name == "tls-fragment") {
                    if (frag_s) return error("duplicate tls-fragment");
                    if (auto ok = parse_outbound_tls_fragment(c, out.tls_fragment); !ok) return std::unexpected(std::move(ok.error()));
                    frag_s = true;
                } else if (c.name == "alpn") {
                    if (auto ok = parse_alpn_list(c, out.alpn); !ok) return std::unexpected(std::move(ok.error()));
                } else {
                    return error({"unsupported ", label, " tls field: ", c.name});
                }
            }
            if (!kx_s && fingerprint_defaults_pq(out.fingerprint)) out.key_exchange = TlsKeyExchange::x25519_mlkem768;
            if (out.client_cert_file.has_value() != out.client_key_file.has_value())
                return error(label, " client-cert-file and client-key-file must be set together");
            return {};
        }

        // GUI and subscription parsing never executes a plugin. Preserve the
        // ordered application fields for the trusted configuration factory.
        [[gnu::cold, clang::minsize]] auto client_options(Node& node, TlsIpEndpoint& out,
                                                         std::string_view label, bool forward_timeout)
            -> std::expected<glaze::KdlDocument, std::string> {
            std::uint16_t seen{};
            bool tls = false, timeout = false;
            glaze::KdlDocument options;
            options.reserve(node.children.size() + 2);
            for (auto& field : node.children) {
                auto l3 = parse_endpoint_l3_field(field, out.l3, seen, 576, 1500);
                if (!l3) return std::unexpected(std::move(l3.error()));
                if (*l3) continue;
                if (field.name == "tls") {
                    if (std::exchange(tls, true)) return error("duplicate ", label, " TLS");
                    if (auto r = parse_client_tls(field, out, label); !r) return std::unexpected(std::move(r.error()));
                } else if (field.name == "connect-timeout-ms") {
                    auto value = connect_timeout(field);
                    if (std::exchange(timeout, true) || !value) return error("invalid ", label, " connect-timeout-ms");
                    out.connect_timeout_ms = *value;
                    if (forward_timeout) options.push_back(std::move(field));
                } else if (field.name == "domain-resolver" || field.name == "detour") {
                    auto r = parse_endpoint_dial_field(field, out.detour, out.bootstrap_resolver, out.tcp_options, label);
                    if (!r) return std::unexpected(std::move(r.error()));
                } else {
                    auto dial = parse_tcp_dial_option(field, out.tcp_options);
                    if (!dial) return std::unexpected(std::move(dial.error()));
                    if (!*dial) options.push_back(std::move(field));
                }
            }
            options.push_back({.name = "mtu", .arguments = {{std::uint64_t{out.l3.mtu}, {}}}});
            return options;
        }
    }

    [[gnu::cold, clang::minsize]] auto parse_openvpn_client_endpoint(Node& node, TlsIpEndpoint& out)
        -> std::expected<void, std::string> {
        out.application.library = "module:openvpn";
        out.port = 1194;
        auto options = client_options(node, out, "OpenVPN", true);
        if (!options) return std::unexpected(std::move(options.error()));
        std::optional<bool> stream;
        for (auto const& field : *options) {
            if (field.name == "server" || field.name == "servers") {
                if (!out.host.empty() || (field.name == "servers" && field.children.empty()))
                    return error("expected one server or servers block");
                auto const& first = field.name == "server" ? field : field.children.front();
                auto host = text_property(first, "host");
                auto value = property(first, "port");
                auto port = value ? integer(*value) : std::nullopt;
                if (!host || !endpoint_name(*host) || !port || !*port || *port > 65535)
                    return error("invalid OpenVPN dial target");
                out.host = *host;
                out.port = static_cast<std::uint16_t>(*port);
                if (field.name == "server")
                    if (auto mode = text_property(first, "transport")) stream = *mode == "tcp";
            } else if (field.name == "transport") {
                auto value = scalar(field);
                if (!value || (*value != "tcp" && *value != "udp")) return error("invalid OpenVPN transport");
                stream = *value == "tcp";
            }
        }
        if (out.host.empty()) return error("OpenVPN client endpoint requires a dial target");
        if (out.server_name.empty()) out.server_name = out.host;
        if (!stream.value_or(false) && out.tcp_options.tcp_configured())
            return error("UDP transport does not support TCP socket options");
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "ovpn0";
        out.application.structured_options = std::move(*options);
        return {};
    }

    [[gnu::cold, clang::minsize]] auto parse_openconnect_endpoint(Node& node, TlsIpEndpoint& out)
        -> std::expected<void, std::string> {
        out.application.library = "module:openconnect";
        out.port = 443;
        auto options = client_options(node, out, "OpenConnect", false);
        if (!options) return std::unexpected(std::move(options.error()));
        for (auto const& field : *options) {
            if (field.name != "server") continue;
            if (!out.host.empty()) return error("duplicate OpenConnect server");
            if (auto r = parse_endpoint_node(field, out.host, out.port, "OpenConnect server"); !r) return r;
        }
        if (out.host.empty()) return error("OpenConnect endpoint requires server");
        if (out.server_name.empty()) out.server_name = out.host;
        if (out.alpn.empty()) out.alpn.emplace_back("http/1.1");
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "oc0";
        options->push_back({.name = "server-name", .arguments = {{out.server_name, {}}}});
        out.application.structured_options = std::move(*options);
        return {};
    }
}
