// MASQUE L3 CONNECT-IP client and server endpoint KDL parsers.
module config;
import std;
import config.kdl_common;
import encoding.base64;
import glaze;

namespace config {
    using namespace config::kdl;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;
    auto parse_tcp_dial_option(g::KdlNode const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_quic_ech_field(g::KdlNode const&, QuicEchOptions&) -> bool;
    auto parse_shared_inbound_tls_field(g::KdlNode const&, std::string&, std::string&,
        std::vector<std::string>&, bool&, bool&) -> std::expected<bool, std::string>;
    auto valid_ep_cidr(std::string_view, bool = false, bool = true) -> bool;
    auto parse_endpoint_l3_field(Node const&, EndpointL3Options&, std::uint16_t&, std::uint16_t = 68, std::uint16_t = 65535)
        -> std::expected<bool, std::string>;

    namespace {
        auto valid_header_name(std::string_view s) noexcept -> bool {
            return !s.empty() && s.size() <= 128 && std::ranges::all_of(s, [](unsigned char c) {
                return c > 32 && c < 127 && c != ':';
            });
        }

        auto parse_header_pair(Node const& c, std::vector<std::pair<std::string, std::string>>& headers)
            -> std::expected<void, std::string> {
            if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.size() != 2 || headers.size() >= 32)
                return error("MASQUE header requires name and value");
            auto k = string(c.arguments[0]), v = string(c.arguments[1]);
            if (!k || !v || !valid_header_name(*k) || v->size() > 1024)
                return error("invalid MASQUE header");
            headers.emplace_back(*k, *v);
            return {};
        }

        auto parse_masque_auth(Node const& c, std::string& bearer, std::string& user, std::string& pass)
            -> std::expected<void, std::string> {
            if (c.tag || !c.arguments.empty()) return error("invalid MASQUE authentication");
            if (!c.properties.empty()) {
                if (!c.children.empty()) return error("invalid MASQUE authentication");
                if (auto bf = text_property(c, "bearer-file"); bf && c.properties.size() == 1) {
                    if (!absolute_path(*bf)) return error("invalid MASQUE bearer-file");
                    bearer = *bf; return {};
                }
                auto u = text_property(c, "username"), p = text_property(c, "password-file");
                if (u && p && c.properties.size() == 2 && !u->empty() && absolute_path(*p)) {
                    user = *u; pass = *p; return {};
                }
                return error("MASQUE authentication requires bearer-file or username+password-file");
            }
            for (auto const& ac : c.children) {
                auto v = scalar(ac);
                if (ac.name == "bearer-file" && bearer.empty() && v && absolute_path(*v)) bearer = *v;
                else if (ac.name == "username" && user.empty() && v && !v->empty() && v->size() <= 255) user = *v;
                else if (ac.name == "password-file" && pass.empty() && v && absolute_path(*v)) pass = *v;
                else return error("invalid MASQUE authentication field: " + ac.name);
            }
            bool has_b = !bearer.empty(), has_u = !user.empty() || !pass.empty();
            if ((has_b && has_u) || (!has_b && (user.empty() || pass.empty())))
                return error("MASQUE authentication requires either bearer-file or username+password-file");
            return {};
        }
    }

    auto parse_masque_client_endpoint(Node const& node) -> std::expected<MasqueClientEndpoint, std::string> {
        MasqueClientEndpoint out;
        std::uint16_t l3_seen = 0;
        bool srv = false, auth_h = false, cred = false, tls_s = false, ver = false, fb = false;
        bool path_s = false, proto_s = false, hs_to = false, idle_to = false, conn_to = false, nb = false;
        for (auto const& c : node.children) {
            if (auto matched = parse_endpoint_l3_field(c, out.l3, l3_seen, 1280, 1500); !matched)
                return std::unexpected(matched.error());
            else if (*matched) continue;

            if (c.name == "server") {
                auto h = text_property(c, "host");
                auto pv = property(c, "port");
                auto port = pv ? integer(*pv) : std::nullopt;
                if (srv || c.tag || !c.arguments.empty() || !c.children.empty() ||
                    c.properties.size() != 2 || !h || !endpoint_name(*h) || !port || !*port || *port > 65535)
                    return error("invalid MASQUE client server");
                out.host = *h; out.port = static_cast<std::uint16_t>(*port); srv = true;
            } else if (c.name == "authority") {
                auto v = scalar(c);
                if (auth_h || !v || !endpoint_name(*v)) return error("invalid MASQUE authority");
                out.authority = *v; auth_h = true;
            } else if (c.name == "version") {
                auto v = integer(c);
                if (ver || !v || (*v != 1 && *v != 2 && *v != 3)) return error("MASQUE version must be 1, 2, or 3");
                out.version = static_cast<std::uint8_t>(*v); ver = true;
            } else if (c.name == "disable-version-fallback") {
                auto v = boolean(c);
                if (fb || !v) return error("invalid MASQUE disable-version-fallback");
                out.disable_version_fallback = *v; fb = true;
            } else if (c.name == "path") {
                auto v = scalar(c);
                if (path_s || !v || v->empty() || v->front() != '/' || v->size() > 512)
                    return error("invalid MASQUE path");
                out.path = *v; path_s = true;
            } else if (c.name == "protocol") {
                auto v = scalar(c);
                if (proto_s || !v || v->empty() || v->size() > 64 || !endpoint_name(*v))
                    return error("invalid MASQUE protocol");
                out.protocol = *v; proto_s = true;
            } else if (c.name == "header") {
                if (auto ok = parse_header_pair(c, out.headers); !ok) return std::unexpected(ok.error());
            } else if (c.name == "headers") {
                if (c.tag || !c.arguments.empty() || !c.properties.empty()) return error("invalid MASQUE headers block");
                for (auto const& hc : c.children) {
                    if (hc.name == "header") {
                        if (auto ok = parse_header_pair(hc, out.headers); !ok) return std::unexpected(ok.error());
                    } else if (auto v = scalar(hc); v && valid_header_name(hc.name) && v->size() <= 1024 && out.headers.size() < 32) {
                        out.headers.emplace_back(hc.name, *v);
                    } else return error("invalid MASQUE headers entry: " + hc.name);
                }
            } else if (c.name == "authentication") {
                if (cred) return error("duplicate MASQUE authentication");
                if (auto ok = parse_masque_auth(c, out.bearer_file, out.basic_username, out.basic_password_file); !ok)
                    return std::unexpected(ok.error());
                cred = true;
            } else if (c.name == "tls") {
                if (tls_s || c.tag || !c.arguments.empty() || !c.properties.empty())
                    return error("invalid MASQUE client tls");
                bool sni = false, ca = false, verify = false, kx_s = false, fp_s = false, rpk = false;
                for (auto const& tc : c.children) {
                    if (tc.name == "server-name") {
                        auto v = scalar(tc);
                        if (sni || !v || !endpoint_name(*v)) return error("invalid MASQUE server-name");
                        out.server_name = *v; sni = true;
                    } else if (tc.name == "ca-file") {
                        auto v = scalar(tc);
                        if (ca || !v || !absolute_path(*v)) return error("invalid MASQUE ca-file");
                        out.ca_file = *v; ca = true;
                    } else if (tc.name == "verify") {
                        auto v = boolean(tc);
                        if (verify || !v || !*v) return error("MASQUE TLS verify must be #true");
                        verify = true;
                    } else if (tc.name == "certificate-sha256" || tc.name == "peer-fingerprint") {
                        if (auto ok = parse_certificate_sha256(tc, out.certificate_sha256); !ok) return std::unexpected(ok.error());
                    } else if (tc.name == "remote-public-key") {
                        auto v = scalar(tc);
                        if (rpk || !v) return error("invalid MASQUE remote-public-key");
                        auto dec = encoding::decode_base64_flexible(*v);
                        if (!dec || dec->empty() || dec->size() > 4096) return error("invalid MASQUE remote-public-key base64");
                        out.remote_public_key_spki.assign(dec->begin(), dec->end()); rpk = true;
                    } else if (tc.name == "key-exchange") {
                        auto v = scalar(tc);
                        if (kx_s || !v) return error("invalid MASQUE key-exchange");
                        if (*v == "x25519") out.key_exchange = TlsKeyExchange::x25519;
                        else if (*v == "x25519-mlkem768") out.key_exchange = TlsKeyExchange::x25519_mlkem768;
                        else if (*v == "x25519-mlkem768-only") out.key_exchange = TlsKeyExchange::x25519_mlkem768_only;
                        else return error("invalid MASQUE key-exchange");
                        kx_s = true;
                    } else if (tc.name == "fingerprint") {
                        auto v = scalar(tc);
                        auto parsed = v ? parse_tls_fingerprint(*v) : std::nullopt;
                        if (fp_s || !parsed) return error("invalid MASQUE fingerprint");
                        out.fingerprint = *parsed; fp_s = true;
                    } else if (tc.name == "alpn") {
                        if (auto ok = parse_alpn_list(tc, out.alpn); !ok) return std::unexpected(ok.error());
                    } else if (parse_quic_ech_field(tc, out.ech)) {
                    } else return error("unsupported MASQUE client tls field: " + tc.name);
                }
                if (!kx_s && fingerprint_defaults_pq(out.fingerprint))
                    out.key_exchange = TlsKeyExchange::x25519_mlkem768;
                tls_s = true;
            } else if (c.name == "local-address" || c.name == "address") {
                if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid MASQUE local-address");
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    if (!s) return error("invalid MASQUE local-address");
                    auto slash = s->find('/');
                    auto ip_part = slash == s->npos ? std::string_view(*s) : std::string_view(*s).substr(0, slash);
                    if (slash != s->npos && !valid_ep_cidr(*s, false, false)) return error("invalid MASQUE local-address CIDR");
                    if (auto a4 = dns_ipv4(ip_part)) {
                        if (out.local_v4) return error("duplicate MASQUE IPv4 local-address");
                        out.local_v4 = *a4;
                    } else if (auto a6 = dns_ipv6(ip_part)) {
                        if (out.local_v6) return error("duplicate MASQUE IPv6 local-address");
                        out.local_v6 = *a6;
                    } else return error("invalid MASQUE local-address IP");
                    out.local_addresses.push_back(*s);
                }
            } else if (c.name == "advertise-routes" || c.name == "advertise-route") {
                if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid MASQUE advertise-routes");
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    if (!s || !valid_ep_cidr(*s, true)) return error("invalid MASQUE advertise-routes CIDR");
                    out.advertise_routes.push_back(*s);
                }
            } else if (c.name == "handshake-timeout-ms") {
                auto v = connect_timeout(c);
                if (hs_to || !v) return error("invalid MASQUE handshake-timeout-ms");
                out.handshake_timeout_ms = *v; hs_to = true;
            } else if (c.name == "idle-timeout-ms") {
                auto v = connect_timeout(c);
                if (idle_to || !v) return error("invalid MASQUE idle-timeout-ms");
                out.idle_timeout_ms = *v; idle_to = true;
            } else if (c.name == "connect-timeout-ms") {
                auto v = connect_timeout(c);
                if (conn_to || !v) return error("invalid MASQUE connect-timeout-ms");
                out.connect_timeout_ms = *v; conn_to = true;
            } else if (c.name == "native-bytes") {
                auto v = integer(c);
                if (nb || !v || *v < 65536 || *v > (256ull << 20)) return error("invalid MASQUE native-bytes");
                out.native_bytes = static_cast<std::size_t>(*v); nb = true;
            } else if (c.name == "detour") {
                auto v = scalar(c);
                if (out.detour || !v || !valid_name(*v)) return error("invalid MASQUE detour");
                out.detour = *v;
            } else if (c.name == "bootstrap-resolver" || c.name == "domain-resolver") {
                auto v = scalar(c);
                if (out.bootstrap_resolver || !v || !valid_name(*v)) return error("invalid MASQUE bootstrap-resolver");
                out.bootstrap_resolver = *v;
            } else {
                auto opt = parse_tcp_dial_option(c, out.tcp_options);
                if (!opt) return std::unexpected(opt.error());
                if (!*opt) return error("unsupported MASQUE client endpoint field: " + c.name);
            }
        }
        if (!srv) return error("MASQUE client endpoint requires server");
        if (out.server_name.empty()) out.server_name = out.host;
        if (out.authority.empty()) out.authority = out.server_name;
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "masque0";
        return out;
    }

    auto parse_masque_server_endpoint(Node const& node) -> std::expected<MasqueServerEndpoint, std::string> {
        MasqueServerEndpoint out;
        std::uint16_t l3_seen = 0;
        bool ls = false, tls_s = false, ver_s = false, path_s = false, auth_h = false, cred = false, nb = false;
        for (auto const& c : node.children) {
            if (auto matched = parse_endpoint_l3_field(c, out.l3, l3_seen, 1280, 1500); !matched)
                return std::unexpected(matched.error());
            else if (*matched) continue;

            if (c.name == "listen") {
                auto h = text_property(c, "host");
                auto pv = property(c, "port");
                auto port = pv ? integer(*pv) : std::nullopt;
                if (ls || c.tag || !c.arguments.empty() || !c.children.empty() || c.properties.size() != 2 ||
                    !h || !port || !*port || *port > 65535)
                    return error("invalid MASQUE server listen");
                if (auto a4 = dns_ipv4(*h)) { std::ranges::copy(*a4, out.listen_address.begin()); out.listen_ipv6 = false; }
                else if (auto a6 = dns_ipv6(*h)) { out.listen_address = *a6; out.listen_ipv6 = true; }
                else return error("MASQUE server listen host must be numeric IP");
                out.listen_host = *h; out.listen_port = static_cast<std::uint16_t>(*port); ls = true;
            } else if (c.name == "tls") {
                if (tls_s || c.tag || !c.arguments.empty() || !c.properties.empty())
                    return error("invalid MASQUE server tls");
                bool reload_seen = false;
                for (auto const& tc : c.children) {
                    auto shared = parse_shared_inbound_tls_field(tc, out.certificate_provider, out.ech_key_file,
                        out.alpn, out.cert_hot_reload, reload_seen);
                    if (!shared) return std::unexpected(shared.error());
                    if (*shared) continue;
                    if (tc.name == "certificate-file") {
                        auto v = scalar(tc);
                        if (!out.certificate_file.empty() || !v || !absolute_path(*v)) return error("invalid MASQUE server certificate-file");
                        out.certificate_file = *v;
                    } else if (tc.name == "private-key-file") {
                        auto v = scalar(tc);
                        if (!out.private_key_file.empty() || !v || !absolute_path(*v)) return error("invalid MASQUE server private-key-file");
                        out.private_key_file = *v;
                    } else return error("unsupported MASQUE server tls field: " + tc.name);
                }
                bool has_prov = !out.certificate_provider.empty();
                bool has_files = !out.certificate_file.empty() && !out.private_key_file.empty();
                if (has_prov ? (!out.certificate_file.empty() || !out.private_key_file.empty() || out.cert_hot_reload) : !has_files)
                    return error("MASQUE server tls requires certificate-file+private-key-file or certificate-provider");
                tls_s = true;
            } else if (c.name == "version" || c.name == "versions") {
                if (ver_s || c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid MASQUE server version");
                out.versions.clear();
                for (auto const& a : c.arguments) {
                    auto v = integer(a);
                    if (!v || (*v != 1 && *v != 2 && *v != 3)) return error("MASQUE server version must be 1, 2, or 3");
                    auto u8 = static_cast<std::uint8_t>(*v);
                    if (!std::ranges::contains(out.versions, u8)) out.versions.push_back(u8);
                }
                ver_s = true;
            } else if (c.name == "path") {
                auto v = scalar(c);
                if (path_s || !v || v->empty() || v->front() != '/' || v->size() > 512)
                    return error("invalid MASQUE server path");
                out.path = *v; path_s = true;
            } else if (c.name == "authority") {
                auto v = scalar(c);
                if (auth_h || !v || !endpoint_name(*v)) return error("invalid MASQUE server authority");
                out.authority = *v; auth_h = true;
            } else if (c.name == "authentication") {
                if (cred) return error("duplicate MASQUE server authentication");
                if (auto ok = parse_masque_auth(c, out.bearer_file, out.basic_username, out.basic_password_file); !ok)
                    return std::unexpected(ok.error());
                cred = true;
            } else if (c.name == "address" || c.name == "client-address" || c.name == "advertise-routes" ||
                       c.name == "advertise-route" || c.name == "allow-ip") {
                if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid MASQUE server " + c.name);
                bool allow_zero = c.name == "advertise-routes" || c.name == "advertise-route" || c.name == "allow-ip";
                bool strict_net = c.name != "address" && c.name != "client-address";
                auto& dst = c.name == "address" ? out.addresses :
                            c.name == "client-address" ? out.client_addresses :
                            c.name == "allow-ip" ? out.allow_ips : out.advertise_routes;
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    if (!s || !valid_ep_cidr(*s, allow_zero, strict_net)) return error("invalid MASQUE server CIDR in " + c.name);
                    dst.push_back(*s);
                }
            } else if (c.name == "native-bytes") {
                auto v = integer(c);
                if (nb || !v || *v < 65536 || *v > (256ull << 20)) return error("invalid MASQUE server native-bytes");
                out.native_bytes = static_cast<std::size_t>(*v); nb = true;
            } else {
                return error("unsupported MASQUE server endpoint field: " + c.name);
            }
        }
        if (!ls || !tls_s) return error("MASQUE server endpoint requires listen and tls");
        if (out.l3.system) for (auto const& ca : out.client_addresses) if (!valid_ep_cidr(ca, false, true)) return error("invalid MASQUE server CIDR in client-address");
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "masques0";
        return out;
    }
}
