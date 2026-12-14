// OpenVPN server and OpenConnect endpoint KDL parsers.
module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using namespace config::kdl;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;
    auto parse_tcp_dial_option(g::KdlNode const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto valid_ep_cidr(std::string_view, bool = false, bool = true) -> bool;
    auto parse_ep_ip_or_cidr(std::string_view, std::array<std::uint8_t, 4>&, bool&,
                             std::array<std::uint8_t, 16>&, bool&, bool&, bool&,
                             std::uint8_t* = nullptr, std::uint8_t* = nullptr) -> std::expected<void, std::string>;
    auto parse_endpoint_l3_field(Node const&, EndpointL3Options&, std::uint16_t&, std::uint16_t = 68, std::uint16_t = 65535)
        -> std::expected<bool, std::string>;
    auto parse_endpoint_dial_field(Node const&, std::optional<std::string>&, std::optional<std::string>&,
        TcpSocketOptions&, std::string_view) -> std::expected<void, std::string>;
    auto parse_ovpn_cipher(std::string_view) noexcept -> std::optional<OpenVpnCipher>;
    auto parse_ovpn_transport(std::string_view) noexcept -> std::optional<OpenVpnTransport>;
    auto parse_ovpn_tls_auth(std::string_view) noexcept -> std::optional<OpenVpnTlsAuthMode>;
    auto parse_ovpn_key_direction(Node const&) -> std::optional<std::int8_t>;
    auto parse_vpn_tls(Node const&, std::string&, std::string&, std::vector<std::array<std::uint8_t, 32>>&,
                       TlsKeyExchange&, TlsFingerprint&, std::optional<std::string>&,
                       std::optional<std::string>&, OutboundTlsFragment&, std::vector<std::string>&,
                       std::string_view) -> std::expected<void, std::string>;

    auto parse_openvpn_server_endpoint(Node const& node) -> std::expected<OpenVpnServerEndpoint, std::string> {
        OpenVpnServerEndpoint out;
        std::uint16_t l3_seen = 0;
        bool ls = false, tr = false, mc = false, tls_s = false, skey = false, tmode = false;
        bool kdir = false, sha1 = false, dcip = false, push_s = false, rsec = false, mss = false;
        for (auto const& c : node.children) {
            if (auto matched = parse_endpoint_l3_field(c, out.l3, l3_seen, 576, 1500); !matched)
                return std::unexpected(matched.error());
            else if (*matched) continue;

            if (c.name == "listen") {
                auto h = text_property(c, "host");
                auto pv = property(c, "port");
                auto port = pv ? integer(*pv) : std::nullopt;
                if (ls || c.tag || !c.arguments.empty() || !c.children.empty() || c.properties.size() != 2 ||
                    !h || !port || !*port || *port > 65535)
                    return error("invalid OpenVPN server listen");
                if (auto a4 = dns_ipv4(*h)) { std::ranges::copy(*a4, out.listen_address.begin()); out.listen_ipv6 = false; }
                else if (auto a6 = dns_ipv6(*h)) { out.listen_address = *a6; out.listen_ipv6 = true; }
                else return error("OpenVPN server listen host must be numeric IP");
                out.listen_host = *h; out.listen_port = static_cast<std::uint16_t>(*port); ls = true;
            } else if (c.name == "transport") {
                auto v = scalar(c);
                auto pt = v ? parse_ovpn_transport(*v) : std::nullopt;
                if (tr || !pt) return error("OpenVPN server transport must be udp or tcp");
                out.transport = *pt; tr = true;
            } else if (c.name == "max-clients") {
                auto v = integer(c);
                if (mc || !v || *v < 1 || *v > 65535) return error("OpenVPN server max-clients must be 1..65535");
                out.max_clients = static_cast<std::uint32_t>(*v); mc = true;
            } else if (c.name == "address") {
                if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid OpenVPN server address");
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    if (!s || !valid_ep_cidr(*s, false, false)) return error("OpenVPN server address requires CIDR");
                    out.addresses.push_back(*s);
                }
            } else if (c.name == "users" || c.name == "authentication") {
                if (c.tag || !c.arguments.empty() || !c.properties.empty())
                    return error("invalid OpenVPN server users block");
                for (auto const& uc : c.children) {
                    if (uc.name != "user" || out.users.size() >= 1024) return error("invalid OpenVPN server user entry");
                    auto un = argument(uc);
                    if (!un || un->empty() || un->size() > 255) return error("invalid OpenVPN server username");
                    std::string pf;
                    if (auto p = text_property(uc, "password-file"); p && uc.properties.size() == 1 && uc.children.empty()) {
                        if (!absolute_path(*p)) return error("invalid OpenVPN server user password-file");
                        pf = *p;
                    } else if (uc.properties.empty() && uc.children.size() == 1 && uc.children[0].name == "password-file") {
                        auto p = scalar(uc.children[0]);
                        if (!p || !absolute_path(*p)) return error("invalid OpenVPN server user password-file");
                        pf = *p;
                    } else return error("OpenVPN server user requires password-file");
                    out.users.emplace_back(*un, std::move(pf));
                }
            } else if (c.name == "tls") {
                if (tls_s || c.tag || !c.arguments.empty() || !c.properties.empty())
                    return error("invalid OpenVPN server tls");
                bool vcc = false;
                for (auto const& tc : c.children) {
                    if (tc.name == "certificate-file") {
                        auto v = scalar(tc);
                        if (!out.certificate_file.empty() || !v || !absolute_path(*v)) return error("invalid OpenVPN server certificate-file");
                        out.certificate_file = *v;
                    } else if (tc.name == "private-key-file") {
                        auto v = scalar(tc);
                        if (!out.private_key_file.empty() || !v || !absolute_path(*v)) return error("invalid OpenVPN server private-key-file");
                        out.private_key_file = *v;
                    } else if (tc.name == "certificate-provider") {
                        auto v = scalar(tc);
                        if (!out.certificate_provider.empty() || !v || !valid_name(*v)) return error("invalid OpenVPN server certificate-provider");
                        out.certificate_provider = *v;
                    } else if (tc.name == "client-ca-file") {
                        auto v = scalar(tc);
                        if (!out.client_ca_file.empty() || !v || !absolute_path(*v)) return error("invalid OpenVPN server client-ca-file");
                        out.client_ca_file = *v;
                    } else if (tc.name == "verify-client-certificate") {
                        auto v = scalar(tc);
                        if (vcc || !v) return error("invalid OpenVPN server verify-client-certificate");
                        if (*v == "require") out.verify_client_certificate = ClientCertVerify::require;
                        else if (*v == "optional") out.verify_client_certificate = ClientCertVerify::optional;
                        else if (*v == "none") out.verify_client_certificate = ClientCertVerify::none;
                        else return error("verify-client-certificate must be require, optional, or none");
                        vcc = true;
                    } else return error("unsupported OpenVPN server tls field: " + tc.name);
                }
                if (!out.certificate_provider.empty())
                    return error("OpenVPN server does not support certificate-provider; configure certificate-file and private-key-file");
                if (out.certificate_file.empty() || out.private_key_file.empty())
                    return error("OpenVPN server tls requires certificate-file and private-key-file");
                tls_s = true;
            } else if (c.name == "static-key-file") {
                auto v = scalar(c);
                if (skey || !v || !absolute_path(*v)) return error("invalid OpenVPN server static-key-file");
                out.static_key_file = *v; skey = true;
            } else if (c.name == "tls-auth-mode") {
                auto v = scalar(c);
                auto pm = v ? parse_ovpn_tls_auth(*v) : std::nullopt;
                if (tmode || !pm) return error("invalid OpenVPN server tls-auth-mode");
                out.tls_auth_mode = *pm; tmode = true;
            } else if (c.name == "key-direction") {
                auto kd = parse_ovpn_key_direction(c);
                if (kdir || !kd) return error("invalid OpenVPN server key-direction");
                out.key_direction = *kd; kdir = true;
            } else if (c.name == "tls-auth-sha1") {
                auto v = boolean(c);
                if (sha1 || !v) return error("invalid OpenVPN server tls-auth-sha1");
                out.tls_auth_sha1 = *v; sha1 = true;
            } else if (c.name == "data-ciphers" || c.name == "cipher") {
                if (dcip || c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid OpenVPN server data-ciphers");
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    auto pc = s ? parse_ovpn_cipher(*s) : std::nullopt;
                    if (!pc) return error("invalid OpenVPN server data-cipher");
                    out.data_ciphers.push_back(*pc);
                }
                dcip = true;
            } else if (c.name == "push") {
                if (push_s || c.tag || !c.arguments.empty() || !c.properties.empty())
                    return error("invalid OpenVPN server push block");
                for (auto const& pc : c.children) {
                    if (pc.name == "routes" || pc.name == "route") {
                        if (pc.tag || !pc.properties.empty() || !pc.children.empty() || pc.arguments.empty())
                            return error("invalid OpenVPN push routes");
                        for (auto const& a : pc.arguments) {
                            auto s = string(a);
                            if (!s || !valid_ep_cidr(*s, true)) return error("invalid OpenVPN push route CIDR");
                            out.push.routes.push_back(*s);
                        }
                    } else if (pc.name == "dns") {
                        if (pc.tag || !pc.properties.empty() || !pc.children.empty() || pc.arguments.empty())
                            return error("invalid OpenVPN push dns");
                        for (auto const& a : pc.arguments) {
                            auto s = string(a);
                            if (!s || (!dns_ipv4(*s) && !dns_ipv6(*s))) return error("invalid OpenVPN push dns IP");
                            out.push.dns.push_back(*s);
                        }
                    } else if (pc.name == "search-domains" || pc.name == "search-domain") {
                        if (pc.tag || !pc.properties.empty() || !pc.children.empty() || pc.arguments.empty())
                            return error("invalid OpenVPN push search-domains");
                        for (auto const& a : pc.arguments) {
                            auto s = string(a);
                            if (!s || !endpoint_name(*s)) return error("invalid OpenVPN push search-domain");
                            out.push.search_domains.push_back(*s);
                        }
                    } else if (pc.name == "redirect-gateway") {
                        auto v = boolean(pc);
                        if (!v) return error("invalid OpenVPN push redirect-gateway");
                        out.push.redirect_gateway = *v;
                    } else if (pc.name == "ping") {
                        auto v = integer(pc);
                        if (!v || *v > 3600) return error("invalid OpenVPN push ping");
                        out.push.ping_s = static_cast<std::uint16_t>(*v);
                    } else if (pc.name == "ping-restart") {
                        auto v = integer(pc);
                        if (!v || *v > 86400) return error("invalid OpenVPN push ping-restart");
                        out.push.ping_restart_s = static_cast<std::uint16_t>(*v);
                    } else return error("unsupported OpenVPN push field: " + pc.name);
                }
                push_s = true;
            } else if (c.name == "reneg-sec") {
                auto v = integer(c);
                if (rsec || !v || *v > 86400) return error("invalid OpenVPN server reneg-sec");
                out.reneg_sec = static_cast<std::uint32_t>(*v); rsec = true;
            } else if (c.name == "mss-fix") {
                auto v = integer(c);
                if (mss || !v || (*v != 0 && (*v < 576 || *v > 1500))) return error("invalid OpenVPN server mss-fix");
                out.mss_fix = static_cast<std::uint16_t>(*v); mss = true;
            } else {
                return error("unsupported OpenVPN server endpoint field: " + c.name);
            }
        }
        if (!ls || !tls_s || out.addresses.empty())
            return error("OpenVPN server endpoint requires listen, tls, and address pool");
        if (out.tls_auth_mode != OpenVpnTlsAuthMode::none && !out.static_key_file)
            return error("OpenVPN server tls-auth-mode requires static-key-file");
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "ovpns0";
        return out;
    }

    auto parse_openconnect_endpoint(Node const& node) -> std::expected<OpenConnectEndpoint, std::string> {
        OpenConnectEndpoint out;
        std::uint16_t l3_seen = 0;
        bool srv = false, tls_s = false, auth_s = false, dtls_s = false, fb_s = false;
        bool dpd_s = false, ka_s = false, ua_s = false, timeout = false, v4_set = false, v6_set = false;
        auto set_token_mode = [&](std::string_view v) -> std::expected<void, std::string> {
            if (out.token_mode != OpenConnectTokenMode::none) return error("duplicate OpenConnect token-mode");
            if (v == "totp") out.token_mode = OpenConnectTokenMode::totp;
            else if (v == "hotp") out.token_mode = OpenConnectTokenMode::hotp;
            else return error("OpenConnect token-mode must be totp or hotp");
            return {};
        };
        for (auto const& c : node.children) {
            if (auto matched = parse_endpoint_l3_field(c, out.l3, l3_seen, 576, 1500); !matched)
                return std::unexpected(matched.error());
            else if (*matched) continue;

            if (c.name == "server") {
                auto h = text_property(c, "host");
                auto pv = property(c, "port");
                auto port = pv ? integer(*pv) : std::nullopt;
                if (srv || c.tag || !c.arguments.empty() || !c.children.empty() ||
                    c.properties.size() != 2 || !h || !endpoint_name(*h) || !port || !*port || *port > 65535)
                    return error("invalid OpenConnect server");
                out.host = *h; out.port = static_cast<std::uint16_t>(*port); srv = true;
            } else if (c.name == "tls") {
                if (tls_s) return error("duplicate OpenConnect tls");
                if (auto ok = parse_vpn_tls(c, out.server_name, out.ca_file, out.certificate_sha256, out.key_exchange,
                        out.fingerprint, out.client_cert_file, out.client_key_file, out.tls_fragment, out.alpn, "OpenConnect"); !ok)
                    return std::unexpected(ok.error());
                tls_s = true;
            } else if (c.name == "authentication") {
                if (auth_s || c.tag || !c.arguments.empty()) return error("invalid OpenConnect authentication");
                if (!c.properties.empty()) {
                    std::size_t exp = 0;
                    if (auto v = text_property(c, "username")) { out.username = *v; ++exp; }
                    if (auto v = text_property(c, "password-file")) { if (!absolute_path(*v)) return error("invalid OpenConnect password-file"); out.password_file = *v; ++exp; }
                    if (auto v = text_property(c, "group")) { out.group = *v; ++exp; }
                    if (auto v = text_property(c, "cookie-file")) { if (!absolute_path(*v)) return error("invalid OpenConnect cookie-file"); out.cookie_file = *v; ++exp; }
                    if (auto v = text_property(c, "token-mode")) { if (auto ok = set_token_mode(*v); !ok) return std::unexpected(ok.error()); ++exp; }
                    if (auto v = text_property(c, "token-secret-file")) { if (!absolute_path(*v)) return error("invalid OpenConnect token-secret-file"); out.token_secret_file = *v; ++exp; }
                    if (c.properties.size() != exp || !c.children.empty()) return error("invalid OpenConnect authentication properties");
                } else {
                    for (auto const& ac : c.children) {
                        auto v = scalar(ac);
                        if (!v) return error("invalid OpenConnect authentication field: " + ac.name);
                        if (ac.name == "username" && out.username.empty() && !v->empty() && v->size() <= 255) out.username = *v;
                        else if (ac.name == "password-file" && !out.password_file && absolute_path(*v)) out.password_file = *v;
                        else if (ac.name == "group" && out.group.empty() && !v->empty() && v->size() <= 255) out.group = *v;
                        else if (ac.name == "cookie-file" && !out.cookie_file && absolute_path(*v)) out.cookie_file = *v;
                        else if (ac.name == "token-mode") { if (auto ok = set_token_mode(*v); !ok) return std::unexpected(ok.error()); }
                        else if (ac.name == "token-secret-file" && !out.token_secret_file && absolute_path(*v)) out.token_secret_file = *v;
                        else return error("invalid OpenConnect authentication field: " + ac.name);
                    }
                }
                auth_s = true;
            } else if (c.name == "username") {
                auto v = scalar(c);
                if (!out.username.empty() || !v || v->empty() || v->size() > 255) return error("invalid OpenConnect username");
                out.username = *v;
            } else if (c.name == "password-file") {
                auto v = scalar(c);
                if (out.password_file || !v || !absolute_path(*v)) return error("invalid OpenConnect password-file");
                out.password_file = *v;
            } else if (c.name == "group") {
                auto v = scalar(c);
                if (!out.group.empty() || !v || v->empty() || v->size() > 255) return error("invalid OpenConnect group");
                out.group = *v;
            } else if (c.name == "cookie-file") {
                auto v = scalar(c);
                if (out.cookie_file || !v || !absolute_path(*v)) return error("invalid OpenConnect cookie-file");
                out.cookie_file = *v;
            } else if (c.name == "token-mode") {
                auto v = scalar(c);
                if (!v) return error("invalid OpenConnect token-mode");
                if (auto ok = set_token_mode(*v); !ok) return std::unexpected(ok.error());
            } else if (c.name == "token-secret-file") {
                auto v = scalar(c);
                if (out.token_secret_file || !v || !absolute_path(*v)) return error("invalid OpenConnect token-secret-file");
                out.token_secret_file = *v;
            } else if (c.name == "dtls") {
                auto v = boolean(c);
                if (dtls_s || !v) return error("invalid OpenConnect dtls");
                out.dtls = *v; dtls_s = true;
            } else if (c.name == "dtls-fallback") {
                auto v = boolean(c);
                if (fb_s || !v) return error("invalid OpenConnect dtls-fallback");
                out.dtls_fallback = *v; fb_s = true;
            } else if (c.name == "dpd" || c.name == "dpd-s") {
                auto v = integer(c);
                if (dpd_s || !v || *v > 3600) return error("invalid OpenConnect dpd");
                out.dpd_s = static_cast<std::uint16_t>(*v); dpd_s = true;
            } else if (c.name == "keepalive" || c.name == "keepalive-s") {
                auto v = integer(c);
                if (ka_s || !v || *v > 3600) return error("invalid OpenConnect keepalive");
                out.keepalive_s = static_cast<std::uint16_t>(*v); ka_s = true;
            } else if (c.name == "user-agent") {
                auto v = scalar(c);
                if (ua_s || !v || v->empty() || v->size() > 256) return error("invalid OpenConnect user-agent");
                out.user_agent = *v; ua_s = true;
            } else if (c.name == "local-address" || c.name == "address") {
                if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid OpenConnect local-address");
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    if (!s) return error("invalid OpenConnect local-address");
                    if (auto ok = parse_ep_ip_or_cidr(*s, out.local_v4, out.has_v4, out.local_v6, out.has_v6,
                            v4_set, v6_set, &out.local_v4_prefix, &out.local_v6_prefix); !ok)
                        return std::unexpected(ok.error());
                }
            } else if (c.name == "connect-timeout-ms") {
                auto v = connect_timeout(c);
                if (timeout || !v) return error("invalid OpenConnect connect-timeout-ms");
                out.connect_timeout_ms = *v; timeout = true;
            } else if (auto ok = parse_endpoint_dial_field(c, out.detour, out.bootstrap_resolver, out.tcp_options, "OpenConnect"); !ok) {
                return std::unexpected(ok.error());
            }
        }
        if (!srv) return error("OpenConnect endpoint requires server");
        if (!out.cookie_file && (out.username.empty() || !out.password_file) && !out.client_cert_file)
            return error("OpenConnect endpoint requires cookie-file, username+password-file, or client-cert-file");
        if ((out.token_mode != OpenConnectTokenMode::none) != out.token_secret_file.has_value())
            return error("OpenConnect token-mode and token-secret-file must be configured together");
        if (out.server_name.empty()) out.server_name = out.host;
        if (!v4_set && v6_set) out.has_v4 = false;
        if (out.l3.system && out.l3.on_demand)
            return error("OpenConnect system #true TUN does not support on-demand");
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "oc0";
        return out;
    }
}
