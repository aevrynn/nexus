// OpenVPN client endpoint and shared VPN TLS KDL parsers.
module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using namespace config::kdl;
    auto parse_tcp_dial_option(g::KdlNode const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_outbound_tls_fragment(g::KdlNode const&, OutboundTlsFragment&) -> std::expected<void, std::string>;
    auto parse_ep_ip_or_cidr(std::string_view, std::array<std::uint8_t, 4>&, bool&,
                             std::array<std::uint8_t, 16>&, bool&, bool&, bool&,
                             std::uint8_t* = nullptr, std::uint8_t* = nullptr) -> std::expected<void, std::string>;
    auto parse_endpoint_l3_field(Node const&, EndpointL3Options&, std::uint16_t&, std::uint16_t = 68, std::uint16_t = 65535)
        -> std::expected<bool, std::string>;

    auto parse_ovpn_cipher(std::string_view s) noexcept -> std::optional<OpenVpnCipher> {
        if (s == "aes-256-gcm" || s == "AES-256-GCM") return OpenVpnCipher::aes_256_gcm;
        if (s == "aes-128-gcm" || s == "AES-128-GCM") return OpenVpnCipher::aes_128_gcm;
        if (s == "chacha20-poly1305" || s == "CHACHA20-POLY1305") return OpenVpnCipher::chacha20_poly1305;
        return {};
    }

    auto parse_ovpn_transport(std::string_view s) noexcept -> std::optional<OpenVpnTransport> {
        if (s == "udp") return OpenVpnTransport::udp;
        if (s == "tcp") return OpenVpnTransport::tcp;
        return {};
    }

    auto parse_ovpn_tls_auth(std::string_view s) noexcept -> std::optional<OpenVpnTlsAuthMode> {
        if (s == "none") return OpenVpnTlsAuthMode::none;
        if (s == "tls-auth") return OpenVpnTlsAuthMode::tls_auth;
        if (s == "tls-crypt") return OpenVpnTlsAuthMode::tls_crypt;
        if (s == "tls-crypt-v2") return OpenVpnTlsAuthMode::tls_crypt_v2;
        return {};
    }

    auto parse_ovpn_key_direction(Node const& c) -> std::optional<std::int8_t> {
        if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.size() != 1 || c.arguments[0].tag)
            return {};
        auto const& d = c.arguments[0].data;
        if (auto* s = std::get_if<std::string>(&d)) {
            if (*s == "bidirectional") return std::int8_t(-1);
            return {};
        }
        if (auto* v = std::get_if<std::int64_t>(&d); v && (*v == -1 || *v == 0 || *v == 1))
            return static_cast<std::int8_t>(*v);
        if (auto* v = std::get_if<std::uint64_t>(&d); v && (*v == 0 || *v == 1))
            return static_cast<std::int8_t>(*v);
        return {};
    }

    auto parse_vpn_tls(Node const& tls, std::string& server_name, std::string& ca_file,
                       std::vector<std::array<std::uint8_t, 32>>& pins, TlsKeyExchange& kx,
                       TlsFingerprint& fp, std::optional<std::string>& client_cert,
                       std::optional<std::string>& client_key, OutboundTlsFragment& frag,
                       std::vector<std::string>& alpn, std::string_view label)
        -> std::expected<void, std::string> {
        if (tls.tag || !tls.arguments.empty() || !tls.properties.empty())
            return error(std::string(label) + " tls takes children only");
        bool sni = false, ca = false, verify = false, kx_s = false, fp_s = false, frag_s = false;
        for (auto const& c : tls.children) {
            if (c.name == "server-name") {
                auto v = scalar(c);
                if (sni || !v || !endpoint_name(*v)) return error("invalid " + std::string(label) + " server-name");
                server_name = *v; sni = true;
            } else if (c.name == "ca-file") {
                auto v = scalar(c);
                if (ca || !v || !absolute_path(*v)) return error("invalid " + std::string(label) + " ca-file");
                ca_file = *v; ca = true;
            } else if (c.name == "verify") {
                auto v = boolean(c);
                if (verify || !v || !*v) return error(std::string(label) + " TLS verify must be #true");
                verify = true;
            } else if (c.name == "certificate-sha256" || c.name == "peer-fingerprint") {
                if (auto ok = parse_certificate_sha256(c, pins); !ok) return std::unexpected(ok.error());
            } else if (c.name == "key-exchange") {
                auto v = scalar(c);
                if (kx_s || !v) return error("invalid " + std::string(label) + " key-exchange");
                if (*v == "x25519") kx = TlsKeyExchange::x25519;
                else if (*v == "x25519-mlkem768") kx = TlsKeyExchange::x25519_mlkem768;
                else if (*v == "x25519-mlkem768-only") kx = TlsKeyExchange::x25519_mlkem768_only;
                else return error("invalid " + std::string(label) + " key-exchange");
                kx_s = true;
            } else if (c.name == "fingerprint") {
                auto v = scalar(c);
                auto parsed = v ? parse_tls_fingerprint(*v) : std::nullopt;
                if (fp_s || !parsed) return error("invalid " + std::string(label) + " fingerprint");
                fp = *parsed; fp_s = true;
            } else if (c.name == "client-cert-file") {
                auto v = scalar(c);
                if (client_cert || !v || !absolute_path(*v)) return error("invalid " + std::string(label) + " client-cert-file");
                client_cert = *v;
            } else if (c.name == "client-key-file") {
                auto v = scalar(c);
                if (client_key || !v || !absolute_path(*v)) return error("invalid " + std::string(label) + " client-key-file");
                client_key = *v;
            } else if (c.name == "tls-fragment") {
                if (frag_s) return error("duplicate tls-fragment");
                if (auto ok = parse_outbound_tls_fragment(c, frag); !ok) return std::unexpected(ok.error());
                frag_s = true;
            } else if (c.name == "alpn") {
                if (auto ok = parse_alpn_list(c, alpn); !ok) return std::unexpected(ok.error());
            } else {
                return error("unsupported " + std::string(label) + " tls field: " + c.name);
            }
        }
        if (!kx_s && fingerprint_defaults_pq(fp)) kx = TlsKeyExchange::x25519_mlkem768;
        if (client_cert.has_value() != client_key.has_value())
            return error(std::string(label) + " client-cert-file and client-key-file must be set together");
        return {};
    }

    namespace {
        auto parse_remote_node(Node const& c) -> std::expected<OpenVpnRemote, std::string> {
            auto h = text_property(c, "host");
            auto pv = property(c, "port");
            auto port = pv ? integer(*pv) : std::nullopt;
            auto tr = text_property(c, "transport");
            std::size_t expected = 2u + unsigned(bool(tr));
            if (c.tag || !c.arguments.empty() || !c.children.empty() || c.properties.size() != expected ||
                !h || !endpoint_name(*h) || !port || !*port || *port > 65535)
                return error("invalid OpenVPN server");
            OpenVpnRemote r{.host = *h, .port = static_cast<std::uint16_t>(*port)};
            if (tr) {
                auto pt = parse_ovpn_transport(*tr);
                if (!pt) return error("invalid OpenVPN server transport");
                r.transport = *pt;
            }
            return r;
        }
    }

    auto parse_openvpn_client_endpoint(Node const& node) -> std::expected<OpenVpnClientEndpoint, std::string> {
        OpenVpnClientEndpoint out;
        std::uint16_t l3_seen = 0;
        bool srv = false, tr = false, cip = false, dcip = false, tls_s = false, auth_s = false;
        bool skey = false, tmode = false, kdir = false, sha1 = false, rrand = false;
        bool rsec = false, rbytes = false, rpkts = false, mss = false, nopull = false;
        bool exit_n = false, ka = false, timeout = false, v4_set = false, v6_set = false;
        for (auto const& c : node.children) {
            if (auto matched = parse_endpoint_l3_field(c, out.l3, l3_seen, 576, 1500); !matched)
                return std::unexpected(matched.error());
            else if (*matched) continue;

            if (c.name == "server") {
                if (srv || !out.servers.empty()) return error("duplicate OpenVPN server");
                auto r = parse_remote_node(c);
                if (!r) return std::unexpected(r.error());
                out.host = r->host; out.port = r->port;
                if (r->transport) out.transport = *r->transport;
                out.servers.push_back(std::move(*r));
                srv = true;
            } else if (c.name == "servers") {
                if (srv || !out.servers.empty() || c.tag || !c.arguments.empty() || !c.properties.empty() || c.children.empty())
                    return error("invalid OpenVPN servers block");
                for (auto const& sc : c.children) {
                    if ((sc.name != "server" && sc.name != "remote") || out.servers.size() >= 32)
                        return error("invalid OpenVPN servers entry");
                    auto r = parse_remote_node(sc);
                    if (!r) return std::unexpected(r.error());
                    out.servers.push_back(std::move(*r));
                }
                out.host = out.servers.front().host;
                out.port = out.servers.front().port;
            } else if (c.name == "remote-random") {
                auto v = boolean(c);
                if (rrand || !v) return error("invalid OpenVPN remote-random");
                out.remote_random = *v; rrand = true;
            } else if (c.name == "transport") {
                auto v = scalar(c);
                auto pt = v ? parse_ovpn_transport(*v) : std::nullopt;
                if (tr || !pt) return error("OpenVPN transport must be udp or tcp");
                out.transport = *pt; tr = true;
            } else if (c.name == "cipher") {
                auto v = scalar(c);
                auto pc = v ? parse_ovpn_cipher(*v) : std::nullopt;
                if (cip || !pc) return error("OpenVPN cipher must be aes-256-gcm, aes-128-gcm, or chacha20-poly1305");
                out.cipher = *pc; cip = true;
            } else if (c.name == "data-ciphers") {
                if (dcip || c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid OpenVPN data-ciphers");
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    auto pc = s ? parse_ovpn_cipher(*s) : std::nullopt;
                    if (!pc) return error("invalid OpenVPN data-cipher");
                    out.data_ciphers.push_back(*pc);
                }
                if (!cip) out.cipher = out.data_ciphers.front();
                dcip = true;
            } else if (c.name == "tls") {
                if (tls_s) return error("duplicate OpenVPN tls");
                if (auto ok = parse_vpn_tls(c, out.server_name, out.ca_file, out.certificate_sha256, out.key_exchange,
                        out.fingerprint, out.client_cert_file, out.client_key_file, out.tls_fragment, out.alpn, "OpenVPN"); !ok)
                    return std::unexpected(ok.error());
                tls_s = true;
            } else if (c.name == "static-key-file") {
                auto v = scalar(c);
                if (skey || !v || !absolute_path(*v)) return error("invalid OpenVPN static-key-file");
                out.static_key_file = *v; skey = true;
            } else if (c.name == "tls-auth-mode") {
                auto v = scalar(c);
                auto pm = v ? parse_ovpn_tls_auth(*v) : std::nullopt;
                if (tmode || !pm) return error("invalid OpenVPN tls-auth-mode");
                out.tls_auth_mode = *pm; tmode = true;
            } else if (c.name == "key-direction") {
                auto kd = parse_ovpn_key_direction(c);
                if (kdir || !kd) return error("invalid OpenVPN key-direction");
                out.key_direction = *kd; kdir = true;
            } else if (c.name == "tls-auth-sha1") {
                auto v = boolean(c);
                if (sha1 || !v) return error("invalid OpenVPN tls-auth-sha1");
                out.tls_auth_sha1 = *v; sha1 = true;
            } else if (c.name == "authentication") {
                if (auth_s || c.tag || !c.arguments.empty()) return error("invalid OpenVPN authentication");
                if (!c.properties.empty()) {
                    auto u = text_property(c, "username");
                    auto p = text_property(c, "password-file");
                    if (!c.children.empty() || !u || u->empty() || !p || !absolute_path(*p) || c.properties.size() != 2)
                        return error("invalid OpenVPN authentication properties");
                    out.username = *u; out.password_file = *p;
                } else {
                    for (auto const& ac : c.children) {
                        auto v = scalar(ac);
                        if (ac.name == "username" && out.username.empty() && v && !v->empty() && v->size() <= 255) out.username = *v;
                        else if (ac.name == "password-file" && !out.password_file && v && absolute_path(*v)) out.password_file = *v;
                        else return error("invalid OpenVPN authentication field: " + ac.name);
                    }
                }
                auth_s = true;
            } else if (c.name == "username") {
                auto v = scalar(c);
                if (!out.username.empty() || !v || v->empty() || v->size() > 255) return error("invalid OpenVPN username");
                out.username = *v;
            } else if (c.name == "password-file") {
                auto v = scalar(c);
                if (out.password_file || !v || !absolute_path(*v)) return error("invalid OpenVPN password-file");
                out.password_file = *v;
            } else if (c.name == "reneg-sec") {
                auto v = integer(c);
                if (rsec || !v || *v > 86400) return error("invalid OpenVPN reneg-sec");
                out.reneg_sec = static_cast<std::uint32_t>(*v); rsec = true;
            } else if (c.name == "reneg-bytes") {
                auto v = integer(c);
                if (rbytes || !v) return error("invalid OpenVPN reneg-bytes");
                out.reneg_bytes = *v; rbytes = true;
            } else if (c.name == "reneg-pkts") {
                auto v = integer(c);
                if (rpkts || !v) return error("invalid OpenVPN reneg-pkts");
                out.reneg_pkts = *v; rpkts = true;
            } else if (c.name == "mss-fix") {
                auto v = integer(c);
                if (mss || !v || (*v != 0 && (*v < 576 || *v > 1500))) return error("invalid OpenVPN mss-fix");
                out.mss_fix = static_cast<std::uint16_t>(*v); mss = true;
            } else if (c.name == "pull-filter") {
                if (c.tag || !c.children.empty() || out.pull_filters.size() >= 64)
                    return error("invalid OpenVPN pull-filter");
                std::string act_s, pfx;
                if (c.arguments.size() == 2 && c.properties.empty()) {
                    auto a0 = string(c.arguments[0]), a1 = string(c.arguments[1]);
                    if (!a0 || !a1 || a1->empty()) return error("invalid OpenVPN pull-filter arguments");
                    act_s = *a0; pfx = *a1;
                } else if (c.arguments.empty() && c.properties.size() == 2) {
                    auto a0 = text_property(c, "action"), a1 = text_property(c, "prefix");
                    if (!a0 || !a1 || a1->empty()) return error("invalid OpenVPN pull-filter properties");
                    act_s = *a0; pfx = *a1;
                } else return error("invalid OpenVPN pull-filter");
                OpenVpnPullFilterAction act;
                if (act_s == "accept") act = OpenVpnPullFilterAction::accept;
                else if (act_s == "ignore") act = OpenVpnPullFilterAction::ignore;
                else if (act_s == "reject") act = OpenVpnPullFilterAction::reject;
                else return error("OpenVPN pull-filter action must be accept, ignore, or reject");
                out.pull_filters.push_back({act, std::move(pfx)});
            } else if (c.name == "route-no-pull") {
                auto v = boolean(c);
                if (nopull || !v) return error("invalid OpenVPN route-no-pull");
                out.route_no_pull = *v; nopull = true;
            } else if (c.name == "explicit-exit-notify") {
                if (exit_n || c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.size() != 1)
                    return error("invalid OpenVPN explicit-exit-notify");
                if (auto b = boolean(c)) out.explicit_exit_notify = *b ? 1 : 0;
                else if (auto v = integer(c); v && *v <= 10) out.explicit_exit_notify = static_cast<std::uint8_t>(*v);
                else return error("invalid OpenVPN explicit-exit-notify value");
                exit_n = true;
            } else if (c.name == "local-address" || c.name == "address") {
                if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid OpenVPN local-address");
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    if (!s) return error("invalid OpenVPN local-address");
                    if (auto ok = parse_ep_ip_or_cidr(*s, out.local_v4, out.has_v4, out.local_v6, out.has_v6,
                            v4_set, v6_set, &out.local_v4_prefix, &out.local_v6_prefix); !ok)
                        return std::unexpected(ok.error());
                }
            } else if (c.name == "keepalive" || c.name == "keepalive-s") {
                if (ka || c.tag || !c.children.empty()) return error("invalid OpenVPN keepalive");
                if (c.arguments.size() == 1 && c.properties.empty()) {
                    auto v = integer(c.arguments[0]);
                    if (!v || *v > 3600) return error("invalid OpenVPN keepalive");
                    out.keepalive_s = static_cast<std::uint16_t>(*v);
                } else if (c.arguments.size() == 2 && c.properties.empty()) {
                    auto v0 = integer(c.arguments[0]), v1 = integer(c.arguments[1]);
                    if (!v0 || *v0 > 3600 || !v1 || *v1 > 86400) return error("invalid OpenVPN keepalive");
                    out.keepalive_s = static_cast<std::uint16_t>(*v0);
                    out.keepalive_timeout_s = static_cast<std::uint16_t>(*v1);
                } else if (c.arguments.empty() && c.properties.size() == 2) {
                    auto iv = property(c, "interval"), tv = property(c, "timeout");
                    auto v0 = iv ? integer(*iv) : std::nullopt, v1 = tv ? integer(*tv) : std::nullopt;
                    if (!v0 || *v0 > 3600 || !v1 || *v1 > 86400) return error("invalid OpenVPN keepalive properties");
                    out.keepalive_s = static_cast<std::uint16_t>(*v0);
                    out.keepalive_timeout_s = static_cast<std::uint16_t>(*v1);
                } else return error("invalid OpenVPN keepalive");
                ka = true;
            } else if (c.name == "connect-timeout-ms") {
                auto v = connect_timeout(c);
                if (timeout || !v) return error("invalid OpenVPN connect-timeout-ms");
                out.connect_timeout_ms = *v; timeout = true;
            } else if (c.name == "detour") {
                auto v = scalar(c);
                if (out.detour || !v || !valid_name(*v)) return error("invalid OpenVPN detour");
                out.detour = *v;
            } else if (c.name == "bootstrap-resolver" || c.name == "domain-resolver") {
                auto v = scalar(c);
                if (out.bootstrap_resolver || !v || !valid_name(*v)) return error("invalid OpenVPN bootstrap-resolver");
                out.bootstrap_resolver = *v;
            } else {
                auto opt = parse_tcp_dial_option(c, out.tcp_options);
                if (!opt) return std::unexpected(opt.error());
                if (!*opt) return error("unsupported OpenVPN client endpoint field: " + c.name);
            }
        }
        if (out.servers.empty()) return error("OpenVPN client endpoint requires server or servers");
        if (out.tls_auth_mode != OpenVpnTlsAuthMode::none && !out.static_key_file)
            return error("OpenVPN tls-auth-mode requires static-key-file");
        if (out.static_key_file && out.tls_auth_mode == OpenVpnTlsAuthMode::none)
            out.tls_auth_mode = OpenVpnTlsAuthMode::tls_crypt;
        if (out.username.empty() != !out.password_file.has_value())
            return error("OpenVPN username and password-file must be set together");
        if (out.server_name.empty()) out.server_name = out.host;
        if (!v4_set && v6_set) out.has_v4 = false;
        if (out.transport == OpenVpnTransport::udp && out.tcp_options.tcp_configured())
            return error("OpenVPN UDP transport does not support TCP socket options");
        if (out.l3.system && out.l3.on_demand)
            return error("OpenVPN system #true TUN does not support on-demand");
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "ovpn0";
        return out;
    }
}
