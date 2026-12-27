// L3 endpoint KDL emission (WireGuard, Tailscale, OpenVPN, OpenConnect, MASQUE).
module provider;
import std;
import provider.kdl_escape;
import provider.kdl_emit_common;
import provider.secret_file;
import :detail;

namespace provider::detail {
    namespace {
        auto emit_l3_common(kdl_emit::Writer& os, ParsedProxy const& p,
                            std::uint16_t mtu, std::uint16_t min_mtu, std::uint16_t max_mtu,
                            bool allow_on_demand) -> std::expected<void, std::string> {
            return kdl_emit::emit_l3_common_block(os, {
                .system = p.ep_system,
                .interface_name = p.ep_interface_name,
                .mtu = mtu,
                .min_mtu = min_mtu,
                .max_mtu = max_mtu,
                .on_demand = p.ep_on_demand,
                .allow_on_demand = allow_on_demand,
                .udp_mapping = p.l3_udp_mapping,
                .idle_timeout_s = p.l3_idle_timeout_s,
            }, p.tag);
        }

        auto resolve_secret_or_abs(DetailSecretWriter& write_secret, std::string_view hint,
                                   std::string_view pem, std::string_view path,
                                   std::string_view field_name, std::string_view tag)
            -> std::expected<std::string, std::string> {
            if (!pem.empty()) return write_secret(hint, pem);
            if (!path.empty()) {
                if (!is_host_absolute_path(path))
                    return std::unexpected(std::string(field_name) + " path must be absolute on " +
                                           std::string(tag) + ": " + std::string(path));
                return std::string(path);
            }
            return std::string{};
        }

        auto emit_ep_tls(kdl_emit::Writer& os, ParsedProxy const& p, DetailSecretWriter& write_secret,
                         std::string_view fallback_ca, bool allow_mtls, bool allow_ech,
                         bool allow_rpk, bool allow_frag, bool allow_tls12)
            -> std::expected<void, std::string> {
            bool const has_rpk = allow_rpk && !p.masque_remote_public_key.empty();
            std::vector<std::string> pins;
            if (!has_rpk && !p.certificate_sha256.empty()) {
                auto norm = normalize_sha256_pins(p.certificate_sha256, p.tag, "certificate-sha256");
                if (!norm) return std::unexpected(norm.error());
                pins = std::move(*norm);
            }
            kdl_emit::SecretSink sink{&write_secret, [](void* raw, std::string_view hint, std::string_view content, std::string_view)
                                                         -> std::expected<std::string, std::string> {
                return (*static_cast<DetailSecretWriter*>(raw))(hint, content);
            }};
            auto const ca_hint = p.tag + "-ca";
            auto const cert_hint = p.tag + "-cert";
            auto const key_hint = p.tag + "-key";
            auto const ech_hint = p.tag + "-ech";
            kdl_emit::TlsBlockParams params{
                .tag = p.tag,
                .sni = !p.sni.empty() ? p.sni : p.host,
                .omit_empty_sni = true,
                .ca_pem = p.ca_pem,
                .ca_file = p.ca_file,
                .fallback_ca = fallback_ca,
                .normalized_pins = pins,
                .remote_public_key = p.masque_remote_public_key,
                .client_cert_pem = p.client_cert_pem,
                .client_cert_file = p.client_cert_file,
                .client_key_pem = p.client_key_pem,
                .client_key_file = p.client_key_file,
                .fingerprint = p.fingerprint,
                .alpn = p.alpn,
                .fragment = p.tls_fragment,
                .record_fragment = p.tls_record_fragment,
                .ech_dns = p.ech_dns,
                .ech_config_pem = p.ech_config_pem,
                .ech_config_file = p.ech_config_file,
                .ech_query_server_name = p.ech_query_server_name,
                .allow_rpk = allow_rpk,
                .allow_mtls = allow_mtls,
                .allow_tls12 = allow_tls12,
                .allow_ech = allow_ech,
                .allow_fragment = allow_frag,
                .ca_hint = ca_hint,
                .cert_hint = cert_hint,
                .key_hint = key_hint,
                .ech_hint = ech_hint,
            };
            return kdl_emit::emit_tls_block(os, params, sink);
        }

        auto emit_wg_endpoint(kdl_emit::Writer& os, ParsedProxy const& p,
                              DetailSecretWriter& write_secret) -> std::expected<void, std::string> {
            if (!p.certificate_sha256.empty())
                return std::unexpected("certificate-sha256 is not supported for wireguard on " + p.tag);
            if (p.wg_private_key.empty() || (p.wg_local_ipv4.empty() && p.wg_local_ipv6.empty()))
                return std::unexpected("WireGuard requires private-key and local-address: " + p.tag);
            auto privf = write_secret(p.tag + "-wgpriv", p.wg_private_key);
            if (!privf) return std::unexpected(privf.error());
            bool multi_peer = p.wg_peers.size() > 1 || (!p.wg_peers.empty() && !p.wg_peers[0].allowed_ips.empty());
            if (multi_peer) {
                os << "    private-key-file " << kdl_emit::Quoted(*privf) << '\n';
                if (p.ep_listen_port > 0) os << "    listen-port " << p.ep_listen_port << '\n';
                if (!p.wg_local_ipv4.empty()) os << "    local-address " << kdl_emit::Quoted(p.wg_local_ipv4) << '\n';
                if (!p.wg_local_ipv6.empty()) os << "    local-address " << kdl_emit::Quoted(p.wg_local_ipv6) << '\n';
                if (auto ok = emit_l3_common(os, p, p.wg_mtu ? p.wg_mtu : 1420, 68, 1500, p.detour.empty() || p.detour == p.tag); !ok)
                    return ok;
                os << "    peers {\n";
                std::size_t idx = 0;
                for (auto const& peer : p.wg_peers) {
                    if (peer.host.empty() || peer.port == 0 || peer.public_key.empty())
                        return std::unexpected("WireGuard peer missing server or public-key: " + p.tag);
                    auto suf = "-" + std::to_string(++idx);
                    auto pubf = write_secret(p.tag + "-wgpub" + suf, peer.public_key);
                    if (!pubf) return std::unexpected(pubf.error());
                    os << "      peer {\n";
                    os << "        server host=" << kdl_emit::Quoted(peer.host) << " port=" << peer.port << '\n';
                    os << "        peer-public-key-file " << kdl_emit::Quoted(*pubf) << '\n';
                    if (!peer.preshared_key.empty()) {
                        auto pskf = write_secret(p.tag + "-wgpsk" + suf, peer.preshared_key);
                        if (!pskf) return std::unexpected(pskf.error());
                        os << "        preshared-key-file " << kdl_emit::Quoted(*pskf) << '\n';
                    }
                    if (!peer.allowed_ips.empty()) {
                        os << "        allowed-ips";
                        for (auto const& cidr : peer.allowed_ips) os << ' ' << kdl_emit::Quoted(cidr);
                        os << '\n';
                    }
                    if (peer.reserved != std::array<std::uint8_t, 3>{})
                        os << "        reserved " << unsigned(peer.reserved[0]) << ' '
                           << unsigned(peer.reserved[1]) << ' ' << unsigned(peer.reserved[2]) << '\n';
                    if (peer.keepalive_s > 0) os << "        keepalive-s " << peer.keepalive_s << '\n';
                    os << "      }\n";
                }
                os << "    }\n";
                return {};
            }
            auto host = !p.wg_peers.empty() ? p.wg_peers[0].host : p.host;
            auto port = !p.wg_peers.empty() ? p.wg_peers[0].port : p.port;
            auto pubk = !p.wg_peers.empty() ? p.wg_peers[0].public_key : p.wg_peer_public_key;
            auto psk = !p.wg_peers.empty() && !p.wg_peers[0].preshared_key.empty()
                ? p.wg_peers[0].preshared_key : p.wg_preshared_key;
            auto res = !p.wg_peers.empty() && p.wg_peers[0].reserved != std::array<std::uint8_t, 3>{}
                ? p.wg_peers[0].reserved : p.wg_reserved;
            auto ka = !p.wg_peers.empty() && p.wg_peers[0].keepalive_s > 0
                ? p.wg_peers[0].keepalive_s : p.wg_keepalive_s;
            if (host.empty() || port == 0 || pubk.empty())
                return std::unexpected("WireGuard requires server and peer-public-key: " + p.tag);
            auto pubf = write_secret(p.tag + "-wgpub", pubk);
            if (!pubf) return std::unexpected(pubf.error());
            os << "    server host=" << kdl_emit::Quoted(host) << " port=" << port << '\n';
            os << "    private-key-file " << kdl_emit::Quoted(*privf) << '\n';
            os << "    peer-public-key-file " << kdl_emit::Quoted(*pubf) << '\n';
            if (!psk.empty()) {
                auto pskf = write_secret(p.tag + "-wgpsk", psk);
                if (!pskf) return std::unexpected(pskf.error());
                os << "    preshared-key-file " << kdl_emit::Quoted(*pskf) << '\n';
            }
            if (p.ep_listen_port > 0) os << "    listen-port " << p.ep_listen_port << '\n';
            if (!p.wg_local_ipv4.empty()) os << "    local-address " << kdl_emit::Quoted(p.wg_local_ipv4) << '\n';
            if (!p.wg_local_ipv6.empty()) os << "    local-address " << kdl_emit::Quoted(p.wg_local_ipv6) << '\n';
            if (auto ok = emit_l3_common(os, p, p.wg_mtu ? p.wg_mtu : 1420, 68, 1500, p.detour.empty() || p.detour == p.tag); !ok)
                return ok;
            if (res != std::array<std::uint8_t, 3>{})
                os << "    reserved " << unsigned(res[0]) << ' ' << unsigned(res[1]) << ' ' << unsigned(res[2]) << '\n';
            if (ka > 0) os << "    keepalive-s " << ka << '\n';
            return {};
        }

        auto emit_ts_endpoint(kdl_emit::Writer& os, ParsedProxy const& p,
                              DetailSecretWriter& write_secret, std::string_view fallback_ca)
            -> std::expected<void, std::string> {
            if (!p.ts_control_url.empty() &&
                (p.ts_control_url.starts_with("https://") || p.ts_control_url.starts_with("http://")))
                os << "    control-url " << kdl_emit::Quoted(p.ts_control_url) << '\n';
            if (!p.ts_auth_key.empty()) {
                auto af = write_secret(p.tag + "-ts-authkey", p.ts_auth_key);
                if (!af) return std::unexpected(af.error());
                os << "    auth-key-file " << kdl_emit::Quoted(*af) << '\n';
            }
            if (!p.ts_state_dir.empty()) {
                if (!is_host_absolute_path(p.ts_state_dir))
                    return std::unexpected("tailscale state-dir must be absolute on " + p.tag + ": " + p.ts_state_dir);
                os << "    state-dir " << kdl_emit::Quoted(p.ts_state_dir) << '\n';
            }
            if (!p.ts_hostname.empty()) os << "    hostname " << kdl_emit::Quoted(p.ts_hostname) << '\n';
            if (p.ts_ephemeral) os << "    ephemeral #true\n";
            if (p.ts_accept_routes) os << "    accept-routes #true\n";
            if (!p.ts_advertise_routes.empty()) {
                os << "    advertise-routes";
                for (auto const& r : p.ts_advertise_routes) os << ' ' << kdl_emit::Quoted(r);
                os << '\n';
            }
            if (!p.ts_exit_node.empty()) os << "    exit-node " << kdl_emit::Quoted(p.ts_exit_node) << '\n';
            os << "    exit-node-allow-lan-access " << (p.ts_exit_node_allow_lan ? "#true" : "#false") << '\n';
            if (p.ep_listen_port > 0) os << "    listen-port " << p.ep_listen_port << '\n';
            auto ca = resolve_secret_or_abs(write_secret, p.tag + "-ca", p.ca_pem, p.ca_file, "ca-file", p.tag);
            if (!ca) return std::unexpected(ca.error());
            if (!ca->empty()) os << "    ca-file " << kdl_emit::Quoted(*ca) << '\n';
            else if (!fallback_ca.empty()) os << "    ca-file " << kdl_emit::Quoted(fallback_ca) << '\n';
            return emit_l3_common(os, p, p.wg_mtu >= 1280 ? p.wg_mtu : 0, 1280, 1500, true);
        }

        auto emit_ovpn_endpoint(kdl_emit::Writer& os, ParsedProxy const& p,
                                DetailSecretWriter& write_secret, std::string_view fallback_ca)
            -> std::expected<void, std::string> {
            std::string eff_tr = lower_ascii(p.ovpn_transport);
            if (p.ovpn_remotes.size() > 1) {
                os << "    servers {\n";
                for (auto const& r : p.ovpn_remotes) {
                    if (r.host.empty() || r.port == 0)
                        return std::unexpected("OpenVPN remote missing host or port: " + p.tag);
                    os << "      server host=" << kdl_emit::Quoted(r.host) << " port=" << r.port;
                    if (r.transport == "udp" || r.transport == "tcp")
                        os << " transport=" << kdl_emit::Quoted(r.transport);
                    os << '\n';
                }
                os << "    }\n";
                if (p.ovpn_remote_random) os << "    remote-random #true\n";
            } else {
                auto host = !p.ovpn_remotes.empty() ? p.ovpn_remotes[0].host : p.host;
                auto port = !p.ovpn_remotes.empty() ? p.ovpn_remotes[0].port : p.port;
                if (host.empty() || port == 0)
                    return std::unexpected("OpenVPN client requires server host and port: " + p.tag);
                os << "    server host=" << kdl_emit::Quoted(host) << " port=" << port;
                if (p.ovpn_remotes.size() == 1 &&
                    (p.ovpn_remotes[0].transport == "udp" || p.ovpn_remotes[0].transport == "tcp")) {
                    os << " transport=" << kdl_emit::Quoted(p.ovpn_remotes[0].transport);
                }
                os << '\n';
            }
            os << "    transport " << kdl_emit::Quoted(eff_tr == "tcp" ? "tcp" : "udp") << '\n';
            if (!p.ovpn_data_ciphers.empty()) {
                os << "    data-ciphers";
                for (auto const& c : p.ovpn_data_ciphers) os << ' ' << kdl_emit::Quoted(c);
                os << '\n';
            } else if (!p.ovpn_cipher.empty()) {
                os << "    cipher " << kdl_emit::Quoted(p.ovpn_cipher) << '\n';
            }
            if (auto ok = emit_ep_tls(os, p, write_secret, fallback_ca, true, false, false, true, true); !ok)
                return std::unexpected(ok.error());
            auto skey = resolve_secret_or_abs(write_secret, p.tag + "-ovpn-key",
                                              p.ovpn_static_key_pem, p.ovpn_static_key_file,
                                              "static-key-file", p.tag);
            if (!skey) return std::unexpected(skey.error());
            if (!skey->empty()) {
                os << "    static-key-file " << kdl_emit::Quoted(*skey) << '\n';
                auto mode = p.ovpn_tls_auth_mode.empty() ? std::string_view("tls-crypt") : std::string_view(p.ovpn_tls_auth_mode);
                if (mode == "tls-auth" || mode == "tls-crypt" || mode == "tls-crypt-v2")
                    os << "    tls-auth-mode " << kdl_emit::Quoted(mode) << '\n';
                if (p.ovpn_key_direction && (*p.ovpn_key_direction == -1 || *p.ovpn_key_direction == 0 || *p.ovpn_key_direction == 1))
                    os << "    key-direction " << *p.ovpn_key_direction << '\n';
                if (p.ovpn_tls_auth_sha1) os << "    tls-auth-sha1 #true\n";
            }
            if (!p.username.empty() && !p.secret.empty()) {
                auto pf = write_secret(p.tag + "-ovpn-pass", p.secret);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication {\n      username " << kdl_emit::Quoted(p.username)
                   << "\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            }
            if (!p.wg_local_ipv4.empty()) os << "    local-address " << kdl_emit::Quoted(p.wg_local_ipv4) << '\n';
            if (!p.wg_local_ipv6.empty()) os << "    local-address " << kdl_emit::Quoted(p.wg_local_ipv6) << '\n';
            if (p.ovpn_keepalive_s > 0 && p.ovpn_keepalive_s <= 3600) {
                os << "    keepalive " << p.ovpn_keepalive_s;
                if (p.ovpn_keepalive_timeout_s > 0) os << ' ' << p.ovpn_keepalive_timeout_s;
                os << '\n';
            }
            if (p.ovpn_mss_fix >= 576 && p.ovpn_mss_fix <= 1500) os << "    mss-fix " << p.ovpn_mss_fix << '\n';
            if (p.ovpn_reneg_sec > 0 && p.ovpn_reneg_sec <= 86400) os << "    reneg-sec " << p.ovpn_reneg_sec << '\n';
            if (p.ovpn_reneg_bytes > 0) os << "    reneg-bytes " << p.ovpn_reneg_bytes << '\n';
            if (p.ovpn_reneg_pkts > 0) os << "    reneg-pkts " << p.ovpn_reneg_pkts << '\n';
            for (auto const& pf : p.ovpn_pull_filters) {
                if (pf.action != "accept" && pf.action != "ignore" && pf.action != "reject")
                    return std::unexpected("invalid OpenVPN pull-filter action '" + pf.action + "' on " + p.tag);
                if (pf.prefix.empty())
                    return std::unexpected("OpenVPN pull-filter requires non-empty prefix on " + p.tag);
                os << "    pull-filter " << kdl_emit::Quoted(pf.action) << ' ' << kdl_emit::Quoted(pf.prefix) << '\n';
            }
            if (p.ovpn_route_no_pull) os << "    route-no-pull #true\n";
            if (p.ovpn_explicit_exit_notify >= 1 && p.ovpn_explicit_exit_notify <= 10)
                os << "    explicit-exit-notify " << unsigned(p.ovpn_explicit_exit_notify) << '\n';
            return emit_l3_common(os, p, p.ovpn_mtu, 576, 1500, true);
        }

        auto emit_oc_endpoint(kdl_emit::Writer& os, ParsedProxy const& p,
                              DetailSecretWriter& write_secret, std::string_view fallback_ca)
            -> std::expected<void, std::string> {
            if (p.host.empty() || p.port == 0)
                return std::unexpected("OpenConnect requires server host and port: " + p.tag);
            bool has_mtls = (!p.client_cert_pem.empty() || !p.client_cert_file.empty()) &&
                            (!p.client_key_pem.empty() || !p.client_key_file.empty());
            bool has_userpass = !p.username.empty() && !p.secret.empty();
            if (p.oc_cookie.empty() && !has_userpass && !has_mtls)
                return std::unexpected("OpenConnect requires cookie, username+password, or client certificate: " + p.tag);
            os << "    server host=" << kdl_emit::Quoted(p.host) << " port=" << p.port << '\n';
            if (auto ok = emit_ep_tls(os, p, write_secret, fallback_ca, true, false, false, true, true); !ok)
                return std::unexpected(ok.error());
            bool has_tok = (p.oc_token_mode == "totp" || p.oc_token_mode == "hotp") && !p.oc_token_secret.empty();
            if (has_userpass || !p.oc_group.empty() || !p.oc_cookie.empty() || has_tok) {
                os << "    authentication {\n";
                if (has_userpass) {
                    auto pf = write_secret(p.tag + "-oc-pass", p.secret);
                    if (!pf) return std::unexpected(pf.error());
                    os << "      username " << kdl_emit::Quoted(p.username) << '\n';
                    os << "      password-file " << kdl_emit::Quoted(*pf) << '\n';
                }
                if (!p.oc_group.empty()) os << "      group " << kdl_emit::Quoted(p.oc_group) << '\n';
                if (!p.oc_cookie.empty()) {
                    auto cf = write_secret(p.tag + "-oc-cookie", p.oc_cookie);
                    if (!cf) return std::unexpected(cf.error());
                    os << "      cookie-file " << kdl_emit::Quoted(*cf) << '\n';
                }
                if (has_tok) {
                    auto tf = write_secret(p.tag + "-oc-token", p.oc_token_secret);
                    if (!tf) return std::unexpected(tf.error());
                    os << "      token-mode " << kdl_emit::Quoted(p.oc_token_mode) << '\n';
                    os << "      token-secret-file " << kdl_emit::Quoted(*tf) << '\n';
                }
                os << "    }\n";
            }
            if (!p.oc_dtls) os << "    dtls #false\n";
            if (!p.oc_user_agent.empty()) os << "    user-agent " << kdl_emit::Quoted(p.oc_user_agent) << '\n';
            return emit_l3_common(os, p, p.oc_mtu, 576, 1500, true);
        }

        auto emit_masque_endpoint(kdl_emit::Writer& os, ParsedProxy const& p,
                                  DetailSecretWriter& write_secret, std::string_view fallback_ca)
            -> std::expected<void, std::string> {
            if (p.host.empty() || p.port == 0)
                return std::unexpected("MASQUE client requires server host and port: " + p.tag);
            os << "    server host=" << kdl_emit::Quoted(p.host) << " port=" << p.port << '\n';
            auto auth_h = !p.masque_authority.empty() ? p.masque_authority : (!p.sni.empty() ? p.sni : p.host);
            os << "    authority " << kdl_emit::Quoted(auth_h) << '\n';
            if (p.masque_version >= 1 && p.masque_version <= 3)
                os << "    version " << unsigned(p.masque_version) << '\n';
            if (p.masque_disable_version_fallback) os << "    disable-version-fallback #true\n";
            if (!p.masque_path.empty()) os << "    path " << kdl_emit::Quoted(kdl_emit::leading_slash_opt(p.masque_path)) << '\n';
            if (!p.masque_protocol.empty()) os << "    protocol " << kdl_emit::Quoted(p.masque_protocol) << '\n';
            if (!p.username.empty() && !p.secret.empty()) {
                auto pf = write_secret(p.tag + "-masque-pass", p.secret);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication {\n      username " << kdl_emit::Quoted(p.username)
                   << "\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            } else if (!p.secret.empty()) {
                auto bf = write_secret(p.tag + "-masque-bearer", p.secret);
                if (!bf) return std::unexpected(bf.error());
                os << "    authentication {\n      bearer-file " << kdl_emit::Quoted(*bf) << "\n    }\n";
            }
            if (auto ok = emit_ep_tls(os, p, write_secret, fallback_ca, false, true, true, false, false); !ok)
                return std::unexpected(ok.error());
            for (auto const& la : p.masque_local_addresses)
                if (!la.empty()) os << "    local-address " << kdl_emit::Quoted(la) << '\n';
            if (!p.masque_advertise_routes.empty()) {
                os << "    advertise-routes";
                for (auto const& r : p.masque_advertise_routes) os << ' ' << kdl_emit::Quoted(r);
                os << '\n';
            }
            return emit_l3_common(os, p, p.masque_mtu, 1280, 1500, true);
        }
    }

    auto emit_endpoint_kdl(ParsedProxy const& p, DetailSecretWriter& write_secret,
                           std::string_view fallback_ca, std::string_view resolved_domain_resolver)
        -> std::expected<std::string, std::string> {
        kdl_emit::Writer os;
        os << "  endpoint " << kdl_emit::Quoted(p.tag) << " type=" << kdl_emit::Quoted(protocol_kdl_name(p.protocol)) << " {\n";
        if (!p.display_name.empty() && p.display_name != p.tag)
            os << "    display-name " << kdl_emit::Quoted(p.display_name) << '\n';
        std::expected<void, std::string> ok;
        switch (p.protocol) {
        case ProxyProtocol::wireguard: ok = emit_wg_endpoint(os, p, write_secret); break;
        case ProxyProtocol::tailscale: ok = emit_ts_endpoint(os, p, write_secret, fallback_ca); break;
        case ProxyProtocol::openvpn_client: ok = emit_ovpn_endpoint(os, p, write_secret, fallback_ca); break;
        case ProxyProtocol::openconnect: ok = emit_oc_endpoint(os, p, write_secret, fallback_ca); break;
        case ProxyProtocol::masque_client: ok = emit_masque_endpoint(os, p, write_secret, fallback_ca); break;
        default: return std::unexpected("unsupported endpoint protocol: " + p.tag);
        }
        if (!ok) return std::unexpected(ok.error());
        if (!p.detour.empty() && p.detour != p.tag) os << "    detour " << kdl_emit::Quoted(p.detour) << '\n';
        if (!resolved_domain_resolver.empty())
            os << "    domain-resolver " << kdl_emit::Quoted(resolved_domain_resolver) << '\n';
        os << "  }\n";
        return std::move(os).finish();
    }
}
