// Workspace v2 L3 endpoint KDL emission (WireGuard, Tailscale, OpenVPN, OpenConnect, MASQUE).
module provider.workspace_compose;
import std;
import provider.kdl_escape;
import encoding.base64;
import encoding.hex;
import platform.ip_address;
import provider.kdl_emit_common;
import provider.secret_file;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto parse_wg_reserved_ep(std::string_view raw) -> std::optional<std::array<std::uint8_t, 3>> {
            auto s = trim(raw);
            if (s.empty()) return std::nullopt;
            if (s.contains(',')) {
                std::array<std::uint8_t, 3> out{};
                std::size_t idx = 0;
                bool done = false;
                while (!s.empty() && idx < 3) {
                    auto comma = s.find(',');
                    auto tok = trim(s.substr(0, comma));
                    unsigned v = 0;
                    auto [e, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), v);
                    if (tok.empty() || ec != std::errc{} || e != tok.data() + tok.size() || v > 255) return std::nullopt;
                    out[idx++] = static_cast<std::uint8_t>(v);
                    if (comma == std::string_view::npos) { done = true; break; }
                    s.remove_prefix(comma + 1);
                }
                if (idx == 3 && done) return out;
                return std::nullopt;
            }
            if (auto dec = encoding::decode_base64_flexible(s); dec && dec->size() == 3) {
                return std::array<std::uint8_t, 3>{
                    static_cast<std::uint8_t>((*dec)[0]),
                    static_cast<std::uint8_t>((*dec)[1]),
                    static_cast<std::uint8_t>((*dec)[2])};
            }
            return std::nullopt;
        }

        auto emit_ep_l3_opts(kdl_emit::Writer& os, WorkspaceNodeExtra const& ex, std::string_view tag,
                             std::uint16_t mtu, std::uint16_t min_mtu, std::uint16_t max_mtu,
                             bool allow_on_demand) -> std::expected<void, std::string> {
            return kdl_emit::emit_l3_common_block(os, {
                .system = ex.endpoint_system,
                .interface_name = ex.endpoint_interface_name,
                .mtu = mtu,
                .min_mtu = min_mtu,
                .max_mtu = max_mtu,
                .on_demand = ex.endpoint_on_demand,
                .allow_on_demand = allow_on_demand,
                .idle_timeout_s = ex.l3_idle_timeout_s,
            }, tag);
        }

        auto emit_ep_tls(ComposeContext& ctx, kdl_emit::Writer& os, WorkspaceNode const& n,
                         std::string_view tag, bool masque) -> std::expected<void, std::string> {
            auto const& t = n.tls;
            bool const has_rpk = masque && !n.extra.masque_remote_public_key.empty();
            std::vector<std::string> pins;
            if (!has_rpk) {
                for (auto const& raw_pin : t.cert_sha256) {
                    if (auto pin = normalize_sha256(raw_pin)) pins.push_back(std::move(*pin));
                    else return provider_error("invalid cert_sha256 pin on ", tag);
                }
            }
            if (!masque && (t.client_cert_pem.empty() != t.client_key_pem.empty()))
                return provider_error("client_cert_pem and client_key_pem must be set together on ", tag);
            auto const em = lower_ascii(t.ech_mode);
            bool const ech_dns = (em == "dns");
            std::string_view const ech_cfg = (!ech_dns && (em.empty() || em == "config")) ? std::string_view(t.ech_config) : std::string_view{};
            kdl_emit::SecretSink sink{&ctx, [](void* raw, std::string_view hint, std::string_view content, std::string_view ext)
                                                -> std::expected<std::string, std::string> {
                return static_cast<ComposeContext*>(raw)->write_hashed_secret(hint, content, ext);
            }};
            kdl_emit::TlsBlockParams params{
                .tag = tag,
                .sni = !t.sni.empty() ? t.sni : n.server,
                .omit_empty_sni = true,
                .ca_pem = t.ca_pem,
                .fallback_ca = ctx.resolved_ca_file,
                .normalized_pins = pins,
                .remote_public_key = n.extra.masque_remote_public_key,
                .client_cert_pem = t.client_cert_pem,
                .client_key_pem = t.client_key_pem,
                .key_exchange = t.key_exchange,
                .fingerprint = t.fingerprint,
                .alpn = masque ? std::span<std::string const>{} : std::span<std::string const>{t.alpn},
                .fragment = t.fragment,
                .record_fragment = t.record_fragment,
                .ech_dns = ech_dns,
                .ech_config_pem = ech_cfg,
                .ech_query_server_name = t.ech_query_server_name,
                .allow_rpk = masque,
                .allow_mtls = !masque,
                .allow_kx = true,
                .allow_tls12 = !masque,
                .allow_ech = masque,
                .allow_fragment = !masque,
            };
            return kdl_emit::emit_tls_block(os, params, sink);
        }

        struct ParsedWsRemote { std::string host; std::uint16_t port = 1194; std::string transport; };

        auto parse_ovpn_remote_str(std::string_view raw) -> std::optional<ParsedWsRemote> {
            auto s = trim(raw);
            if (s.empty()) return std::nullopt;
            std::string tr;
            if (auto slash = s.rfind('/'); slash != std::string_view::npos) {
                auto tail = lower_ascii(s.substr(slash + 1));
                if (tail == "udp" || tail == "tcp") { tr = std::move(tail); s = s.substr(0, slash); }
            }
            if (auto hp = platform::split_host_port(s, false))
                return ParsedWsRemote{std::string(hp->host), hp->port, std::move(tr)};
            return std::nullopt;
        }
    }

    auto is_workspace_endpoint_protocol(std::string_view proto, std::string_view masque_mode) noexcept -> bool {
        if (proto == "wireguard" || proto == "tailscale" || proto == "netbird" || proto == "openvpn-client" ||
            proto == "openconnect" || proto == "masque-client")
            return true;
        return proto == "masque" && lower_ascii(masque_mode) == "connect-ip";
    }

    auto emit_node_endpoint(ComposeContext& ctx, WorkspaceNode const& n, std::string_view proto,
                            std::string_view tag, std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string> {
        std::string_view ep_type = (proto == "masque") ? std::string_view("masque-client") : proto;
        struct RollbackGuard {
            ComposeContext& c;
            ComposeContext::Checkpoint cp;
            bool ok = false;
            ~RollbackGuard() { if (!ok) c.rollback_to(cp); }
        } guard{ctx, ctx.checkpoint()};

        kdl_emit::Writer os;
        os << "  endpoint " << kdl_emit::Quoted(tag) << " type=" << kdl_emit::Quoted(ep_type) << " {\n";
        if (auto dn = sanitize_display_label(display_name); !dn.empty()) os.quoted_line("    display-name ", dn);
        auto const& ex = n.extra;

        if (ep_type == "wireguard") {
            if (n.password.empty() || ex.wg_local_addresses.empty())
                return provider_error("WireGuard requires private key and local_addresses on ", tag);
            auto priv = ctx.write_hashed_secret("wg-priv", n.password);
            if (!priv) return std::unexpected(priv.error());
            bool multi_peer = ex.wg_peers.size() > 1 || (!ex.wg_peers.empty() && !ex.wg_peers[0].allowed_ips.empty());
            if (multi_peer) {
                os.quoted_line("    private-key-file ", *priv);
                if (ex.wg_listen_port > 0) os << "    udp-bind-port " << ex.wg_listen_port << '\n';
                for (auto const& addr : ex.wg_local_addresses)
                    if (!addr.empty()) os.quoted_line("    local-address ", addr);
                if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.wg_mtu ? ex.wg_mtu : 1420, 68, 1500, detour.empty()); !ok)
                    return std::unexpected(ok.error());
                os << "    peers {\n";
                for (auto const& peer : ex.wg_peers) {
                    if (peer.server.empty() || peer.port == 0 || peer.public_key.empty())
                        return provider_error("WireGuard peer missing server, port, or public_key on ", tag);
                    ctx.note_protect_host(peer.server);
                    auto pub = ctx.write_hashed_secret("wg-pub", peer.public_key);
                    if (!pub) return std::unexpected(pub.error());
                    os << "      peer {\n        server host=" << kdl_emit::Quoted(peer.server) << " port=" << peer.port
                       << "\n        peer-public-key-file " << kdl_emit::Quoted(*pub) << '\n';
                    if (!peer.preshared_key.empty()) {
                        auto psk = ctx.write_hashed_secret("wg-psk", peer.preshared_key);
                        if (!psk) return std::unexpected(psk.error());
                        os.quoted_line("        preshared-key-file ", *psk);
                    }
                    if (!peer.allowed_ips.empty()) {
                        os << "        allowed-ips";
                        for (auto const& cidr : peer.allowed_ips) if (!cidr.empty()) os << ' ' << kdl_emit::Quoted(cidr);
                        os << '\n';
                    }
                    if (!peer.reserved.empty()) {
                        auto res = parse_wg_reserved_ep(peer.reserved);
                        if (!res) return provider_error("invalid WireGuard peer reserved bytes on ", tag);
                        os << "        reserved " << unsigned((*res)[0]) << ' ' << unsigned((*res)[1]) << ' ' << unsigned((*res)[2]) << '\n';
                    }
                    if (peer.keepalive_s > 0) os << "        keepalive-s " << peer.keepalive_s << '\n';
                    os << "      }\n";
                }
                os << "    }\n";
            } else {
                auto const& srv = !ex.wg_peers.empty() && !ex.wg_peers[0].server.empty() ? ex.wg_peers[0].server : n.server;
                auto port = !ex.wg_peers.empty() && ex.wg_peers[0].port ? ex.wg_peers[0].port : n.port;
                auto const& pubk = !ex.wg_peers.empty() && !ex.wg_peers[0].public_key.empty() ? ex.wg_peers[0].public_key : ex.wg_peer_public_key;
                auto const& pskv = !ex.wg_peers.empty() && !ex.wg_peers[0].preshared_key.empty() ? ex.wg_peers[0].preshared_key : ex.wg_preshared_key;
                auto const& resv = !ex.wg_peers.empty() && !ex.wg_peers[0].reserved.empty() ? ex.wg_peers[0].reserved : ex.wg_reserved;
                auto ka = !ex.wg_peers.empty() && ex.wg_peers[0].keepalive_s > 0 ? ex.wg_peers[0].keepalive_s : ex.wg_keepalive_s;
                if (srv.empty() || port == 0 || pubk.empty())
                    return provider_error("WireGuard missing server, port, or peer public key on ", tag);
                ctx.note_protect_host(srv);
                auto pub = ctx.write_hashed_secret("wg-pub", pubk);
                if (!pub) return std::unexpected(pub.error());
                os << "    server host=" << kdl_emit::Quoted(srv) << " port=" << port << '\n';
                os.quoted_line("    private-key-file ", *priv);
                os.quoted_line("    peer-public-key-file ", *pub);
                if (!pskv.empty()) {
                    auto psk = ctx.write_hashed_secret("wg-psk", pskv);
                    if (!psk) return std::unexpected(psk.error());
                    os.quoted_line("    preshared-key-file ", *psk);
                }
                if (ex.wg_listen_port > 0) os << "    udp-bind-port " << ex.wg_listen_port << '\n';
                for (auto const& addr : ex.wg_local_addresses)
                    if (!addr.empty()) os.quoted_line("    local-address ", addr);
                if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.wg_mtu ? ex.wg_mtu : 1420, 68, 1500, detour.empty()); !ok)
                    return std::unexpected(ok.error());
                if (!resv.empty()) {
                    auto res = parse_wg_reserved_ep(resv);
                    if (!res) return provider_error("invalid WireGuard reserved bytes on ", tag);
                    os << "    reserved " << unsigned((*res)[0]) << ' ' << unsigned((*res)[1]) << ' ' << unsigned((*res)[2]) << '\n';
                }
                if (ka > 0) os << "    keepalive-s " << ka << '\n';
            }
        } else if (ep_type == "netbird") {
            if (ex.endpoint_system && (ctx.host.platform=="android" || ex.endpoint_on_demand))
                return provider_error("NetBird system mode is unavailable for this endpoint on ",tag);
            auto host=kdl_emit::emit_netbird_options(os,tag,ex.nb_control_url,ex.nb_state_dir,ex.nb_hostname,
                ex.nb_exit_node,ex.nb_relay_detour,ex.wg_listen_port);
            if (!host) return std::unexpected(host.error());
            ctx.note_protect_host(host->empty() ? std::string_view("api.netbird.io") : *host);
            if (!ex.nb_setup_key.empty()) {
                auto secret=ctx.write_hashed_secret("netbird-setup",ex.nb_setup_key);
                if (!secret) return std::unexpected(secret.error());
                os.quoted_line("    auth-key-file ",*secret);
            }
            if (!ctx.resolved_ca_file.empty()) os.quoted_line("    ca-file ",ctx.resolved_ca_file);
            if (auto ok=emit_ep_l3_opts(os,ex,tag,ex.wg_mtu,1280,1500,true);!ok) return std::unexpected(ok.error());
            if (ctx.host.platform=="android" && !ctx.host.android.dns_bridge_socket_path.empty()) {
                os.quoted_line("    domain-resolver ",mesh_resolver);
                ctx.android_mesh_dns=true;
            }
        } else if (ep_type == "tailscale") {
            if (ex.endpoint_system && ex.endpoint_on_demand)
                return provider_error("system Tailscale endpoint cannot use on-demand: ", tag);
            if (ctx.host.platform == "android" && ex.endpoint_system)
                return provider_error("Android Tailscale requires a userspace endpoint on ", tag);
            auto host = kdl_emit::emit_mesh_control_url(os, ex.ts_control_url, tag);
            if (!host) return std::unexpected(std::move(host.error()));
            if (!host->empty()) ctx.note_protect_host(*host);
            auto auth_key = !ex.ts_auth_key.empty() ? ex.ts_auth_key : n.password;
            if (!auth_key.empty()) {
                auto af = ctx.write_hashed_secret("ts-authkey", auth_key);
                if (!af) return std::unexpected(af.error());
                os.quoted_line("    auth-key-file ", *af);
            }
            if (!ex.ts_state_dir.empty()) {
                if (!is_host_absolute_path(ex.ts_state_dir))
                    return provider_error("tailscale state_dir must be absolute on ", tag);
                os.quoted_line("    state-dir ", ex.ts_state_dir);
            }
            if (!ex.ts_hostname.empty()) os.quoted_line("    hostname ", ex.ts_hostname);
            if (ex.ts_ephemeral) os << "    ephemeral #true\n";
            if (ex.ts_accept_routes) os << "    accept-routes #true\n";
            if (!ex.ts_advertise_routes.empty()) {
                os << "    advertise-routes";
                for (auto const& r : ex.ts_advertise_routes) os << ' ' << kdl_emit::Quoted(r);
                os << '\n';
            }
            if (!ex.ts_exit_node.empty()) os.quoted_line("    exit-node ", ex.ts_exit_node);
            os << "    exit-node-allow-lan-access " << (ex.ts_exit_node_allow_lan ? "#true" : "#false") << '\n';
            if (!n.tls.ca_pem.empty()) {
                auto cf = ctx.write_hashed_secret("ca", n.tls.ca_pem, ".pem");
                if (!cf) return std::unexpected(cf.error());
                os.quoted_line("    ca-file ", *cf);
            } else if (!ctx.resolved_ca_file.empty()) {
                os.quoted_line("    ca-file ", ctx.resolved_ca_file);
            }
            std::uint16_t ts_mtu = (ex.wg_mtu >= 1280 && ex.wg_mtu != 1420) ? ex.wg_mtu : 0;
            if (auto ok = emit_ep_l3_opts(os, ex, tag, ts_mtu, 1280, 1500, true); !ok)
                return std::unexpected(ok.error());
            if (ctx.host.platform == "android" && !ctx.host.android.dns_bridge_socket_path.empty()) {
                os.quoted_line("    domain-resolver ", mesh_resolver);
                ctx.android_mesh_dns = true;
            }
        } else if (ep_type == "openvpn-client") {
            std::vector<ParsedWsRemote> remotes;
            for (auto const& rs : ex.ovpn_remotes)
                if (auto pr = parse_ovpn_remote_str(rs)) remotes.push_back(std::move(*pr));
            std::string eff_tr = lower_ascii(ex.ovpn_transport);
            if (remotes.size() > 1) {
                os << "    servers {\n";
                for (auto const& r : remotes) {
                    ctx.note_protect_host(r.host);
                    os << "      server host=" << kdl_emit::Quoted(r.host) << " port=" << r.port;
                    if (r.transport == "udp" || r.transport == "tcp")
                        os << " transport=" << kdl_emit::Quoted(r.transport);
                    os << '\n';
                }
                os << "    }\n";
                if (ex.ovpn_remote_random) os << "    remote-random #true\n";
            } else {
                std::string host = !remotes.empty() ? remotes[0].host : n.server;
                std::uint16_t port = !remotes.empty() ? remotes[0].port : n.port;
                if (host.empty() || port == 0)
                    return provider_error("OpenVPN client missing server or port on ", tag);
                ctx.note_protect_host(host);
                os << "    server host=" << kdl_emit::Quoted(host) << " port=" << port;
                if (remotes.size() == 1 && (remotes[0].transport == "udp" || remotes[0].transport == "tcp"))
                    os << " transport=" << kdl_emit::Quoted(remotes[0].transport);
                os << '\n';
            }
            os.quoted_line("    transport ", eff_tr == "tcp" ? "tcp" : "udp");
            if (!ex.ovpn_data_ciphers.empty()) {
                os << "    data-ciphers";
                for (auto const& c : ex.ovpn_data_ciphers) os << ' ' << kdl_emit::Quoted(c);
                os << '\n';
            } else if (!ex.ovpn_cipher.empty()) {
                os.quoted_line("    cipher ", ex.ovpn_cipher);
            }
            if (auto ok = emit_ep_tls(ctx, os, n, tag, false); !ok)
                return std::unexpected(ok.error());
            if (!ex.ovpn_static_key_pem.empty()) {
                auto sk = ctx.write_hashed_secret("ovpn-key", ex.ovpn_static_key_pem, ".pem");
                if (!sk) return std::unexpected(sk.error());
                os.quoted_line("    static-key-file ", *sk);
                auto mode = ex.ovpn_tls_auth_mode.empty() ? std::string_view("tls-crypt") : std::string_view(ex.ovpn_tls_auth_mode);
                if (mode == "tls-auth" || mode == "tls-crypt" || mode == "tls-crypt-v2")
                    os.quoted_line("    tls-auth-mode ", mode);
                if (ex.ovpn_key_direction && (*ex.ovpn_key_direction == -1 || *ex.ovpn_key_direction == 0 || *ex.ovpn_key_direction == 1))
                    os << "    key-direction " << *ex.ovpn_key_direction << '\n';
                if (ex.ovpn_tls_auth_sha1) os << "    tls-auth-sha1 #true\n";
            }
            if (!n.username.empty() && !n.password.empty()) {
                auto pf = ctx.write_hashed_secret("ovpn-pass", n.password);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication {\n      username " << kdl_emit::Quoted(n.username)
                   << "\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            }
            if (auto ok = kdl_emit::emit_openvpn_keepalive(os, ex.ovpn_keepalive_s, ex.ovpn_keepalive_timeout_s, tag); !ok)
                return std::unexpected(ok.error());
            if (ex.ovpn_mss_fix >= 576 && ex.ovpn_mss_fix <= 1500) os << "    mss-fix " << ex.ovpn_mss_fix << '\n';
            if (ex.ovpn_reneg_sec > 0 && ex.ovpn_reneg_sec <= 86400) os << "    reneg-sec " << ex.ovpn_reneg_sec << '\n';
            if (ex.ovpn_reneg_bytes > 0) os << "    reneg-bytes " << ex.ovpn_reneg_bytes << '\n';
            if (ex.ovpn_reneg_pkts > 0) os << "    reneg-pkts " << ex.ovpn_reneg_pkts << '\n';
            for (auto const& pf : ex.ovpn_pull_filters) {
                auto act = lower_ascii(trim(pf.action));
                if ((act != "accept" && act != "ignore" && act != "reject") || pf.prefix.empty())
                    return provider_error("OpenVPN pull-filter requires valid action and non-empty prefix on ", tag);
                os << "    pull-filter " << kdl_emit::Quoted(act) << ' ' << kdl_emit::Quoted(pf.prefix) << '\n';
            }
            if (ex.ovpn_route_no_pull) os << "    route-no-pull #true\n";
            if (ex.ovpn_explicit_exit_notify >= 1 && ex.ovpn_explicit_exit_notify <= 10)
                os << "    explicit-exit-notify " << unsigned(ex.ovpn_explicit_exit_notify) << '\n';
            if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.ovpn_mtu, 576, 1500, false); !ok)
                return std::unexpected(ok.error());
        } else if (ep_type == "openconnect") {
            if (n.server.empty() || n.port == 0)
                return provider_error("OpenConnect missing server or port on ", tag);
            bool has_mtls = !n.tls.client_cert_pem.empty() && !n.tls.client_key_pem.empty();
            bool has_up = !n.username.empty() && !n.password.empty();
            if (ex.oc_cookie.empty() && !has_up && !has_mtls)
                return provider_error("OpenConnect requires cookie, username+password, or client cert on ", tag);
            ctx.note_protect_host(n.server);
            os << "    server host=" << kdl_emit::Quoted(n.server) << " port=" << n.port << '\n';
            if (auto ok = emit_ep_tls(ctx, os, n, tag, false); !ok)
                return std::unexpected(ok.error());
            bool has_tok = (ex.oc_token_mode == "totp" || ex.oc_token_mode == "hotp") && !ex.oc_token_secret.empty();
            if (has_up || !ex.oc_group.empty() || !ex.oc_cookie.empty() || has_tok) {
                os << "    authentication {\n";
                if (has_up) {
                    auto pf = ctx.write_hashed_secret("oc-pass", n.password);
                    if (!pf) return std::unexpected(pf.error());
                    os << "      username " << kdl_emit::Quoted(n.username) << "\n      password-file " << kdl_emit::Quoted(*pf) << '\n';
                }
                if (!ex.oc_group.empty()) os.quoted_line("      group ", ex.oc_group);
                if (!ex.oc_cookie.empty()) {
                    auto cf = ctx.write_hashed_secret("oc-cookie", ex.oc_cookie);
                    if (!cf) return std::unexpected(cf.error());
                    os.quoted_line("      cookie-file ", *cf);
                }
                if (has_tok) {
                    auto tf = ctx.write_hashed_secret("oc-token", ex.oc_token_secret);
                    if (!tf) return std::unexpected(tf.error());
                    os << "      token-mode " << kdl_emit::Quoted(ex.oc_token_mode) << "\n      token-secret-file " << kdl_emit::Quoted(*tf) << '\n';
                }
                os << "    }\n";
            }
            if (!ex.oc_dtls) os << "    dtls #false\n";
            if (!ex.oc_user_agent.empty()) os.quoted_line("    user-agent ", ex.oc_user_agent);
            if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.oc_mtu, 576, 1500, false); !ok)
                return std::unexpected(ok.error());
        } else if (ep_type == "masque-client") {
            if (n.server.empty() || n.port == 0)
                return provider_error("MASQUE client missing server or port on ", tag);
            ctx.note_protect_host(n.server);
            os << "    server host=" << kdl_emit::Quoted(n.server) << " port=" << n.port << '\n';
            auto auth_h = !ex.masque_authority.empty() ? ex.masque_authority : (!n.tls.sni.empty() ? n.tls.sni : n.server);
            os.quoted_line("    authority ", auth_h);
            if (ex.masque_version >= 1 && ex.masque_version <= 3) os << "    version " << unsigned(ex.masque_version) << '\n';
            if (ex.masque_disable_version_fallback) os << "    disable-version-fallback #true\n";
            if (!ex.masque_path.empty()) os.quoted_line("    path ", kdl_emit::leading_slash_default(ex.masque_path));
            if (!n.username.empty() && !n.password.empty()) {
                auto pf = ctx.write_hashed_secret("masque-pass", n.password);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication {\n      username " << kdl_emit::Quoted(n.username)
                   << "\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            } else if (!n.password.empty()) {
                auto bf = ctx.write_hashed_secret("masque-bearer", n.password);
                if (!bf) return std::unexpected(bf.error());
                os << "    authentication {\n      bearer-file " << kdl_emit::Quoted(*bf) << "\n    }\n";
            }
            if (auto ok = emit_ep_tls(ctx, os, n, tag, true); !ok)
                return std::unexpected(ok.error());
            for (auto const& la : ex.masque_local_addresses)
                if (!la.empty()) os.quoted_line("    local-address ", la);
            if (!ex.masque_advertise_routes.empty()) {
                os << "    advertise-routes";
                for (auto const& r : ex.masque_advertise_routes) os << ' ' << kdl_emit::Quoted(r);
                os << '\n';
            }
            if (auto ok = emit_ep_l3_opts(os, ex, tag, ex.masque_mtu, 1280, 1500, !ex.endpoint_system); !ok)
                return std::unexpected(ok.error());
        }

        if (!detour.empty()) os.quoted_line("    detour ", detour);
        else emit_physical_socket_opts(ctx, os, n.server, detour);
        os << "  }\n";
        guard.ok = true;
        if (ctx.host.platform == "android" && ep_type == "tailscale") ctx.android_tailscale_endpoint = true;
        return std::move(os).finish();
    }
}
