// Stage 2 & Stage 3: Secure outbound, group, and chain KDL emission for workspace compiler.
module provider.workspace_compose;
import std;
import provider.kdl_escape;
import encoding.base64;
import encoding.hex;
import glaze;
import platform.ip_address;
import provider.kdl_emit_common;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto normalize_ssh_pin(std::string_view raw) -> std::optional<std::string> {
            auto s = trim(raw);
            if (s.starts_with("SHA256:") || s.starts_with("sha256:")) {
                auto rest = std::string(s.substr(7));
                if (auto dec = encoding::decode_base64_flexible(rest); dec && dec->size() == 32)
                    return "SHA256:" + rest;
            }
            return normalize_sha256(s);
        }

        auto make_ws_secret_sink(ComposeContext& ctx) noexcept -> kdl_emit::SecretSink {
            return {&ctx, [](void* raw, std::string_view hint, std::string_view content, std::string_view ext)
                              -> std::expected<std::string, std::string> {
                return static_cast<ComposeContext*>(raw)->write_hashed_secret(hint, content, ext);
            }};
        }

        auto emit_tls(ComposeContext& ctx, kdl_emit::Writer& os, WorkspaceNode const& n, std::string_view tag,
                      bool allow_reality, bool allow_tls12, bool allow_kx, bool allow_ech, bool allow_fragment,
                      bool allow_rpk = false) -> std::expected<void, std::string> {
            auto const& t = n.tls;
            bool const using_reality = allow_reality && !t.reality_public_key.empty();
            bool const using_rpk = !using_reality && allow_rpk && !n.extra.masque_remote_public_key.empty();
            std::vector<std::string> pins;
            if (!using_reality && !using_rpk) {
                for (auto const& raw_pin : t.cert_sha256) {
                    if (auto pin = normalize_sha256(raw_pin)) pins.push_back(std::move(*pin));
                    else return std::unexpected("invalid cert_sha256 pin on " + std::string(tag));
                }
            }
            auto const em = lower_ascii(t.ech_mode);
            bool const ech_dns = (em == "dns");
            std::string_view const ech_cfg = (!ech_dns && (em.empty() || em == "config")) ? std::string_view(t.ech_config) : std::string_view{};
            kdl_emit::TlsBlockParams params{
                .tag = tag,
                .sni = t.sni.empty() ? n.server : t.sni,
                .ca_pem = t.ca_pem,
                .fallback_ca = ctx.resolved_ca_file,
                .normalized_pins = pins,
                .reality_public_key = t.reality_public_key,
                .reality_short_id = t.reality_short_id,
                .reality_mldsa65_verify = t.reality_mldsa65_verify,
                .remote_public_key = n.extra.masque_remote_public_key,
                .key_exchange = t.key_exchange,
                .fingerprint = t.fingerprint,
                .alpn = lower_ascii(n.protocol) == "tuic" ? std::span<std::string const>{} : std::span<std::string const>(t.alpn),
                .fragment = t.fragment,
                .record_fragment = t.record_fragment,
                .ech_dns = ech_dns,
                .ech_config_pem = ech_cfg,
                .ech_query_server_name = t.ech_query_server_name,
                .allow_reality = allow_reality,
                .allow_rpk = allow_rpk,
                .allow_kx = allow_kx,
                .allow_tls12 = allow_tls12,
                .allow_ech = allow_ech,
                .allow_fragment = allow_fragment,
                .warn_ignored_fragment = true,
            };
            return kdl_emit::emit_tls_block(os, params, make_ws_secret_sink(ctx), &ctx.warnings);
        }

        auto emit_finalmask(ComposeContext& ctx, kdl_emit::Writer& os, WorkspaceNodeExtra const& ex,
                            std::string_view tag, bool udp_only) -> std::expected<void, std::string> {
            auto fm = lower_ascii(trim(ex.finalmask_type));
            if (fm.empty() || fm == "none") return {};
            auto param = trim(ex.finalmask_param);
            if (udp_only) {
                if (fm == "salamander") {
                    if (param.size() < 4) return std::unexpected("FinalMask salamander password must be >= 4 chars on " + std::string(tag));
                    auto pf = ctx.write_hashed_secret("fm-sal", param);
                    if (!pf) return std::unexpected(pf.error());
                    os << "    finalmask {\n      udp {\n        salamander password-file=" << kdl_emit::Quoted(*pf) << "\n      }\n    }\n";
                } else if (fm == "dtls" || fm == "srtp" || fm == "utp" || fm == "wechat-video" || fm == "wireguard" || fm == "dns") {
                    os << "    finalmask {\n      udp {\n        header type=" << kdl_emit::Quoted(fm);
                    if (fm == "dns" && !param.empty()) os << " domain=" << kdl_emit::Quoted(param);
                    os << "\n      }\n    }\n";
                }
                return {};
            }
            if (fm == "http") {
                os << "    finalmask {\n      tcp {\n        header type=\"http\"";
                if (!param.empty()) os << " host=" << kdl_emit::Quoted(param);
                os << "\n      }\n    }\n";
            } else if (fm == "fragment") {
                os << "    finalmask {\n      tcp {\n        fragment packets=\"tlshello\"";
                if (!param.empty()) os << " length=" << kdl_emit::Quoted(param);
                os << "\n      }\n    }\n";
            }
            return {};
        }

        auto emit_transport(ComposeContext& ctx, kdl_emit::Writer& os, WorkspaceTransport const& tr,
                            std::string_view tag, bool allow_xhttp) -> void {
            kdl_emit::TransportBlockParams params{
                .type = tr.type,
                .host = tr.host,
                .path = tr.path,
                .service_name = tr.service_name,
                .authority = tr.authority,
                .max_early_data = tr.max_early_data,
                .early_data_header_name = tr.early_data_header_name,
                .validate_early_header = true,
                .grpc_idle_timeout_ms = tr.grpc_idle_timeout_ms,
                .grpc_ping_timeout_ms = tr.grpc_ping_timeout_ms,
                .grpc_permit_without_stream = tr.grpc_permit_without_stream,
                .xhttp_mode = tr.xhttp_mode,
                .xhttp_protocol = tr.xhttp_protocol,
                .headers = &tr.headers,
            };
            kdl_emit::emit_transport_block(os, params, allow_xhttp, &ctx.warnings, tag);
        }

        auto emit_multiplex(kdl_emit::Writer& os, WorkspaceMultiplex const& mux, std::string_view tag)
            -> std::expected<void, std::string> {
            return kdl_emit::emit_multiplex_block(os, {
                .enabled = mux.enabled,
                .protocol = mux.protocol,
                .max_connections = mux.max_connections,
                .padding = mux.padding,
            }, tag);
        }
    }

    auto outbound_is_xhttp_vless(WorkspaceOutbound const& ob) noexcept -> bool {
        if (ob.kind != "protocol") return false;
        auto pr = lower_ascii(ob.node.protocol);
        auto tr = lower_ascii(ob.node.transport.type);
        return pr == "vless" && (tr == "xhttp" || tr == "splithttp");
    }

    auto node_is_datagram_capable(WorkspaceNode const& n) noexcept -> bool {
        auto pr = lower_ascii(n.protocol);
        if (pr == "ssh" || pr == "naive" || pr == "shadowtls" || pr == "tor" ||
            pr == "http" || pr == "https" || pr == "http-connect")
            return false;
        if (pr == "shadowsocks" || pr == "ss") {
            auto pe = lower_ascii(n.packet_encoding);
            return pe == "uot" || pe == "v2" || pe == "native";
        }
        return true;
    }

    auto emit_node_outbound(ComposeContext& ctx, WorkspaceNode const& n, std::string_view tag,
                            std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string> {
        auto proto = lower_ascii(n.protocol);
        if (proto == "ss") proto = "shadowsocks";
        if (proto == "hy2") proto = "hysteria2";
        if (proto == "wg") proto = "wireguard";
        if (proto == "openvpn") proto = "openvpn-client";
        if (proto == "socks") proto = "socks5";
        if (proto == "http" || proto == "https") proto = "http-connect";
        if (proto == "vmess" || proto == "ssr" || proto == "shadowsocksr" || proto == "hysteria")
            return std::unexpected("unsupported legacy protocol '" + proto + "' on " + std::string(tag));
        if (is_workspace_endpoint_protocol(proto, n.extra.masque_mode))
            return emit_node_endpoint(ctx, n, proto, tag, display_name, detour);
        std::string server = n.server;
        std::uint16_t port = n.port;
        if (proto == "tor") {
            if (server.empty()) server = "127.0.0.1";
            if (port == 0) port = 9050;
        }
        if (server.empty() || port == 0)
            return std::unexpected("outbound missing server or port: " + std::string(tag));
        struct RollbackGuard {
            ComposeContext& c;
            ComposeContext::Checkpoint cp;
            bool ok = false;
            ~RollbackGuard() { if (!ok) c.rollback_to(cp); }
        } guard{ctx, ctx.checkpoint()};
        ctx.note_protect_host(server);

        kdl_emit::Writer os;
        std::string_view emit_proto = (proto == "tor") ? std::string_view("socks5") : std::string_view(proto);
        os << "  outbound " << kdl_emit::Quoted(tag) << " type=" << kdl_emit::Quoted(emit_proto) << " {\n";
        if (auto dn = sanitize_display_label(display_name); !dn.empty()) os << "    display-name " << kdl_emit::Quoted(dn) << '\n';
        os << "    server host=" << kdl_emit::Quoted(server) << " port=" << port << '\n';

        if (proto == "vless") {
            auto uuid = !n.password.empty() ? n.password : n.username;
            if (uuid.empty()) return std::unexpected("VLESS missing uuid on " + std::string(tag));
            auto uf = ctx.write_hashed_secret("vless-uuid", uuid);
            if (!uf) return std::unexpected(uf.error());
            os << "    authentication {\n      uuid-file " << kdl_emit::Quoted(*uf) << "\n    }\n";
            auto tr = lower_ascii(n.transport.type);
            if (tr == "tcp" || tr == "raw" || tr == "none") tr.clear();
            bool is_xhttp = (tr == "xhttp" || tr == "splithttp");
            bool is_h3 = is_xhttp && lower_ascii(n.transport.xhttp_protocol) == "h3";
            bool is_vision = (n.flow == "xtls-rprx-vision" && tr.empty());
            bool has_enc = !n.encryption.empty() && lower_ascii(n.encryption) != "none";
            if (is_vision) os << "    flow \"xtls-rprx-vision\"\n";
            if (has_enc) os << "    encryption " << kdl_emit::Quoted(n.encryption) << '\n';
            auto pe = lower_ascii(n.packet_encoding);
            if (!is_vision && !is_xhttp && tr != "grpc" && (pe == "xudp" || pe == "packetaddr" || pe == "fixed"))
                os << "    packet-encoding " << kdl_emit::Quoted(pe) << '\n';
            bool allow_reality = !is_h3;
            if (n.tls.enabled || (!is_xhttp && !has_enc) || !n.tls.reality_public_key.empty() || is_h3) {
                if (auto ok = emit_tls(ctx, os, n, tag, allow_reality,
                        !is_vision && n.tls.reality_public_key.empty() && !is_xhttp, true, true, !is_h3); !ok)
                    return std::unexpected(ok.error());
            }
            emit_transport(ctx, os, n.transport, tag, !is_vision);
            if (!is_vision && !is_xhttp) {
                if (auto ok = emit_multiplex(os, n.multiplex, tag); !ok) return std::unexpected(ok.error());
            }
            if (auto ok = emit_finalmask(ctx, os, n.extra, tag, false); !ok) return std::unexpected(ok.error());
        } else if (proto == "trojan" || proto == "anytls") {
            if (n.password.empty()) return std::unexpected("missing password on " + std::string(tag));
            auto pf = ctx.write_hashed_secret("pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, true, true, true, true); !ok) return std::unexpected(ok.error());
            emit_transport(ctx, os, n.transport, tag, false);
            if (proto == "trojan") {
                if (auto ok = emit_multiplex(os, n.multiplex, tag); !ok) return std::unexpected(ok.error());
            }
            if (auto ok = emit_finalmask(ctx, os, n.extra, tag, false); !ok) return std::unexpected(ok.error());
        } else if (proto == "shadowsocks") {
            if (!kdl_emit::is_ss2022_method(n.method))
                return std::unexpected("unsupported legacy Shadowsocks cipher '" + n.method + "' on " + std::string(tag));
            if (n.password.empty()) return std::unexpected("Shadowsocks missing key on " + std::string(tag));
            auto kf = ctx.write_hashed_secret("sskey", n.password);
            if (!kf) return std::unexpected(kf.error());
            os << "    method " << kdl_emit::Quoted(n.method) << '\n';
            os << "    key-file " << kdl_emit::Quoted(*kf) << '\n';
            auto pe = lower_ascii(n.packet_encoding);
            if (pe == "uot" || pe == "v2") os << "    udp-over-tcp \"v2\"\n";
            else if (pe == "native") os << "    udp-mode \"native\"\n";
            if (auto ok = emit_multiplex(os, n.multiplex, tag); !ok) return std::unexpected(ok.error());
        } else if (proto == "hysteria2") {
            if (n.password.empty()) return std::unexpected("Hysteria2 missing password on " + std::string(tag));
            auto pf = ctx.write_hashed_secret("hy2-pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, false, true, true, false); !ok) return std::unexpected(ok.error());
            auto const& ex = n.extra;
            bool need_quic = !ex.hy2_salamander_password.empty() || !ex.hy2_ports.empty() || ex.hy2_up_mbps > 0 || ex.hy2_down_mbps > 0;
            if (need_quic) {
                os << "    quic {\n";
                if (!ex.hy2_salamander_password.empty()) {
                    auto sf = ctx.write_hashed_secret("hy2-sal", ex.hy2_salamander_password);
                    if (!sf) return std::unexpected(sf.error());
                    os << "      salamander-password-file " << kdl_emit::Quoted(*sf) << '\n';
                }
                if (!ex.hy2_ports.empty()) {
                    os << "      ports " << kdl_emit::Quoted(ex.hy2_ports) << '\n';
                    if (ex.hy2_hop_interval_ms >= 500 && ex.hy2_hop_interval_ms <= 86400000)
                        os << "      hop-interval-ms " << ex.hy2_hop_interval_ms << '\n';
                }
                if (ex.hy2_up_mbps > 0)
                    os << "      send-bps " << std::min<std::uint64_t>(std::uint64_t(ex.hy2_up_mbps) * 125000ull, 1000000000000ull) << '\n';
                if (ex.hy2_down_mbps > 0)
                    os << "      receive-bps " << std::min<std::uint64_t>(std::uint64_t(ex.hy2_down_mbps) * 125000ull, 1000000000000ull) << '\n';
                os << "    }\n";
            }
        } else if (proto == "tuic") {
            if (n.username.empty() || n.password.empty())
                return std::unexpected("TUIC requires uuid and password on " + std::string(tag));
            auto uf = ctx.write_hashed_secret("tuic-uuid", n.username);
            if (!uf) return std::unexpected(uf.error());
            auto pf = ctx.write_hashed_secret("tuic-pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      uuid-file " << kdl_emit::Quoted(*uf) << "\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, false, true, true, false); !ok) return std::unexpected(ok.error());
            auto cc = lower_ascii(n.extra.tuic_congestion_control);
            if (cc == "bbr" || cc == "cubic" || cc == "reno") os << "    congestion-control " << kdl_emit::Quoted(cc) << '\n';
            os << "    udp-over-stream " << (n.extra.tuic_udp_over_stream ? "#true" : "#false") << '\n';
            if (auto ok = emit_finalmask(ctx, os, n.extra, tag, true); !ok) return std::unexpected(ok.error());
        } else if (proto == "snell") {
            if (n.password.empty()) return std::unexpected("Snell missing PSK on " + std::string(tag));
            auto kf = ctx.write_hashed_secret("snell-psk", n.password);
            if (!kf) return std::unexpected(kf.error());
            int ver = (n.extra.snell_version == 6) ? 6 : 4;
            os << "    version " << ver << '\n';
            os << "    psk-file " << kdl_emit::Quoted(*kf) << '\n';
            if (ver == 6) {
                if (!n.extra.snell_userkey.empty()) {
                    auto uk = ctx.write_hashed_secret("snell-user", n.extra.snell_userkey);
                    if (!uk) return std::unexpected(uk.error());
                    os << "    user-file " << kdl_emit::Quoted(*uk) << '\n';
                }
                auto mode = lower_ascii(n.extra.snell_mode);
                if (mode == "default" || mode == "unshaped" || mode == "unsafe-raw")
                    os << "    mode " << kdl_emit::Quoted(mode) << '\n';
            } else {
                auto obfs = lower_ascii(n.extra.snell_obfs);
                if (obfs == "none" || obfs == "http" || obfs == "tls") {
                    os << "    obfs-mode " << kdl_emit::Quoted(obfs) << '\n';
                    if ((obfs == "http" || obfs == "tls") && !n.extra.snell_obfs_host.empty())
                        os << "    obfs-host " << kdl_emit::Quoted(n.extra.snell_obfs_host) << '\n';
                    if (obfs == "http" && !n.extra.snell_obfs_uri.empty())
                        os << "    obfs-uri " << kdl_emit::Quoted(kdl_emit::leading_slash_default(n.extra.snell_obfs_uri)) << '\n';
                }
            }
            if (auto ok = emit_multiplex(os, n.multiplex, tag); !ok) return std::unexpected(ok.error());
        } else if (proto == "naive") {
            if (n.username.empty() || n.password.empty())
                return std::unexpected("NaiveProxy requires username and password on " + std::string(tag));
            auto pf = ctx.write_hashed_secret("naive-pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            auto np = lower_ascii(n.extra.naive_protocol);
            bool h3 = (np == "h3" || np == "quic");
            os << "    protocol " << kdl_emit::Quoted(h3 ? "h3" : "h2") << '\n';
            os << "    authentication username=" << kdl_emit::Quoted(n.username) << " password-file=" << kdl_emit::Quoted(*pf) << '\n';
            if (auto ok = emit_tls(ctx, os, n, tag, false, !h3, true, true, !h3); !ok) return std::unexpected(ok.error());
            os << "    padding #true\n";
        } else if (proto == "ssh") {
            std::vector<std::string> pins;
            for (auto const& raw : n.extra.ssh_host_key_sha256)
                if (auto p = normalize_ssh_pin(raw)) pins.push_back(std::move(*p));
            for (auto const& raw : n.tls.cert_sha256)
                if (auto p = normalize_ssh_pin(raw)) pins.push_back(std::move(*p));
            if (pins.empty() || n.username.empty() || n.password.empty())
                return std::unexpected("SSH requires user, credential and host_key_sha256 on " + std::string(tag));
            os << "    user " << kdl_emit::Quoted(n.username) << '\n';
            os << "    host-key-sha256";
            for (auto const& p : pins) os << ' ' << kdl_emit::Quoted(p);
            os << '\n';
            if (n.password.contains("-----BEGIN ")) {
                auto kf = ctx.write_hashed_secret("ssh-key", n.password);
                if (!kf) return std::unexpected(kf.error());
                os << "    private-key-file " << kdl_emit::Quoted(*kf) << '\n';
                if (!n.extra.ssh_private_key_passphrase.empty()) {
                    auto ppf = ctx.write_hashed_secret("ssh-passphrase", n.extra.ssh_private_key_passphrase);
                    if (!ppf) return std::unexpected(ppf.error());
                    os << "    private-key-passphrase-file " << kdl_emit::Quoted(*ppf) << '\n';
                }
            } else {
                auto pf = ctx.write_hashed_secret("ssh-pass", n.password);
                if (!pf) return std::unexpected(pf.error());
                os << "    password-file " << kdl_emit::Quoted(*pf) << '\n';
            }
            if (!n.extra.ssh_client_version.empty() && n.extra.ssh_client_version.starts_with("SSH-2.0-") &&
                n.extra.ssh_client_version.size() <= 128 &&
                std::ranges::all_of(n.extra.ssh_client_version, [](unsigned char c) { return c >= 0x20 && c <= 0x7e; }))
                os << "    client-version " << kdl_emit::Quoted(n.extra.ssh_client_version) << '\n';
            if (n.method == "chacha20-poly1305@openssh.com" || n.method == "aes256-gcm@openssh.com" ||
                n.method == "aes128-gcm@openssh.com") os << "    cipher " << kdl_emit::Quoted(n.method) << '\n';
        } else if (proto == "masque") {
            if (n.password.empty()) return std::unexpected("MASQUE requires bearer token on " + std::string(tag));
            auto bf = ctx.write_hashed_secret("masque-bearer", n.password);
            if (!bf) return std::unexpected(bf.error());
            std::string auth_host = !n.extra.masque_authority.empty() ? n.extra.masque_authority
                                                                      : (!n.tls.sni.empty() ? n.tls.sni : server);
            os << "    authority " << kdl_emit::Quoted(auth_host) << '\n';
            os << "    authentication {\n      bearer-file " << kdl_emit::Quoted(*bf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, false, true, true, false, true); !ok) return std::unexpected(ok.error());
        } else if (proto == "socks5" || proto == "http-connect" || proto == "tor") {
            if (!n.username.empty() && !n.password.empty()) {
                auto pf = ctx.write_hashed_secret("proxy-pass", n.password);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication username=" << kdl_emit::Quoted(n.username) << " password-file=" << kdl_emit::Quoted(*pf) << '\n';
            }
            if (proto == "socks5" && detour.empty()) os << "    udp #true\n";
            if (proto == "http-connect" && n.tls.enabled) {
                if (auto ok = emit_tls(ctx, os, n, tag, false, true, true, true, true); !ok) return std::unexpected(ok.error());
            }
        } else if (proto == "shadowtls") {
            if (n.password.empty()) return std::unexpected("ShadowTLS missing password on " + std::string(tag));
            auto pf = ctx.write_hashed_secret("stls-pass", n.password);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            if (auto ok = emit_tls(ctx, os, n, tag, false, false, true, false, true); !ok) return std::unexpected(ok.error());
            os << "    strict-tls13 " << (n.extra.shadowtls_strict_tls13 ? "#true" : "#false") << '\n';
        } else {
            return std::unexpected("unsupported outbound protocol '" + proto + "' on " + std::string(tag));
        }

        if (!detour.empty()) os << "    detour " << kdl_emit::Quoted(detour) << '\n';
        else emit_physical_socket_opts(ctx, os, server, detour);
        os << "  }\n";
        guard.ok = true;
        return std::move(os).finish();
    }
}
