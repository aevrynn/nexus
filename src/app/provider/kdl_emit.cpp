// Outbound KDL emitter (ordinary proxy protocols + delegation to L3 endpoint emitter).
module provider;
import std;
import provider.kdl_escape;
import provider.kdl_emit_common;
import provider.secret_file;
import :detail;

namespace provider::detail {
    namespace {
        using kdl_emit::is_ss2022_method;

        auto make_secret_sink(DetailSecretWriter& writer) noexcept -> kdl_emit::SecretSink {
            return {&writer, [](void* raw, std::string_view hint, std::string_view content, std::string_view)
                                 -> std::expected<std::string, std::string> {
                return (*static_cast<DetailSecretWriter*>(raw))(hint, content);
            }};
        }

        auto emit_tls_block(kdl_emit::Writer& os, ParsedProxy const& p, DetailSecretWriter& write_secret,
                            std::string_view fallback_ca, bool allow_reality, bool allow_tls12,
                            bool allow_ech, bool allow_frag) -> std::expected<void, std::string> {
            bool const using_reality = allow_reality && !p.reality_public_key.empty();
            if (using_reality && !p.certificate_sha256.empty())
                return std::unexpected("cannot combine Reality with certificate-sha256 on " + p.tag);
            std::vector<std::string> pins;
            if (!using_reality && !p.certificate_sha256.empty()) {
                auto norm = normalize_sha256_pins(p.certificate_sha256, p.tag, "certificate-sha256");
                if (!norm) return std::unexpected(norm.error());
                pins = std::move(*norm);
            }
            auto const ca_hint = p.tag + "-ca";
            auto const ech_hint = p.tag + "-ech";
            kdl_emit::TlsBlockParams params{
                .tag = p.tag,
                .sni = p.sni.empty() ? p.host : p.sni,
                .ca_pem = p.ca_pem,
                .ca_file = p.ca_file,
                .fallback_ca = fallback_ca,
                .normalized_pins = pins,
                .reality_public_key = p.reality_public_key,
                .reality_short_id = p.reality_short_id,
                .reality_mldsa65_verify = p.reality_mldsa65_verify,
                .fingerprint = p.fingerprint,
                .alpn = p.protocol == ProxyProtocol::tuic ? std::span<std::string const>{} : std::span<std::string const>(p.alpn),
                .fragment = p.tls_fragment,
                .record_fragment = p.tls_record_fragment,
                .ech_dns = p.ech_dns,
                .ech_config_pem = p.ech_config_pem,
                .ech_config_file = p.ech_config_file,
                .ech_query_server_name = p.ech_query_server_name,
                .allow_reality = allow_reality,
                .allow_tls12 = allow_tls12,
                .allow_ech = allow_ech,
                .allow_fragment = allow_frag,
                .ca_hint = ca_hint,
                .ech_hint = ech_hint,
            };
            return kdl_emit::emit_tls_block(os, params, make_secret_sink(write_secret));
        }

        auto emit_transport_block(kdl_emit::Writer& os, ParsedProxy const& p, bool allow_xhttp) -> void {
            kdl_emit::TransportBlockParams params{
                .type = p.transport,
                .host = p.host_header,
                .path = p.path,
                .service_name = p.service_name,
                .authority = p.host_header,
                .max_early_data = p.ws_max_early_data,
                .early_data_header_name = p.ws_early_data_header_name,
                .grpc_idle_timeout_ms = p.grpc_idle_timeout_ms,
                .grpc_ping_timeout_ms = p.grpc_ping_timeout_ms,
                .grpc_permit_without_stream = p.grpc_permit_without_stream,
                .xhttp_mode = p.xhttp_mode,
            };
            kdl_emit::emit_transport_block(os, params, allow_xhttp);
        }

        auto emit_multiplex_block(kdl_emit::Writer& os, ParsedProxy const& p)
            -> std::expected<void, std::string> {
            return kdl_emit::emit_multiplex_block(os, {
                .enabled = p.mux_enabled,
                .protocol = p.mux_protocol,
                .max_connections = p.mux_max_connections,
                .min_streams = p.mux_min_streams,
                .max_streams = p.mux_max_streams,
                .padding = p.mux_padding,
                .only_tcp = p.mux_only_tcp,
            }, p.tag);
        }
    }

    auto emit_outbound_kdl_with_resolver(ParsedProxy const& p, DetailSecretWriter& write_secret,
                                         std::string_view fallback_ca, std::string_view resolved_domain_resolver)
        -> std::expected<std::string, std::string> {
        if (is_endpoint_protocol(p.protocol))
            return emit_endpoint_kdl(p, write_secret, fallback_ca, resolved_domain_resolver);
        std::string host = p.host;
        std::uint16_t port = p.port;
        if (p.protocol == ProxyProtocol::tor) {
            if (host.empty()) host = "127.0.0.1";
            if (port == 0) port = 9050;
        }
        if (host.empty() || port == 0) return std::unexpected("outbound missing server host or port: " + p.tag);
        auto proto_str = (p.protocol == ProxyProtocol::tor) ? std::string_view("socks5") : protocol_kdl_name(p.protocol);
        if ((p.protocol == ProxyProtocol::shadowsocks || p.protocol == ProxyProtocol::snell ||
             p.protocol == ProxyProtocol::tor) && !p.certificate_sha256.empty())
            return std::unexpected("certificate-sha256 is not supported for " + std::string(proto_str) + " on " + p.tag);
        kdl_emit::Writer os;
        os << "  outbound " << kdl_emit::Quoted(p.tag) << " type=" << kdl_emit::Quoted(proto_str) << " {\n";
        if (!p.display_name.empty() && p.display_name != p.tag)
            os << "    display-name " << kdl_emit::Quoted(p.display_name) << '\n';
        os << "    server host=" << kdl_emit::Quoted(host) << " port=" << port << '\n';

        if (p.protocol == ProxyProtocol::vless) {
            if (p.secret.empty()) return std::unexpected("VLESS missing uuid: " + p.tag);
            auto uf = write_secret(p.tag + "-uuid", p.secret);
            if (!uf) return std::unexpected(uf.error());
            os << "    authentication {\n      uuid-file " << kdl_emit::Quoted(*uf) << "\n    }\n";
            bool is_vision = (p.flow == "xtls-rprx-vision" && p.transport.empty());
            bool is_xhttp = (p.transport == "xhttp");
            bool has_enc = !p.vless_encryption.empty() && lower_ascii(p.vless_encryption) != "none";
            if (is_vision) os << "    flow \"xtls-rprx-vision\"\n";
            if (has_enc) os << "    encryption " << kdl_emit::Quoted(p.vless_encryption) << '\n';
            if (p.tls_enabled || (!is_xhttp && !has_enc) || !p.reality_public_key.empty()) {
                if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca,
                        true,
                        !is_vision && p.reality_public_key.empty() && !is_xhttp, true, true); !ok)
                    return std::unexpected(ok.error());
            } else if (!p.certificate_sha256.empty()) {
                return std::unexpected("certificate-sha256 requires TLS on " + p.tag);
            }
            emit_transport_block(os, p, !is_vision);
            if (!is_vision && !is_xhttp) {
                if (auto ok = emit_multiplex_block(os, p); !ok) return std::unexpected(ok.error());
            }
        } else if (p.protocol == ProxyProtocol::trojan || p.protocol == ProxyProtocol::anytls) {
            if (p.secret.empty()) return std::unexpected("missing password on " + p.tag);
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, true, true, true); !ok)
                return std::unexpected(ok.error());
            emit_transport_block(os, p, false);
            if (p.protocol == ProxyProtocol::trojan) {
                if (auto ok = emit_multiplex_block(os, p); !ok) return std::unexpected(ok.error());
            }
        } else if (p.protocol == ProxyProtocol::shadowtls) {
            if (p.secret.empty()) return std::unexpected("ShadowTLS missing password: " + p.tag);
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, false, false, true); !ok)
                return std::unexpected(ok.error());
            os << "    strict-tls13 " << (p.shadowtls_strict_tls13 ? "#true" : "#false") << '\n';
        } else if (p.protocol == ProxyProtocol::shadowsocks) {
            if (!is_ss2022_method(p.method))
                return std::unexpected("skipped legacy Shadowsocks cipher '" + p.method + "' on " + p.tag + " (Nexus supports SS-2022 only)");
            auto kf = write_secret(p.tag + "-sskey", p.secret);
            if (!kf) return std::unexpected(kf.error());
            os << "    method " << kdl_emit::Quoted(p.method) << '\n';
            os << "    key-file " << kdl_emit::Quoted(*kf) << '\n';
            if (p.uot) os << "    udp-over-tcp \"v2\"\n";
            if (auto ok = emit_multiplex_block(os, p); !ok) return std::unexpected(ok.error());
        } else if (p.protocol == ProxyProtocol::hysteria2) {
            if (p.secret.empty()) return std::unexpected("Hysteria2 missing password: " + p.tag);
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, false, true, false); !ok)
                return std::unexpected(ok.error());
            bool has_sal = lower_ascii(p.obfs) == "salamander" && !p.obfs_password.empty();
            if (has_sal || !p.hy2_ports.empty() || p.hy2_up_mbps > 0 || p.hy2_down_mbps > 0) {
                os << "    quic {\n";
                if (has_sal) {
                    auto sf = write_secret(p.tag + "-salamander", p.obfs_password);
                    if (!sf) return std::unexpected(sf.error());
                    os << "      salamander-password-file " << kdl_emit::Quoted(*sf) << '\n';
                }
                if (!p.hy2_ports.empty()) {
                    os << "      ports " << kdl_emit::Quoted(p.hy2_ports) << '\n';
                    if (p.hy2_hop_interval_ms >= 500 && p.hy2_hop_interval_ms <= 86400000)
                        os << "      hop-interval-ms " << p.hy2_hop_interval_ms << '\n';
                }
                if (p.hy2_up_mbps > 0)
                    os << "      send-bps " << std::min<std::uint64_t>(std::uint64_t(p.hy2_up_mbps) * 125000ull, 1000000000000ull) << '\n';
                if (p.hy2_down_mbps > 0)
                    os << "      receive-bps " << std::min<std::uint64_t>(std::uint64_t(p.hy2_down_mbps) * 125000ull, 1000000000000ull) << '\n';
                os << "    }\n";
            }
        } else if (p.protocol == ProxyProtocol::tuic) {
            if (p.username.empty() || p.secret.empty())
                return std::unexpected("TUIC requires both UUID and password: " + p.tag);
            auto uf = write_secret(p.tag + "-uuid", p.username);
            if (!uf) return std::unexpected(uf.error());
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            os << "    authentication {\n      uuid-file " << kdl_emit::Quoted(*uf)
               << "\n      password-file " << kdl_emit::Quoted(*pf) << "\n    }\n";
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, false, true, false); !ok)
                return std::unexpected(ok.error());
            auto cc = lower_ascii(p.congestion_control);
            if (cc == "bbr" || cc == "cubic" || cc == "reno")
                os << "    congestion-control " << kdl_emit::Quoted(cc) << '\n';
            auto urm = lower_ascii(p.udp_relay_mode);
            if (urm == "quic") os << "    udp-over-stream #true\n";
            else if (urm == "native") os << "    udp-over-stream #false\n";
        } else if (p.protocol == ProxyProtocol::snell) {
            if (p.secret.empty()) return std::unexpected("Snell missing PSK: " + p.tag);
            auto kf = write_secret(p.tag + "-psk", p.secret);
            if (!kf) return std::unexpected(kf.error());
            int ver = (p.snell_version == 6) ? 6 : 4;
            os << "    version " << ver << '\n';
            os << "    psk-file " << kdl_emit::Quoted(*kf) << '\n';
            if (ver == 6) {
                if (!p.snell_userkey.empty()) {
                    auto ukf = write_secret(p.tag + "-userkey", p.snell_userkey);
                    if (!ukf) return std::unexpected(ukf.error());
                    os << "    user-file " << kdl_emit::Quoted(*ukf) << '\n';
                }
                auto mode = lower_ascii(p.snell_mode);
                if (mode == "default" || mode == "unshaped" || mode == "unsafe-raw")
                    os << "    mode " << kdl_emit::Quoted(mode) << '\n';
            } else {
                auto obfs = lower_ascii(p.obfs);
                if (obfs == "none" || obfs == "http" || obfs == "tls") {
                    os << "    obfs-mode " << kdl_emit::Quoted(obfs) << '\n';
                    if ((obfs == "http" || obfs == "tls") && !p.host_header.empty())
                        os << "    obfs-host " << kdl_emit::Quoted(p.host_header) << '\n';
                    if (obfs == "http" && !p.obfs_uri.empty())
                        os << "    obfs-uri " << kdl_emit::Quoted(kdl_emit::leading_slash_opt(p.obfs_uri)) << '\n';
                }
            }
            if (p.snell_reuse) os << "    reuse " << (*p.snell_reuse ? "#true" : "#false") << '\n';
            if (auto ok = emit_multiplex_block(os, p); !ok) return std::unexpected(ok.error());
        } else if (p.protocol == ProxyProtocol::naive) {
            if (p.username.empty() || p.secret.empty())
                return std::unexpected("NaiveProxy requires username and password: " + p.tag);
            auto pf = write_secret(p.tag + "-pass", p.secret);
            if (!pf) return std::unexpected(pf.error());
            bool h3 = (p.naive_protocol == "h3");
            os << "    protocol " << kdl_emit::Quoted(h3 ? "h3" : "h2") << '\n';
            os << "    authentication username=" << kdl_emit::Quoted(p.username) << " password-file=" << kdl_emit::Quoted(*pf) << '\n';
            if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, !h3, true, !h3); !ok)
                return std::unexpected(ok.error());
            os << "    padding " << (p.padding ? "#true" : "#false") << '\n';
        } else if (p.protocol == ProxyProtocol::ssh) {
            if (p.certificate_sha256.empty())
                return std::unexpected("SSH requires host-key-sha256 pin (skipped " + p.tag + ")");
            auto fps = normalize_sha256_pins(p.certificate_sha256, p.tag, "host-key-sha256");
            if (!fps) return std::unexpected(fps.error());
            if (p.username.empty() || (p.secret.empty() && p.path.empty()))
                return std::unexpected("SSH missing user or credential: " + p.tag);
            os << "    user " << kdl_emit::Quoted(p.username) << '\n';
            os << "    host-key-sha256";
            for (auto const& fp : *fps) os << ' ' << kdl_emit::Quoted(fp);
            os << '\n';
            if (!p.path.empty()) {
                if (!p.path.contains("-----BEGIN ") || !p.path.contains('\n'))
                    return std::unexpected("rejected local private-key-file path from subscription on " + p.tag);
                auto kf = write_secret(p.tag + "-sshkey", p.path);
                if (!kf) return std::unexpected(kf.error());
                os << "    private-key-file " << kdl_emit::Quoted(*kf) << '\n';
                if (!p.ssh_private_key_passphrase.empty()) {
                    auto ppf = write_secret(p.tag + "-sshpass", p.ssh_private_key_passphrase);
                    if (!ppf) return std::unexpected(ppf.error());
                    os << "    private-key-passphrase-file " << kdl_emit::Quoted(*ppf) << '\n';
                }
            } else {
                auto pf = write_secret(p.tag + "-pass", p.secret);
                if (!pf) return std::unexpected(pf.error());
                os << "    password-file " << kdl_emit::Quoted(*pf) << '\n';
            }
            if (!p.ssh_client_version.empty() && p.ssh_client_version.starts_with("SSH-2.0-") &&
                p.ssh_client_version.size() <= 128 &&
                std::ranges::all_of(p.ssh_client_version, [](unsigned char c) { return c >= 0x20 && c <= 0x7e; }))
                os << "    client-version " << kdl_emit::Quoted(p.ssh_client_version) << '\n';
            if (p.method == "chacha20-poly1305@openssh.com" || p.method == "aes256-gcm@openssh.com" ||
                p.method == "aes128-gcm@openssh.com")
                os << "    cipher " << kdl_emit::Quoted(p.method) << '\n';
        } else if (p.protocol == ProxyProtocol::socks5 || p.protocol == ProxyProtocol::http_connect ||
                   p.protocol == ProxyProtocol::tor) {
            if (p.protocol == ProxyProtocol::socks5 && p.tls_enabled)
                return std::unexpected("TLS over SOCKS5 is not supported on " + p.tag);
            if (!p.username.empty() && !p.secret.empty()) {
                auto pf = write_secret(p.tag + "-pass", p.secret);
                if (!pf) return std::unexpected(pf.error());
                os << "    authentication username=" << kdl_emit::Quoted(p.username) << " password-file=" << kdl_emit::Quoted(*pf) << '\n';
            }
            if (p.protocol == ProxyProtocol::socks5 && p.udp) os << "    udp #true\n";
            if (p.protocol == ProxyProtocol::http_connect && p.tls_enabled) {
                if (auto ok = emit_tls_block(os, p, write_secret, fallback_ca, false, true, true, true); !ok)
                    return std::unexpected(ok.error());
            } else if (p.protocol != ProxyProtocol::tor && !p.certificate_sha256.empty()) {
                return std::unexpected("certificate-sha256 requires TLS on " + p.tag);
            }
        }
        if (!p.detour.empty() && p.detour != p.tag) os << "    detour " << kdl_emit::Quoted(p.detour) << '\n';
        if (!resolved_domain_resolver.empty())
            os << "    domain-resolver " << kdl_emit::Quoted(resolved_domain_resolver) << '\n';
        os << "  }\n";
        return std::move(os).finish();
    }
}

namespace provider {
    auto emit_outbound_kdl(ParsedProxy const& p, SecretWriter write_secret, std::string_view fallback_ca)
        -> std::expected<std::string, std::string> {
        return detail::emit_outbound_kdl_with_resolver(p, write_secret, fallback_ca, {});
    }
}
