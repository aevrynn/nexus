// Shared KDL block emitters (TLS, Transport, Multiplex, L3 common) used by both
// direct provider subscription emission and Workspace v2 composition.
export module provider.kdl_emit_common;
import std;
import encoding.base64;
import encoding.hex;
import platform.ip_address;
import provider.kdl_escape;
import provider.types;
import provider.secret_file;
import utility.tls_fingerprint;

export namespace provider::kdl_emit {
    using SecretWriterFn = std::expected<std::string, std::string>(*)(void*, std::string_view, std::string_view, std::string_view);

    struct SecretSink {
        void* ctx = nullptr;
        SecretWriterFn fn = nullptr;
        auto write(std::string_view hint, std::string_view content, std::string_view ext = ".secret") const
            -> std::expected<std::string, std::string> {
            return fn(ctx, hint, content, ext);
        }
    };

    namespace detail {
        inline auto trim(std::string_view s) noexcept -> std::string_view {
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
            return s;
        }

        inline auto lower_ascii(std::string_view s) -> std::string {
            std::string out(s);
            for (auto& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
            return out;
        }

        inline auto is_domain_hostname(std::string_view name) noexcept -> bool {
            if (name.empty() || name.size() > 253 || platform::parse_ip_address(name)) return false;
            std::size_t start = 0;
            for (std::size_t i = 0; i <= name.size(); ++i) {
                if (i == name.size() || name[i] == '.') {
                    if (i == start || i - start > 63 || name[start] == '-' || name[i - 1] == '-') return false;
                    start = i + 1;
                } else {
                    auto c = static_cast<unsigned char>(name[i]);
                    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'))
                        return false;
                }
            }
            return true;
        }

        inline auto normalize_reality_pbk(std::string_view pbk) -> std::optional<std::string> {
            if (pbk.size() == 64 && std::ranges::all_of(pbk, [](char c) { return encoding::hex_value(c) >= 0; }))
                return lower_ascii(pbk);
            if (auto raw = encoding::decode_base64_flexible(pbk); raw && raw->size() == 32)
                return encoding::hex_encode({reinterpret_cast<std::uint8_t const*>(raw->data()), raw->size()});
            return std::nullopt;
        }

        inline auto normalize_kx(std::string_view raw) -> std::string_view {
            auto l = lower_ascii(raw);
            if (l == "x25519") return "x25519";
            if (l == "x25519-mlkem768" || l == "mlkem768") return "x25519-mlkem768";
            if (l == "x25519-mlkem768-only") return "x25519-mlkem768-only";
            return {};
        }

        inline auto valid_ws_early_header(std::string_view name) -> bool {
            if (name.empty() || name.size() > 128) return false;
            for (char c : name)
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      std::string_view("!#$%&'*+-.^_`|~").contains(c))) return false;
            auto l = lower_ascii(name);
            constexpr std::array<std::string_view, 12> kBad{"host", "connection", "upgrade", "content-length",
                "transfer-encoding", "expect", "trailer", "proxy-connection", "sec-websocket-key",
                "sec-websocket-version", "sec-websocket-accept", "sec-websocket-extensions"};
            return !std::ranges::contains(kBad, std::string_view(l));
        }

        inline auto resolve_pem_or_abs(SecretSink const& sink, std::string_view hint, std::string_view ext,
                                       std::string_view pem, std::string_view path,
                                       std::string_view field_name, std::string_view tag)
            -> std::expected<std::string, std::string> {
            if (!pem.empty()) return sink.write(hint, pem, ext);
            if (!path.empty()) {
                if (!is_host_absolute_path(path))
                    return std::unexpected(std::string(field_name) + " path must be absolute on " +
                                           std::string(tag) + ": " + std::string(path));
                return std::string(path);
            }
            return std::string{};
        }
    }

    [[nodiscard]] inline auto is_ss2022_method(std::string_view m) noexcept -> bool {
        return m == "2022-blake3-aes-128-gcm" || m == "2022-blake3-aes-256-gcm" ||
               m == "2022-blake3-chacha20-poly1305";
    }

    [[nodiscard]] inline auto leading_slash_opt(std::string_view p) -> std::string {
        if (p.empty()) return {};
        return p.front() == '/' ? std::string(p) : "/" + std::string(p);
    }

    [[nodiscard]] inline auto leading_slash_default(std::string_view p) -> std::string {
        if (p.empty()) return "/";
        return p.front() == '/' ? std::string(p) : "/" + std::string(p);
    }

    struct SnellOptions {
        int version;
        std::string_view secret, user, mode, obfs, host, uri;
        std::optional<bool> reuse;
        bool udp;
    };

    // A v5 server accepts a v4 client. Only formats that allow a server
    // version as a hint reach this step with version 5 (e.g. mihomo).
    [[gnu::cold, gnu::noinline]] inline auto emit_snell(Writer& os, SnellOptions const& p, SecretSink sink,
        std::string_view tag, std::string_view psk_hint, std::string_view user_hint)
        -> std::expected<void, std::string> {
        if (p.secret.empty()) return provider_error("Snell missing PSK on ", tag);
        if (p.version != 4 && p.version != 5 && p.version != 6)
            return provider_error("unsupported Snell version on ", tag);
        auto mode = detail::lower_ascii(p.mode);
        auto obfs = detail::lower_ascii(p.obfs);
        if (p.version == 6) {
            if (!mode.empty() && mode != "default" && mode != "unshaped" && mode != "unsafe-raw")
                return provider_error("unsupported Snell mode on ", tag);
            if ((!obfs.empty() && obfs != "none") || !p.host.empty() || !p.uri.empty())
                return provider_error("Snell v6 does not support obfs on ", tag);
        } else {
            if (!mode.empty() && mode != "default") return provider_error("Snell mode requires v6 on ", tag);
            if (!obfs.empty() && obfs != "none" && obfs != "http" && obfs != "tls")
                return provider_error("unsupported Snell obfs on ", tag);
            if (!p.host.empty() && obfs != "http" && obfs != "tls")
                return provider_error("Snell obfs host requires http or tls on ", tag);
            if (!p.uri.empty() && obfs != "http") return provider_error("Snell obfs URI requires http on ", tag);
        }
        auto key = sink.write(psk_hint, p.secret);
        if (!key) return std::unexpected(std::move(key.error()));
        os << "    version " << (p.version == 6 ? 6 : 4) << '\n';
        os.quoted_line("    psk-file ", *key);
        if (!p.user.empty()) {
            auto user = sink.write(user_hint, p.user);
            if (!user) return std::unexpected(std::move(user.error()));
            os.quoted_line("    user-file ", *user);
        }
        if (p.version == 6) {
            if (!mode.empty()) os.quoted_line("    mode ", mode);
        } else {
            if (!obfs.empty()) os.quoted_line("    obfs-mode ", obfs);
            if (!p.host.empty()) os.quoted_line("    obfs-host ", p.host);
            if (!p.uri.empty()) os.quoted_line("    obfs-uri ", leading_slash_opt(p.uri));
        }
        if (p.reuse) os << "    reuse " << (*p.reuse ? "#true" : "#false") << '\n';
        if (!p.udp) os << "    udp #false\n";
        return {};
    }

    inline auto outbound_alpn(std::string_view protocol, std::span<std::string const> alpn) noexcept
        -> std::span<std::string const> {
        if (protocol == "tuic" || protocol == "hysteria2" || protocol == "hy2" ||
            protocol == "masque" || protocol == "shadowtls") return {};
        return alpn;
    }

    inline auto emit_valid_alpn(Writer& os, std::span<std::string const> alpn) -> void {
        if (alpn.empty()) return;
        std::vector<std::string_view> valid;
        for (auto const& a : alpn) {
            if (!a.empty() && a.size() <= 255 &&
                std::ranges::all_of(a, [](unsigned char c) { return c >= 33 && c <= 126; }) &&
                !std::ranges::contains(valid, std::string_view(a)))
                valid.push_back(a);
        }
        if (valid.empty()) return;
        os << "      alpn";
        for (auto a : valid) os << ' ' << Quoted(a);
        os << '\n';
    }

    inline auto emit_tls_fragment(Writer& os, bool fragment, bool record_fragment) -> void {
        if (!record_fragment) {
            os << "      tls-fragment #true\n";
        } else {
            os << "      tls-fragment {\n";
            if (!fragment) os << "        enabled #false\n";
            os << "        record-fragment #true\n      }\n";
        }
    }

    struct TlsBlockParams {
        std::string_view tag{};
        std::string_view sni{};
        bool omit_empty_sni = false;
        std::string_view ca_pem{};
        std::string_view ca_file{};
        std::string_view fallback_ca{};
        std::span<std::string const> normalized_pins{};
        std::string_view reality_public_key{};
        std::string_view reality_short_id{};
        std::string_view reality_mldsa65_verify{};
        bool reject_reality_with_pins = false;
        std::string_view remote_public_key{};
        std::string_view client_cert_pem{};
        std::string_view client_cert_file{};
        std::string_view client_key_pem{};
        std::string_view client_key_file{};
        std::string_view key_exchange{};
        std::string_view fingerprint{};
        std::span<std::string const> alpn{};
        bool fragment = false;
        bool record_fragment = false;
        bool ech_dns = false;
        std::string_view ech_config_pem{};
        std::string_view ech_config_file{};
        std::string_view ech_query_server_name{};
        bool allow_reality = false;
        bool allow_rpk = false;
        bool allow_mtls = false;
        bool allow_kx = false;
        bool allow_tls12 = false;
        bool allow_ech = false;
        bool allow_fragment = false;
        bool warn_ignored_fragment = false;
        std::string_view ca_hint = "ca";
        std::string_view cert_hint = "client-cert";
        std::string_view key_hint = "client-key";
        std::string_view ech_hint = "ech";
        std::string_view ech_ext = ".ech";
    };

    inline auto emit_tls_block(Writer& os, TlsBlockParams const& p, SecretSink const& sink,
                               std::vector<std::string>* warnings = nullptr)
        -> std::expected<void, std::string> {
        os << "    tls {\n";
        if (!p.omit_empty_sni || !p.sni.empty())
            os.quoted_line("      server-name ", p.sni);
        bool const using_reality = p.allow_reality && !p.reality_public_key.empty();
        bool const using_rpk = !using_reality && p.allow_rpk && !p.remote_public_key.empty();
        if (using_reality) {
            if (p.reject_reality_with_pins && !p.normalized_pins.empty())
                return provider_error("cannot combine Reality with certificate-sha256 on ", p.tag);
            auto pbk = detail::normalize_reality_pbk(p.reality_public_key);
            if (!pbk) return provider_error("invalid Reality public-key on ", p.tag);
            os.quoted_line("      reality {\n        public-key ", *pbk);
            if (!p.reality_short_id.empty()) {
                auto sid = detail::lower_ascii(p.reality_short_id);
                if (sid.size() > 16 || sid.size() % 2 != 0 ||
                    !std::ranges::all_of(sid, [](char c) { return encoding::hex_value(c) >= 0; }))
                    return provider_error("invalid Reality short-id on ", p.tag);
                os.quoted_line("        short-id ", sid);
            }
            if (!p.reality_mldsa65_verify.empty())
                os.quoted_line("        mldsa65-verify ", p.reality_mldsa65_verify);
            os << "      }\n";
        } else if (using_rpk) {
            os << "      verify #true\n";
            os.quoted_line("      remote-public-key ", p.remote_public_key);
        } else {
            os << "      verify #true\n";
            auto ca = detail::resolve_pem_or_abs(sink, p.ca_hint, ".pem", p.ca_pem, p.ca_file, "ca-file", p.tag);
            if (!ca) return std::unexpected(ca.error());
            if (!ca->empty()) os.quoted_line("      ca-file ", *ca);
            else if (!p.fallback_ca.empty()) os.quoted_line("      ca-file ", p.fallback_ca);
            if (!p.normalized_pins.empty()) {
                os << "      certificate-sha256";
                for (auto const& pin : p.normalized_pins) os << ' ' << Quoted(pin);
                os << '\n';
            }
        }
        if (p.allow_mtls) {
            auto cert = detail::resolve_pem_or_abs(
                sink, p.cert_hint, ".pem", p.client_cert_pem, p.client_cert_file, "client-cert-file", p.tag);
            if (!cert) return std::unexpected(cert.error());
            auto key = detail::resolve_pem_or_abs(
                sink, p.key_hint, ".pem", p.client_key_pem, p.client_key_file, "client-key-file", p.tag);
            if (!key) return std::unexpected(key.error());
            if (cert->empty() != key->empty())
                return provider_error("client-cert-file and client-key-file must be set together on ", p.tag);
            if (!cert->empty()) {
                os.quoted_line("      client-cert-file ", *cert);
                os.quoted_line("      client-key-file ", *key);
            }
        }
        if (p.allow_kx && !p.key_exchange.empty()) {
            if (auto kx = detail::normalize_kx(p.key_exchange); !kx.empty())
                os.quoted_line("      key-exchange ", kx);
        }
        bool using_tls12 = false;
        if (!p.fingerprint.empty()) {
            auto norm = utility::normalize_external_tls_fingerprint(p.fingerprint);
            if (!norm.empty() && (p.allow_tls12 || norm != "tls12")) {
                os.quoted_line("      fingerprint ", norm);
                using_tls12 = (norm == "tls12");
            }
        }
        emit_valid_alpn(os, p.alpn);
        if (p.fragment || p.record_fragment) {
            if (!p.allow_fragment) {
                if (p.warn_ignored_fragment && warnings)
                    warnings->push_back("tls.fragment unsupported on outbound " + std::string(p.tag));
            } else {
                emit_tls_fragment(os, p.fragment, p.record_fragment);
            }
        }
        if (p.allow_ech && !using_reality && !using_rpk && !using_tls12 && detail::is_domain_hostname(p.sni)) {
            if (p.ech_dns && p.ech_config_pem.empty() && p.ech_config_file.empty()) {
                os << "      ech-dns #true\n";
                if (auto qsn = detail::trim(p.ech_query_server_name); !qsn.empty()) {
                    if (detail::is_domain_hostname(qsn))
                        os.quoted_line("      ech-query-server-name ", qsn);
                    else if (warnings)
                        warnings->push_back("ignored invalid ech_query_server_name on " + std::string(p.tag));
                }
            } else {
                auto ech = detail::resolve_pem_or_abs(
                    sink, p.ech_hint, p.ech_ext, p.ech_config_pem, p.ech_config_file, "ech-config-file", p.tag);
                if (!ech) return std::unexpected(ech.error());
                if (!ech->empty()) os.quoted_line("      ech-config-file ", *ech);
            }
        }
        os << "    }\n";
        return {};
    }

    struct TransportBlockParams {
        std::string_view type{};
        std::string_view host{};
        std::string_view path{};
        std::string_view service_name{};
        std::string_view authority{};
        std::uint32_t max_early_data = 0;
        std::string_view early_data_header_name{};
        bool validate_early_header = false;
        std::uint32_t grpc_idle_timeout_ms = 0;
        std::uint32_t grpc_ping_timeout_ms = 0;
        bool grpc_permit_without_stream = false;
        std::string_view xhttp_mode{};
        std::string_view xhttp_protocol{};
        std::map<std::string, std::string> const* headers = nullptr;
    };

    [[nodiscard]] inline auto emit_transport_block(Writer& os, TransportBlockParams const& p, bool allow_xhttp,
        std::vector<std::string>* warnings = nullptr, std::string_view tag = {}) -> std::expected<void, std::string> {
        auto kind = detail::lower_ascii(p.type);
        if (kind == "ws") kind = "websocket";
        if (kind == "splithttp") kind = "xhttp";
        if (kind == "websocket" || kind == "httpupgrade") {
            os << "    transport " << Quoted(kind) << " {\n";
            if (!p.host.empty()) os.quoted_line("      host ", p.host);
            if (!p.path.empty()) os.quoted_line("      path ", leading_slash_opt(p.path));
            if (kind == "websocket") {
                if (p.max_early_data > 0)
                    os << "      max-early-data " << std::min<std::uint32_t>(p.max_early_data, 8192u) << '\n';
                if (auto hdr = p.validate_early_header ? detail::trim(p.early_data_header_name) : p.early_data_header_name;
                    !hdr.empty()) {
                    if (!p.validate_early_header || detail::valid_ws_early_header(hdr))
                        os.quoted_line("      early-data-header-name ", hdr);
                    else if (warnings)
                        warnings->push_back("ignored invalid early_data_header_name on " + std::string(tag));
                }
            }
            if (p.headers)
                for (auto const& [k, v] : *p.headers)
                    if (!k.empty()) os << "      header " << Quoted(k) << ' ' << Quoted(v) << '\n';
            os << "    }\n";
        } else if (kind == "grpc") {
            // Older workspace imports kept the URI mode in xhttp_mode, even for gRPC.
            GrpcImport grpc;
            if (auto ok = grpc.accept("mode", p.xhttp_mode); !ok) return ok;
            if (auto ok = grpc.accept("service_name", p.service_name); !ok) return ok;
            if (auto ok = grpc.accept("path", p.path); !ok) return ok;
            os << "    transport \"grpc\" {\n";
            if (!grpc.service_name.empty()) os.quoted_line("      service-name ", grpc.service_name);
            auto auth = !p.authority.empty() ? p.authority : p.host;
            if (!auth.empty()) os.quoted_line("      authority ", auth);
            if (p.grpc_idle_timeout_ms > 0)
                os << "      idle-timeout-ms " << std::min<std::uint32_t>(p.grpc_idle_timeout_ms, 3600000u) << '\n';
            if (p.grpc_ping_timeout_ms > 0)
                os << "      ping-timeout-ms " << std::min<std::uint32_t>(p.grpc_ping_timeout_ms, 3600000u) << '\n';
            if (p.grpc_permit_without_stream) os << "      permit-without-stream #true\n";
            os << "    }\n";
        } else if (kind == "xhttp" && allow_xhttp) {
            os << "    transport \"xhttp\" {\n";
            if (!p.host.empty()) os.quoted_line("      host ", p.host);
            if (!p.path.empty()) os.quoted_line("      path ", leading_slash_opt(p.path));
            auto xm = detail::lower_ascii(p.xhttp_mode);
            if (xm == "auto" || xm == "stream-one" || xm == "packet-up" || xm == "stream-up")
                os.quoted_line("      mode ", xm);
            auto xp = detail::lower_ascii(p.xhttp_protocol);
            if (xp == "h1" || xp == "h2" || xp == "h3")
                os.quoted_line("      protocol ", xp);
            if (p.headers)
                for (auto const& [k, v] : *p.headers) {
                    auto lk = detail::lower_ascii(k);
                    if (!lk.empty() && lk != "content-type")
                        os << "      header " << Quoted(lk) << ' ' << Quoted(v) << '\n';
                }
            os << "    }\n";
        }
        return {};
    }

    struct MultiplexBlockParams {
        bool enabled = false;
        std::string_view protocol{};
        std::uint32_t max_connections = 0;
        std::uint32_t min_streams = 0;
        std::uint32_t max_streams = 0;
        bool padding = false;
        bool only_tcp = false;
    };

    inline auto emit_multiplex_block(Writer& os, MultiplexBlockParams const& p, std::string_view tag)
        -> std::expected<void, std::string> {
        if (!p.enabled) return {};
        auto mp = detail::lower_ascii(p.protocol);
        std::string_view proto;
        if (mp.empty() || mp == "smux" || mp == "smux-v2") proto = "smux-v2";
        else if (mp == "h2mux") proto = "h2mux";
        else return std::unexpected("unsupported multiplex protocol '" + mp + "' on " + std::string(tag));
        os.quoted_line("    multiplex {\n      enabled #true\n      protocol ", proto);
        if (p.max_connections >= 1)
            os << "      max-connections " << p.max_connections << '\n';
        if (p.min_streams >= 1)
            os << "      min-streams " << p.min_streams << '\n';
        if (p.max_streams >= 1)
            os << "      max-streams " << p.max_streams << '\n';
        if (p.padding) os << "      padding #true\n";
        if (p.only_tcp) os << "      only-tcp #true\n";
        os << "    }\n";
        return {};
    }

    inline auto emit_openvpn_keepalive(Writer& os, std::uint16_t interval, std::uint32_t timeout,
                                       std::string_view tag) -> std::expected<void, std::string> {
        if (interval > 3600 || timeout > 86400)
            return provider_error("invalid OpenVPN keepalive interval or timeout on ", tag);
        // Workspace uses zero for omitted settings. A standalone ping-restart
        // needs the default ping interval to express the timeout in KDL.
        if (!interval && !timeout) return {};
        os << "    keepalive " << (interval ? interval : 10u);
        if (timeout) os << ' ' << timeout;
        os << '\n';
        return {};
    }

    // Omission selects the module default. An invalid custom URL must never
    // redirect the supplied authentication key to that default.
    inline auto emit_mesh_control_url(Writer& os, std::string_view url, std::string_view tag)
        -> std::expected<std::string_view, std::string> {
        if (url.empty()) return std::string_view{};
        bool http = url.starts_with("http://");
        if (!http && detail::lower_ascii(url.substr(0, 8)) != "https://")
            return provider_error("invalid control-url on ", tag);
        auto authority = url.substr(http ? 7 : 8);
        authority = authority.substr(0, authority.find('/'));
        if (authority.empty() || authority.contains('@') || url.find_first_of("?#") != url.npos)
            return provider_error("invalid control-url on ", tag);
        os.quoted_line("    control-url ", url);
        if (auto hp = platform::split_host_port(authority)) return hp->host;
        return authority;
    }

    inline auto emit_netbird_options(Writer& out,std::string_view tag,std::string_view control,
                                     std::string_view state,std::string_view hostname,std::string_view exit,
                                     std::string_view relay,std::uint16_t port)
        -> std::expected<std::string_view,std::string> {
        if (!control.empty() && (!control.starts_with("https://") ||
            (control.substr(8).ends_with('/') ? control.substr(8,control.size()-9) : control.substr(8)).contains('/')))
            return provider_error("invalid NetBird management URL on ",tag);
        if (!state.empty() && !is_host_absolute_path(state))
            return provider_error("NetBird state-dir must be absolute on ",tag);
        auto host=emit_mesh_control_url(out,control,tag);
        if (!host) return std::unexpected(host.error());
        if (!state.empty()) out.quoted_line("    state-dir ",state);
        if (!hostname.empty()) out.quoted_line("    hostname ",hostname);
        if (!exit.empty()) out.quoted_line("    exit-node ",exit);
        if (!relay.empty()) out << "    channel-detour \"relay\" outbound=" << Quoted(relay) << '\n';
        if (port) out << "    listen-port " << port << '\n';
        return host;
    }

    struct L3CommonParams {
        bool system = false;
        std::string_view interface_name{};
        std::uint16_t mtu = 0;
        std::uint16_t min_mtu = 0;
        std::uint16_t max_mtu = 0;
        bool on_demand = false;
        bool allow_on_demand = false;
        std::uint32_t idle_timeout_s = 0;
    };

    inline auto emit_l3_common_block(Writer& os, L3CommonParams const& p, std::string_view tag)
        -> std::expected<void, std::string> {
        if (p.system) os << "    system #true\n";
        if (!p.interface_name.empty())
            os.quoted_line("    interface-name ", p.interface_name);
        if (p.mtu >= p.min_mtu && p.mtu <= p.max_mtu) os << "    mtu " << p.mtu << '\n';
        if (p.idle_timeout_s && (p.idle_timeout_s < 10 || p.idle_timeout_s > 86400))
            return provider_error("l3_idle_timeout_s must be in 10..86400 on ", tag);
        if (p.on_demand && p.allow_on_demand) {
            os << "    on-demand #true\n";
            if (p.idle_timeout_s) os << "    idle-timeout-s " << p.idle_timeout_s << '\n';
        }
        return {};
    }
}
