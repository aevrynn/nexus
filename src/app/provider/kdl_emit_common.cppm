// Shared KDL block emitters (TLS, Transport, Multiplex, L3 common) used by both
// direct provider subscription emission and Workspace v2 composition.
export module provider.kdl_emit_common;
import std;
import encoding.base64;
import encoding.hex;
import platform.ip_address;
import provider.kdl_escape;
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

    inline auto emit_valid_alpn(std::ostringstream& os, std::span<std::string const> alpn) -> void {
        if (alpn.empty()) return;
        std::vector<std::string_view> valid;
        for (auto const& a : alpn) {
            if (!a.empty() && a.size() <= 255 && valid.size() < 16 &&
                std::ranges::all_of(a, [](unsigned char c) { return c >= 33 && c <= 126; }) &&
                !std::ranges::contains(valid, std::string_view(a)))
                valid.push_back(a);
        }
        if (valid.empty()) return;
        os << "      alpn";
        for (auto a : valid) os << ' ' << kdl_quote_v2(a);
        os << '\n';
    }

    inline auto emit_tls_fragment(std::ostringstream& os, bool fragment, bool record_fragment) -> void {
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

    inline auto emit_tls_block(std::ostringstream& os, TlsBlockParams const& p, SecretSink const& sink,
                               std::vector<std::string>* warnings = nullptr)
        -> std::expected<void, std::string> {
        os << "    tls {\n";
        if (!p.omit_empty_sni || !p.sni.empty())
            os << "      server-name " << kdl_quote_v2(p.sni) << '\n';
        bool const using_reality = p.allow_reality && !p.reality_public_key.empty();
        bool const using_rpk = !using_reality && p.allow_rpk && !p.remote_public_key.empty();
        if (using_reality) {
            if (p.reject_reality_with_pins && !p.normalized_pins.empty())
                return std::unexpected("cannot combine Reality with certificate-sha256 on " + std::string(p.tag));
            auto pbk = detail::normalize_reality_pbk(p.reality_public_key);
            if (!pbk) return std::unexpected("invalid Reality public-key on " + std::string(p.tag));
            os << "      reality {\n        public-key " << kdl_quote_v2(*pbk) << '\n';
            if (!p.reality_short_id.empty()) {
                auto sid = detail::lower_ascii(p.reality_short_id);
                if (sid.size() > 16 || sid.size() % 2 != 0 ||
                    !std::ranges::all_of(sid, [](char c) { return encoding::hex_value(c) >= 0; }))
                    return std::unexpected("invalid Reality short-id on " + std::string(p.tag));
                os << "        short-id " << kdl_quote_v2(sid) << '\n';
            }
            if (!p.reality_mldsa65_verify.empty())
                os << "        mldsa65-verify " << kdl_quote_v2(p.reality_mldsa65_verify) << '\n';
            os << "      }\n";
        } else if (using_rpk) {
            os << "      verify #true\n";
            os << "      remote-public-key " << kdl_quote_v2(p.remote_public_key) << '\n';
        } else {
            os << "      verify #true\n";
            auto ca = detail::resolve_pem_or_abs(sink, p.ca_hint, ".pem", p.ca_pem, p.ca_file, "ca-file", p.tag);
            if (!ca) return std::unexpected(ca.error());
            if (!ca->empty()) os << "      ca-file " << kdl_quote_v2(*ca) << '\n';
            else if (!p.fallback_ca.empty()) os << "      ca-file " << kdl_quote_v2(p.fallback_ca) << '\n';
            if (!p.normalized_pins.empty()) {
                os << "      certificate-sha256";
                for (auto const& pin : p.normalized_pins) os << ' ' << kdl_quote_v2(pin);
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
                return std::unexpected("client-cert-file and client-key-file must be set together on " + std::string(p.tag));
            if (!cert->empty()) {
                os << "      client-cert-file " << kdl_quote_v2(*cert) << '\n';
                os << "      client-key-file " << kdl_quote_v2(*key) << '\n';
            }
        }
        if (p.allow_kx && !p.key_exchange.empty()) {
            if (auto kx = detail::normalize_kx(p.key_exchange); !kx.empty())
                os << "      key-exchange " << kdl_quote_v2(kx) << '\n';
        }
        bool using_tls12 = false;
        if (!p.fingerprint.empty()) {
            auto norm = utility::normalize_external_tls_fingerprint(p.fingerprint);
            if (!norm.empty() && (p.allow_tls12 || norm != "tls12")) {
                os << "      fingerprint " << kdl_quote_v2(norm) << '\n';
                using_tls12 = (norm == "tls12");
            }
        }
        emit_valid_alpn(os, p.alpn);
        if (p.fragment || p.record_fragment) {
            if (!p.allow_fragment) {
                if (p.warn_ignored_fragment && warnings)
                    warnings->push_back("tls.fragment ignored on non-TCP outbound " + std::string(p.tag));
            } else {
                emit_tls_fragment(os, p.fragment, p.record_fragment);
            }
        }
        if (p.allow_ech && !using_reality && !using_rpk && !using_tls12 && detail::is_domain_hostname(p.sni)) {
            if (p.ech_dns && p.ech_config_pem.empty() && p.ech_config_file.empty()) {
                os << "      ech-dns #true\n";
                if (auto qsn = detail::trim(p.ech_query_server_name); !qsn.empty()) {
                    if (detail::is_domain_hostname(qsn))
                        os << "      ech-query-server-name " << kdl_quote_v2(qsn) << '\n';
                    else if (warnings)
                        warnings->push_back("ignored invalid ech_query_server_name on " + std::string(p.tag));
                }
            } else {
                auto ech = detail::resolve_pem_or_abs(
                    sink, p.ech_hint, p.ech_ext, p.ech_config_pem, p.ech_config_file, "ech-config-file", p.tag);
                if (!ech) return std::unexpected(ech.error());
                if (!ech->empty()) os << "      ech-config-file " << kdl_quote_v2(*ech) << '\n';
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

    inline auto emit_transport_block(std::ostringstream& os, TransportBlockParams const& p, bool allow_xhttp,
                                     std::vector<std::string>* warnings = nullptr, std::string_view tag = {}) -> void {
        auto kind = detail::lower_ascii(p.type);
        if (kind == "ws") kind = "websocket";
        if (kind == "splithttp") kind = "xhttp";
        if (kind == "websocket" || kind == "httpupgrade") {
            os << "    transport " << kdl_quote_v2(kind) << " {\n";
            if (!p.host.empty()) os << "      host " << kdl_quote_v2(p.host) << '\n';
            if (!p.path.empty()) os << "      path " << kdl_quote_v2(leading_slash_opt(p.path)) << '\n';
            if (kind == "websocket") {
                if (p.max_early_data > 0)
                    os << "      max-early-data " << std::min<std::uint32_t>(p.max_early_data, 8192u) << '\n';
                if (auto hdr = p.validate_early_header ? detail::trim(p.early_data_header_name) : p.early_data_header_name;
                    !hdr.empty()) {
                    if (!p.validate_early_header || detail::valid_ws_early_header(hdr))
                        os << "      early-data-header-name " << kdl_quote_v2(hdr) << '\n';
                    else if (warnings)
                        warnings->push_back("ignored invalid early_data_header_name on " + std::string(tag));
                }
            }
            if (p.headers)
                for (auto const& [k, v] : *p.headers)
                    if (!k.empty()) os << "      header " << kdl_quote_v2(k) << ' ' << kdl_quote_v2(v) << '\n';
            os << "    }\n";
        } else if (kind == "grpc") {
            os << "    transport \"grpc\" {\n";
            auto sn = std::string(!p.service_name.empty() ? p.service_name : p.path);
            if (!sn.empty() && sn.front() == '/') sn.erase(sn.begin());
            if (!sn.empty()) os << "      service-name " << kdl_quote_v2(sn) << '\n';
            auto auth = !p.authority.empty() ? p.authority : p.host;
            if (!auth.empty()) os << "      authority " << kdl_quote_v2(auth) << '\n';
            if (p.grpc_idle_timeout_ms > 0)
                os << "      idle-timeout-ms " << std::min<std::uint32_t>(p.grpc_idle_timeout_ms, 3600000u) << '\n';
            if (p.grpc_ping_timeout_ms > 0)
                os << "      ping-timeout-ms " << std::min<std::uint32_t>(p.grpc_ping_timeout_ms, 3600000u) << '\n';
            if (p.grpc_permit_without_stream) os << "      permit-without-stream #true\n";
            os << "    }\n";
        } else if (kind == "xhttp" && allow_xhttp) {
            os << "    transport \"xhttp\" {\n";
            if (!p.host.empty()) os << "      host " << kdl_quote_v2(p.host) << '\n';
            if (!p.path.empty()) os << "      path " << kdl_quote_v2(leading_slash_opt(p.path)) << '\n';
            auto xm = detail::lower_ascii(p.xhttp_mode);
            if (xm == "auto" || xm == "stream-one" || xm == "packet-up" || xm == "stream-up")
                os << "      mode " << kdl_quote_v2(xm) << '\n';
            auto xp = detail::lower_ascii(p.xhttp_protocol);
            if (xp == "h1" || xp == "h2" || xp == "h3")
                os << "      protocol " << kdl_quote_v2(xp) << '\n';
            if (p.headers)
                for (auto const& [k, v] : *p.headers) {
                    auto lk = detail::lower_ascii(k);
                    if (!lk.empty() && lk != "content-type")
                        os << "      header " << kdl_quote_v2(lk) << ' ' << kdl_quote_v2(v) << '\n';
                }
            os << "    }\n";
        }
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

    inline auto emit_multiplex_block(std::ostringstream& os, MultiplexBlockParams const& p, std::string_view tag)
        -> std::expected<void, std::string> {
        if (!p.enabled) return {};
        auto mp = detail::lower_ascii(p.protocol);
        std::string_view proto;
        if (mp.empty() || mp == "smux" || mp == "smux-v2") proto = "smux-v2";
        else if (mp == "h2mux") proto = "h2mux";
        else return std::unexpected("unsupported multiplex protocol '" + mp + "' on " + std::string(tag));
        os << "    multiplex {\n      enabled #true\n      protocol " << kdl_quote_v2(proto) << '\n';
        if (p.max_connections >= 1 && p.max_connections <= 4096)
            os << "      max-connections " << p.max_connections << '\n';
        if (p.min_streams >= 1 && p.min_streams <= 65535)
            os << "      min-streams " << p.min_streams << '\n';
        if (p.max_streams >= 1 && p.max_streams <= 65535)
            os << "      max-streams " << p.max_streams << '\n';
        if (p.padding) os << "      padding #true\n";
        if (p.only_tcp) os << "      only-tcp #true\n";
        os << "    }\n";
        return {};
    }

    struct L3CommonParams {
        bool system = false;
        std::string_view interface_name{};
        std::uint16_t mtu = 0;
        std::uint16_t min_mtu = 0;
        std::uint16_t max_mtu = 0;
        bool on_demand = false;
        bool allow_on_demand = false;
        std::string_view udp_mapping{};
        std::uint32_t idle_timeout_s = 0;
    };

    inline auto emit_l3_common_block(std::ostringstream& os, L3CommonParams const& p, std::string_view tag)
        -> std::expected<void, std::string> {
        if (p.system) os << "    system #true\n";
        if (!p.interface_name.empty())
            os << "    interface-name " << kdl_quote_v2(p.interface_name) << '\n';
        if (p.mtu >= p.min_mtu && p.mtu <= p.max_mtu) os << "    mtu " << p.mtu << '\n';
        if (p.on_demand && p.allow_on_demand) os << "    on-demand #true\n";
        if (!p.udp_mapping.empty()) {
            auto um = detail::lower_ascii(detail::trim(p.udp_mapping));
            if (um != "endpoint-independent" && um != "address-dependent" && um != "address-port-dependent")
                return std::unexpected("invalid l3_udp_mapping '" + std::string(p.udp_mapping) + "' on " + std::string(tag));
            os << "    udp-mapping " << kdl_quote_v2(um) << '\n';
        }
        if (p.idle_timeout_s > 0) {
            if (p.idle_timeout_s < 10 || p.idle_timeout_s > 86400)
                return std::unexpected("l3_idle_timeout_s must be in 10..86400 on " + std::string(tag));
            os << "    idle-timeout-s " << p.idle_timeout_s << '\n';
        }
        return {};
    }
}
