// Extra inbound/outbound/TLS configuration types for config module.
export module config.extra_types;
import std;
import platform.socket_options;
import rules;
export import config.service_types;
export import utility.tls_fingerprint;

export namespace config {
    struct PluginSpec {
        std::string library, options, protocol;
        bool structured_options = false;
        static constexpr auto valid_builtin(std::string_view id) noexcept -> bool {
            if (id.empty() || id.size() > 255) return false;
            for (unsigned char c : id)
                if (c <= 32 || c == 127 || c == '/' || c == '\\' || c == ':') return false;
            return true;
        }
        static constexpr auto is_field(std::string_view name) noexcept -> bool {
            return name == "library" || name == "protocol" || name == "options";
        }
        auto operator==(PluginSpec const&) const -> bool = default;
    };

    struct CertificateConfig {
        std::string ca_file;
        bool system_store = false;
    };

    struct NtpConfig {
        std::string host;
        std::uint16_t port = 123;
        std::uint32_t interval_ms = 1800000;
        std::uint32_t timeout_ms = 5000;
    };

    struct PortRange {
        std::uint16_t first = 0, last = 0;
        auto operator==(PortRange const&) const -> bool = default;
    };

    enum class TlsKeyExchange { x25519, x25519_mlkem768, x25519_mlkem768_only };
    struct QuicEchOptions {
        std::string config_file;
        bool dns = false;
        std::string query_server_name;
        auto operator==(QuicEchOptions const&) const -> bool = default;
    };
    struct OutboundTlsFragment {
        bool enabled = false;
        bool record_fragment = false;
        std::uint16_t min_bytes = 10;
        std::uint16_t max_bytes = 100;
        std::uint32_t fallback_delay_ms = 500;
        auto operator==(OutboundTlsFragment const&) const -> bool = default;
    };
    using TlsFingerprint = utility::TlsFingerprintId;
    [[nodiscard]] inline auto parse_tls_fingerprint(std::string_view value) noexcept -> std::optional<TlsFingerprint> {
        return utility::parse_tls_fingerprint_id(value);
    }
    [[nodiscard]] inline auto tls_fingerprint_name(TlsFingerprint value) noexcept -> std::string_view {
        return utility::tls_fingerprint_id_name(value);
    }
    [[nodiscard]] inline constexpr auto fingerprint_defaults_pq(TlsFingerprint fp) noexcept -> bool {
        switch (fp) {
        case TlsFingerprint::chrome: case TlsFingerprint::edge: case TlsFingerprint::firefox:
        case TlsFingerprint::safari: case TlsFingerprint::ios: case TlsFingerprint::android:
        case TlsFingerprint::random: return true;
        default: return false;
        }
    }

    enum class NaiveProtocol : std::uint8_t { h2, h3, both };
    enum class HttpProxyVersion : std::uint8_t { h1, auto_h2, h2, h3 };

    struct NaiveUser {
        std::string name, username, password_file;
    };

    struct NaiveOutbound {
        std::uint32_t connection_rotation_ms = 0;
        std::size_t stream_window = 0, connection_window = 0;
        NaiveProtocol protocol = NaiveProtocol::h2;
        std::string host;
        std::uint16_t port = 443;
        std::string username, password_file;
        std::string server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> certificate_sha256;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        bool padding = true;
        std::vector<std::pair<std::string, std::string>> extra_headers;
        std::size_t max_sessions = 0; // 0 = unbounded
        std::uint32_t connect_timeout_ms = 10000, handshake_timeout_ms = 10000, idle_timeout_ms = 60000;
        std::size_t native_bytes = 8 * 1024 * 1024;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        std::optional<bool> tcp_fast_open;
        QuicEchOptions ech;
        OutboundTlsFragment tls_fragment{};
        std::vector<std::string> alpn;
    };
    struct NamedNaiveOutbound { std::string name; NaiveOutbound config; };

    struct SshOutbound {
        std::string host;
        std::uint16_t port = 22;
        std::string user;
        std::optional<std::string> password_file, private_key_file, private_key_passphrase_file;
        std::vector<std::array<std::uint8_t, 32>> host_key_sha256;
        std::string cipher, client_version;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        std::uint32_t connect_timeout_ms = 10000, keepalive_interval_ms = 30000;
        std::size_t max_sessions = 0; // 0 = unbounded (aligned with sing-box)
        platform::TcpSocketOptions tcp_options;
        std::optional<bool> tcp_fast_open;
    };
    struct NamedSshOutbound { std::string name; SshOutbound config; };

    enum class MultiplexProtocol : std::uint8_t { smux_v2, h2mux };
    struct MultiplexConfig {
        bool enabled = false;
        MultiplexProtocol protocol = MultiplexProtocol::smux_v2;
        std::uint32_t max_connections = 4;
        std::uint32_t min_streams = 4;
        std::uint32_t max_streams = 0; // 0 = unbounded per carrier (aligned with sing-box)
        bool padding = false;
        bool only_tcp = false;
        auto operator==(MultiplexConfig const&) const -> bool = default;
    };
    struct InboundMultiplexConfig {
        bool enabled = false;
        bool padding = false;
        std::uint32_t max_streams = 0; // 0 = unbounded (aligned with sing-box)
        auto operator==(InboundMultiplexConfig const&) const -> bool = default;
    };

    enum class SnellObfsMode : std::uint8_t { none, http, tls };
    enum class SnellV6Mode : std::uint8_t { default_shaped, unshaped, unsafe_raw };
    struct SnellInboundUser {
        std::string name, user_file;
        auto operator==(SnellInboundUser const&) const -> bool = default;
    };

    struct OrderedTcpActionExtra {
        std::optional<rules::DnsRuleStrategy> resolve_strategy{};
        std::optional<std::string> resolve_server_name{};
        std::optional<std::size_t> resolve_server{};
        std::optional<bool> resolve_disable_cache{};
        std::optional<std::uint32_t> resolve_rewrite_ttl{};
        std::optional<rules::SubnetPrefix> resolve_client_subnet{};
        std::uint32_t sniff_protocols = 0;
        bool sniff_override_destination = false;
        std::uint32_t sniff_timeout_ms = 0;
        bool udp_disable_domain_unmapping = false;
    };
}
