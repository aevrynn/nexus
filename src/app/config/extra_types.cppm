// Extra inbound/outbound/TLS configuration types for config module.
export module config.extra_types;
import std;
import platform.socket_options;
import rules;
export import config.service_types;
export import config.tls_types;

export namespace config {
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

    enum class HttpProxyVersion : std::uint8_t { h1, auto_h2, h2, h3 };


    enum class MultiplexProtocol : std::uint8_t { smux_v2, h2mux };
    struct MultiplexConfig {
        bool enabled = false;
        MultiplexProtocol protocol = MultiplexProtocol::smux_v2;
        std::uint8_t wire_version = 2;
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
