export module config.tls_types;
import std;
export import utility.tls_fingerprint;

export namespace config {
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
    struct TcpProxyTls {
        std::string server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> certificate_sha256;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        QuicEchOptions ech{};
        OutboundTlsFragment tls_fragment{};
        std::vector<std::string> alpn;
        auto operator==(TcpProxyTls const&) const -> bool = default;
    };
}
