export module config.tls_types;
import std;
import config.kdl_common;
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
    struct TlsAuthOptions {
        std::string library;
        kdl::OptionBlock options;
        auto operator==(TlsAuthOptions const&) const -> bool = default;
    };
    struct TcpProxyTls {
        std::string server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> certificate_sha256;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        QuicEchOptions ech{};
        OutboundTlsFragment tls_fragment{};
        std::vector<std::string> alpn;
        std::shared_ptr<TlsAuthOptions const> authentication;
        std::optional<std::uint16_t> record_size_limit;
        auto operator==(this TcpProxyTls const& left, TcpProxyTls const& right) noexcept -> bool {
            return left.server_name == right.server_name && left.ca_file == right.ca_file &&
                left.certificate_sha256 == right.certificate_sha256 && left.key_exchange == right.key_exchange &&
                left.fingerprint == right.fingerprint && left.ech == right.ech &&
                left.tls_fragment == right.tls_fragment && left.alpn == right.alpn &&
                left.record_size_limit == right.record_size_limit &&
                (left.authentication == right.authentication || (left.authentication && right.authentication && *left.authentication == *right.authentication));
        }
    };
}
