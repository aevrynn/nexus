export module openvpn.ovpn_parser;
import std;

// This is an offline .ovpn import model. It has no dependency on the
// runtime module or on a loaded protocol descriptor.
export namespace openvpn {
    enum class Cipher : std::uint8_t { aes_256_gcm, aes_128_gcm, chacha20_poly1305 };
    enum class Transport : std::uint8_t { udp, tcp };
    enum class KeyDirection : std::int8_t { bidirectional = -1, client_0, client_1 };
    enum class PullFilterAction : std::uint8_t { accept, ignore, reject };

    struct PullFilter {
        PullFilterAction action = PullFilterAction::accept;
        std::string prefix;
        auto operator==(PullFilter const&) const -> bool = default;
    };

    enum class OvpnTlsWrapMode : std::uint8_t {
        none,
        tls_auth,
        tls_crypt,
        tls_crypt_v2,
    };

    struct OvpnRemote {
        std::string host;
        std::uint16_t port = 1194;
        std::optional<Transport> transport;
        std::string proto_raw;
        auto operator==(OvpnRemote const&) const -> bool = default;
    };

    struct OvpnConfig {
        bool client_mode = false;
        std::vector<OvpnRemote> remotes;
        bool remote_random = false;
        Transport proto = Transport::udp;
        std::string proto_raw = "udp";
        std::string dev = "tun";
        std::optional<Cipher> cipher;
        std::vector<Cipher> data_ciphers;
        std::string auth;
        std::optional<KeyDirection> key_direction;
        bool auth_user_pass = false;
        bool auth_nocache = false;
        std::string auth_user_pass_file;
        std::string inline_username;
        std::string inline_password;
        std::uint16_t tun_mtu = 1500;
        std::optional<std::uint16_t> mssfix;
        bool mssfix_fixed = false;
        std::optional<std::uint16_t> ping_s;
        std::optional<std::uint32_t> ping_restart_s;
        std::optional<std::uint32_t> reneg_sec;
        std::optional<std::uint64_t> reneg_bytes;
        std::optional<std::uint64_t> reneg_pkts;
        std::optional<std::uint16_t> explicit_exit_notify;
        bool route_nopull = false;
        std::vector<PullFilter> pull_filters;
        OvpnTlsWrapMode tls_wrap_mode = OvpnTlsWrapMode::none;
        std::string tls_wrap_file;
        std::string ca_file;
        std::string cert_file;
        std::string key_file;
        std::string inline_ca;
        std::string inline_cert;
        std::string inline_key;
        std::string inline_tls_auth;
        std::string inline_tls_crypt;
        std::string inline_tls_crypt_v2;
        std::string verify_x509_name;
        std::string verify_x509_type;
        std::vector<std::string> peer_fingerprints;
        std::vector<std::string> warnings;

        OvpnConfig() = default;
        ~OvpnConfig();
        OvpnConfig(OvpnConfig const&) = default;
        auto operator=(OvpnConfig const&) -> OvpnConfig& = default;
        OvpnConfig(OvpnConfig&& other) noexcept;
        auto operator=(OvpnConfig&& other) noexcept -> OvpnConfig&;

        [[nodiscard]] auto effective_data_ciphers() const -> std::vector<Cipher>;
    };

    [[nodiscard]] auto parse_ovpn(std::string_view text) -> std::expected<OvpnConfig, std::string>;
}
