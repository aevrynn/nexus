export module openvpn.wire;
import std;
import crypto;
export import openvpn.types;

export namespace openvpn {
    struct KeyMaterial {
        std::array<std::uint8_t, 32> tx_key{};
        std::array<std::uint8_t, 32> rx_key{};
        std::array<std::uint8_t, 8> tx_iv{};
        std::array<std::uint8_t, 8> rx_iv{};
        KeyMaterial() noexcept = default;
        KeyMaterial(KeyMaterial const& other) noexcept {
            std::ranges::copy(other.tx_key, tx_key.begin());
            std::ranges::copy(other.rx_key, rx_key.begin());
            std::ranges::copy(other.tx_iv, tx_iv.begin());
            std::ranges::copy(other.rx_iv, rx_iv.begin());
        }
        KeyMaterial(KeyMaterial&& other) noexcept : KeyMaterial(static_cast<KeyMaterial const&>(other)) {
            crypto::cleanse(other.tx_key); crypto::cleanse(other.rx_key);
            crypto::cleanse(other.tx_iv); crypto::cleanse(other.rx_iv);
        }
        auto operator=(KeyMaterial const& other) noexcept -> KeyMaterial& {
            if (this != &other) {
                std::ranges::copy(other.tx_key, tx_key.begin());
                std::ranges::copy(other.rx_key, rx_key.begin());
                std::ranges::copy(other.tx_iv, tx_iv.begin());
                std::ranges::copy(other.rx_iv, rx_iv.begin());
            }
            return *this;
        }
        auto operator=(KeyMaterial&& other) noexcept -> KeyMaterial& {
            if (this != &other) {
                *this = static_cast<KeyMaterial const&>(other);
                crypto::cleanse(other.tx_key); crypto::cleanse(other.rx_key);
                crypto::cleanse(other.tx_iv); crypto::cleanse(other.rx_iv);
            }
            return *this;
        }
        ~KeyMaterial() {
            crypto::cleanse(tx_key);
            crypto::cleanse(rx_key);
            crypto::cleanse(tx_iv);
            crypto::cleanse(rx_iv);
        }
    };

    class ReplayWindow {
        std::uint32_t highest_{0};
        std::uint64_t bitmap_{0};
        bool initialized_{false};
    public:
        [[nodiscard]] auto check_and_accept(std::uint32_t packet_id) noexcept -> bool;
        auto reset() noexcept -> void { highest_ = 0; bitmap_ = 0; initialized_ = false; }
    };

    [[nodiscard]] auto encode_control_packet(ControlPacket const& pkt) -> std::expected<std::vector<std::uint8_t>, std::string>;
    [[nodiscard]] auto decode_control_packet(std::span<std::uint8_t const> wire) -> std::expected<ControlPacket, std::string>;
    [[nodiscard]] auto encode_tcp_frame(std::span<std::uint8_t const> packet) -> std::expected<std::vector<std::uint8_t>, std::string>;
    [[nodiscard]] auto decode_tcp_frame(std::span<std::uint8_t const> stream)
        -> std::expected<std::optional<std::pair<std::vector<std::uint8_t>, std::size_t>>, std::string>;
    [[nodiscard]] auto encode_key_method2_client(KeyMethod2Client const& km) -> std::expected<std::vector<std::uint8_t>, std::string>;
    [[nodiscard]] auto decode_key_method2_client(std::span<std::uint8_t const> wire) -> std::expected<KeyMethod2Client, std::string>;
    [[nodiscard]] auto encode_key_method2_server(KeyMethod2Server const& km) -> std::expected<std::vector<std::uint8_t>, std::string>;
    [[nodiscard]] auto decode_key_method2_server(std::span<std::uint8_t const> wire, std::size_t* consumed = nullptr) -> std::expected<KeyMethod2Server, std::string>;
    [[nodiscard]] auto derive_key_method2_keys(
        std::span<std::uint8_t const, 48> pre_master,
        std::span<std::uint8_t const, 32> client_random1, std::span<std::uint8_t const, 32> server_random1,
        std::span<std::uint8_t const, 32> client_random2, std::span<std::uint8_t const, 32> server_random2,
        std::uint64_t client_session_id, std::uint64_t server_session_id,
        bool server_role = false) -> std::expected<KeyMaterial, std::string>;

    // Cipher IV_CIPHERS negotiation, and peer_info / options builders.
    [[nodiscard]] auto format_iv_ciphers(std::span<Cipher const> ciphers = {}) -> std::string;
    [[nodiscard]] auto parse_peer_info_ciphers(std::string_view peer_info) -> std::pair<std::vector<Cipher>, bool>;
    [[nodiscard]] auto negotiate_cipher(std::span<Cipher const> local_ciphers,
                                        std::string_view peer_info,
                                        std::string_view peer_options = {}) -> std::expected<Cipher, std::string>;
    [[nodiscard]] auto validate_pushed_cipher(std::span<Cipher const> allowed_ciphers, Cipher pushed) noexcept -> bool;
    [[nodiscard]] auto build_client_peer_info(std::span<Cipher const> ciphers = {},
                                              std::uint16_t mtu = 0,
                                              bool request_push = true) -> std::string;
    [[nodiscard]] auto build_server_peer_info(std::span<Cipher const> ciphers = {}) -> std::string;
    [[nodiscard]] auto build_options_string(Transport transport, Cipher cipher,
                                            std::uint16_t tun_mtu, bool server_role,
                                            bool tls_auth_enabled = false) -> std::string;

    // PUSH_REPLY, PullFilter, auth-token, and control directive helpers.
    [[nodiscard]] auto apply_pull_filters(std::span<PullFilter const> filters,
                                          std::string_view option_line) noexcept -> PullFilterAction;
    [[nodiscard]] auto parse_push_reply(std::string_view text) -> std::expected<PushConfig, std::string>;
    [[nodiscard]] auto parse_push_reply(std::string_view text,
                                        std::span<PullFilter const> filters) -> std::expected<PushConfig, std::string>;
    [[nodiscard]] auto encode_push_reply(PushConfig const& cfg) -> std::string;
    [[nodiscard]] auto classify_control_message(std::string_view msg) noexcept -> ControlMessageKind;
    [[nodiscard]] auto parse_auth_failed(std::string_view msg) -> std::expected<AuthFailedInfo, std::string>;
    [[nodiscard]] auto encode_auth_failed(std::string_view reason = {}) -> std::string;
    [[nodiscard]] auto parse_auth_pending(std::string_view msg) -> std::expected<AuthPendingInfo, std::string>;
    [[nodiscard]] auto encode_auth_pending(std::optional<std::uint32_t> timeout_s = std::nullopt) -> std::string;
    [[nodiscard]] auto decode_auth_token_user(std::string_view encoded_b64) -> std::optional<std::string>;
    [[nodiscard]] auto resolve_auth_token_credentials(PushConfig const& pushed,
                                                      std::string_view fallback_username = {})
        -> std::optional<std::pair<std::string, std::string>>;
    [[nodiscard]] auto encode_control_message(std::string_view msg) -> std::vector<std::uint8_t>;
}
