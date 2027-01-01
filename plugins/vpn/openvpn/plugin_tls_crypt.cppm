module;
#include <nexus/protocol_keyed.h>
export module plugin.openvpn.tls_crypt;
import std;
export import plugin.openvpn.types;

namespace ovpn::tls_crypt_detail {
    [[nodiscard]] auto aes256_ctr_xor(Services const& api, std::span<std::uint8_t const, 32> key,
                                      std::span<std::uint8_t const, 16> iv,
                                      std::span<std::uint8_t const> input,
                                      std::span<std::uint8_t> output) noexcept -> bool;

    [[nodiscard]] auto hmac_compute(Services const& api, bool use_sha1, std::span<std::uint8_t const> key,
                                    std::span<std::uint8_t const> part1,
                                    std::span<std::uint8_t const> part2) -> std::expected<Bytes, std::string>;
}

export namespace ovpn {
    inline constexpr std::size_t kTlsCryptV2ClientKeySize = 256;
    inline constexpr std::size_t kTlsCryptV2ServerKeySize = 128;
    inline constexpr std::size_t kTlsCryptV2MaxWkcSize = 1024;
    inline constexpr std::size_t kTlsCryptV2MinWkcSize = 32 + kTlsCryptV2ClientKeySize + 2;

    // 64-bit sliding anti-replay window for OpenVPN tls-auth / tls-crypt control packets.
    class ControlReplayWindow {
        static constexpr std::uint32_t kTimeBacktrackSeconds = 15;
        std::uint32_t epoch_time_ = 0;
        std::uint32_t max_time_ = 0;
        std::uint32_t max_id_ = 0;
        std::uint64_t bitmap_ = 0;
        bool initialized_ = false;
    public:
        [[nodiscard]] auto check_and_record(std::uint32_t packet_id, std::uint32_t timestamp) noexcept -> bool;
        auto reset() noexcept -> void { epoch_time_ = 0; max_time_ = 0; max_id_ = 0; bitmap_ = 0; initialized_ = false; }
    };

    // OpenVPN --tls-auth (v1) static-key HMAC packet authenticator for control packets.
    // Supports HMAC-SHA256 (default) and legacy HMAC-SHA1 with key-direction 0 / 1 / bidirectional.
    class TlsAuthCodec {
        Services const* api_;
        std::array<std::uint8_t, 64> tx_key_{};
        std::array<std::uint8_t, 64> rx_key_{};
        bool use_sha1_ = false;
        std::uint32_t tx_packet_id_ = 0;
        ControlReplayWindow replay_;
        bool active_ = false;
    public:
        explicit TlsAuthCodec(Services const& api) noexcept : api_(&api) {}
        ~TlsAuthCodec();
        TlsAuthCodec(TlsAuthCodec const&) = delete;
        auto operator=(TlsAuthCodec const&) -> TlsAuthCodec& = delete;
        TlsAuthCodec(TlsAuthCodec&& other) noexcept;
        auto operator=(TlsAuthCodec&& other) noexcept -> TlsAuthCodec&;

        [[nodiscard]] auto init(std::span<std::uint8_t const, 256> static_key,
                                KeyDirection direction, bool use_sha1 = false) noexcept -> bool;

        [[nodiscard]] auto active() const noexcept -> bool { return active_; }
        [[nodiscard]] auto tag_size() const noexcept -> std::size_t { return use_sha1_ ? 20u : 32u; }

        // Wrap a plain encoded control packet [opcode_kid:1][sid:8][rest...] with HMAC + pkt_id + timestamp.
        [[nodiscard]] auto wrap(std::span<std::uint8_t const> plain_control,
                                std::uint32_t timestamp) -> std::expected<std::vector<std::uint8_t>, std::string>;

        // Verify HMAC + replay window and strip [hmac][pkt_id][timestamp], returning plain control packet.
        [[nodiscard]] auto unwrap(std::span<std::uint8_t const> wire_packet)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
    };

    // OpenVPN --tls-crypt static-key AES-256-CTR + HMAC-SHA256 authenticated
    // control-channel encryption codec (server uses slot 0 tx / slot 1 rx; client inverse).
    class TlsCryptCodec {
        Services const* api_;
        std::array<std::uint8_t, 32> tx_cipher_key_{};
        std::array<std::uint8_t, 32> tx_hmac_key_{};
        std::array<std::uint8_t, 32> rx_cipher_key_{};
        std::array<std::uint8_t, 32> rx_hmac_key_{};
        std::uint32_t tx_packet_id_ = 0;
        ControlReplayWindow replay_;
        bool active_ = false;
    public:
        explicit TlsCryptCodec(Services const& api) noexcept : api_(&api) {}
        ~TlsCryptCodec();
        TlsCryptCodec(TlsCryptCodec const&) = delete;
        auto operator=(TlsCryptCodec const&) -> TlsCryptCodec& = delete;
        TlsCryptCodec(TlsCryptCodec&& other) noexcept;
        auto operator=(TlsCryptCodec&& other) noexcept -> TlsCryptCodec&;

        [[nodiscard]] auto init(std::span<std::uint8_t const, 256> static_key,
                                bool server_role) noexcept -> bool;

        [[nodiscard]] auto active() const noexcept -> bool { return active_; }

        // Wrap [opcode_kid:1][sid:8][body...] into [header:17][hmac_sha256:32][aes256_ctr(body)].
        [[nodiscard]] auto wrap(std::span<std::uint8_t const> plain_control,
                                std::uint32_t timestamp) -> std::expected<std::vector<std::uint8_t>, std::string>;

        // Decrypt AES-256-CTR body, verify HMAC-SHA256 in constant time, check replay window.
        [[nodiscard]] auto unwrap(std::span<std::uint8_t const> wire_packet)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
    };

    struct TlsCryptV2ClientKey {
        std::array<std::uint8_t, kTlsCryptV2ClientKeySize> client_key{};
        std::vector<std::uint8_t> wrapped_key;
        TlsCryptV2ClientKey() = default;
        ~TlsCryptV2ClientKey();
        TlsCryptV2ClientKey(TlsCryptV2ClientKey const&) = default;
        auto operator=(TlsCryptV2ClientKey const&) -> TlsCryptV2ClientKey& = default;
        TlsCryptV2ClientKey(TlsCryptV2ClientKey&& other) noexcept;
        auto operator=(TlsCryptV2ClientKey&& other) noexcept -> TlsCryptV2ClientKey&;
    };

    struct TlsCryptV2ServerKey {
        std::array<std::uint8_t, kTlsCryptV2ServerKeySize> key{};
        TlsCryptV2ServerKey() = default;
        ~TlsCryptV2ServerKey();
        TlsCryptV2ServerKey(TlsCryptV2ServerKey const&) = default;
        auto operator=(TlsCryptV2ServerKey const&) -> TlsCryptV2ServerKey& = default;
        TlsCryptV2ServerKey(TlsCryptV2ServerKey&& other) noexcept;
        auto operator=(TlsCryptV2ServerKey&& other) noexcept -> TlsCryptV2ServerKey&;
    };

    struct UnwrappedTlsCryptV2Key {
        std::array<std::uint8_t, kTlsCryptV2ClientKeySize> client_key{};
        std::vector<std::uint8_t> metadata;
        UnwrappedTlsCryptV2Key() = default;
        ~UnwrappedTlsCryptV2Key();
        UnwrappedTlsCryptV2Key(UnwrappedTlsCryptV2Key const&) = default;
        auto operator=(UnwrappedTlsCryptV2Key const&) -> UnwrappedTlsCryptV2Key& = default;
        UnwrappedTlsCryptV2Key(UnwrappedTlsCryptV2Key&& other) noexcept;
        auto operator=(UnwrappedTlsCryptV2Key&& other) noexcept -> UnwrappedTlsCryptV2Key&;
    };

    [[nodiscard]] auto parse_tls_crypt_v2_client_key(std::string_view pem)
        -> std::expected<TlsCryptV2ClientKey, std::string>;
    [[nodiscard]] auto parse_tls_crypt_v2_server_key(std::string_view pem)
        -> std::expected<TlsCryptV2ServerKey, std::string>;
    [[nodiscard]] auto format_tls_crypt_v2_client_key_pem(TlsCryptV2ClientKey const& key) -> std::string;
    [[nodiscard]] auto format_tls_crypt_v2_server_key_pem(TlsCryptV2ServerKey const& key) -> std::string;

    [[nodiscard]] auto wrap_tls_crypt_v2_client_key(Services const& api,
        std::span<std::uint8_t const, kTlsCryptV2ServerKeySize> server_key,
        std::span<std::uint8_t const, kTlsCryptV2ClientKeySize> client_key,
        std::span<std::uint8_t const> metadata = {}) -> std::expected<std::vector<std::uint8_t>, std::string>;

    [[nodiscard]] auto unwrap_tls_crypt_v2_client_key(Services const& api,
        std::span<std::uint8_t const, kTlsCryptV2ServerKeySize> server_key,
        std::span<std::uint8_t const> wrapped_key) -> std::expected<UnwrappedTlsCryptV2Key, std::string>;

    // OpenVPN --tls-crypt-v2 client codec: wraps CONTROL_HARD_RESET_CLIENT_V3 / CONTROL_WKC_V1
    // with appended WKc trailer and protects all control packets using the per-client tls-crypt key.
    class TlsCryptV2ClientCodec {
        Services const* api_;
        TlsCryptCodec inner_;
        std::vector<std::uint8_t> wrapped_key_;
        bool active_ = false;
    public:
        explicit TlsCryptV2ClientCodec(Services const& api) noexcept : api_(&api), inner_(api) {}
        ~TlsCryptV2ClientCodec();
        TlsCryptV2ClientCodec(TlsCryptV2ClientCodec const&) = delete;
        auto operator=(TlsCryptV2ClientCodec const&) -> TlsCryptV2ClientCodec& = delete;
        TlsCryptV2ClientCodec(TlsCryptV2ClientCodec&& other) noexcept;
        auto operator=(TlsCryptV2ClientCodec&& other) noexcept -> TlsCryptV2ClientCodec&;

        [[nodiscard]] auto init(TlsCryptV2ClientKey const& key) -> bool;
        [[nodiscard]] auto init_from_pem(std::string_view pem) -> std::expected<void, std::string>;
        [[nodiscard]] auto active() const noexcept -> bool { return active_; }
        [[nodiscard]] auto wrapped_key() const noexcept -> std::span<std::uint8_t const> { return wrapped_key_; }

        [[nodiscard]] auto wrap(std::span<std::uint8_t const> plain_control,
                                std::uint32_t timestamp) -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto unwrap(std::span<std::uint8_t const> wire_packet)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
    };

    // OpenVPN --tls-crypt-v2 server codec: unwraps WKc from initial CONTROL_HARD_RESET_CLIENT_V3
    // (or CONTROL_WKC_V1) using the server key, validates the packet body before establishing
    // the derived per-client tls-crypt key, and protects subsequent bidirectional control traffic.
    class TlsCryptV2ServerCodec {
        Services const* api_;
        std::array<std::uint8_t, kTlsCryptV2ServerKeySize> server_key_{};
        TlsCryptCodec inner_;
        std::vector<std::uint8_t> client_metadata_;
        bool server_key_loaded_ = false;
    public:
        explicit TlsCryptV2ServerCodec(Services const& api) noexcept : api_(&api), inner_(api) {}
        ~TlsCryptV2ServerCodec();
        TlsCryptV2ServerCodec(TlsCryptV2ServerCodec const&) = delete;
        auto operator=(TlsCryptV2ServerCodec const&) -> TlsCryptV2ServerCodec& = delete;
        TlsCryptV2ServerCodec(TlsCryptV2ServerCodec&& other) noexcept;
        auto operator=(TlsCryptV2ServerCodec&& other) noexcept -> TlsCryptV2ServerCodec&;

        [[nodiscard]] auto init(std::span<std::uint8_t const, kTlsCryptV2ServerKeySize> server_key) noexcept -> bool;
        [[nodiscard]] auto init(TlsCryptV2ServerKey const& server_key) noexcept -> bool { return init(server_key.key); }
        [[nodiscard]] auto init_from_pem(std::string_view pem) -> std::expected<void, std::string>;

        [[nodiscard]] auto active() const noexcept -> bool { return server_key_loaded_; }
        [[nodiscard]] auto client_key_established() const noexcept -> bool { return inner_.active(); }
        [[nodiscard]] auto client_metadata() const noexcept -> std::span<std::uint8_t const> { return client_metadata_; }

        [[nodiscard]] auto wrap(std::span<std::uint8_t const> plain_control,
                                std::uint32_t timestamp) -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto unwrap(std::span<std::uint8_t const> wire_packet)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
    };
}
