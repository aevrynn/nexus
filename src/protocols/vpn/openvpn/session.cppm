export module openvpn.session;
import std;
export import openvpn.types;
export import openvpn.wire;
import crypto;
import crypto.aead_context;

export namespace openvpn {
    inline constexpr std::uint32_t kPacketIdWrapTrigger = 0xff000000u;
    inline constexpr std::size_t kDataV1Overhead = 21u; // 1-byte opcode + 4-byte packet_id + 16-byte AEAD tag
    inline constexpr std::size_t kDataV2Overhead = 24u; // 8-byte header + 16-byte AEAD tag

    struct RenegotiationPolicy {
        std::uint64_t interval_ms = 3600ull * 1000ull; // 0 disables time-based renegotiation
        std::uint64_t max_bytes = 0;                   // 0 disables byte-based renegotiation
        std::uint64_t max_packets = 0;                 // 0 disables packet-based renegotiation
        std::uint64_t transition_window_ms = 3600ull * 1000ull; // lame-duck grace window
        auto operator==(RenegotiationPolicy const&) const -> bool = default;
    };

    class DataChannel {
        struct KeySlot {
            Cipher cipher{Cipher::aes_256_gcm};
            std::uint8_t key_id{0};
            std::array<std::uint8_t, 8> tx_iv{};
            std::array<std::uint8_t, 8> rx_iv{};
            crypto::AeadContext tx_aead{};
            crypto::AeadContext rx_aead{};
            ReplayWindow rx_replay{};
            std::uint32_t tx_packet_id{0};
            std::uint64_t activated_ms{0};
            std::uint64_t expires_ms{0};
            std::uint64_t tx_bytes{0};
            std::uint64_t rx_bytes{0};
            std::uint64_t tx_packets{0};
            std::uint64_t rx_packets{0};
            bool valid{false};

            ~KeySlot() { clear(); }
            auto clear() noexcept -> void;
            [[nodiscard]] auto init(Cipher c, KeyMaterial const& keys, std::uint8_t kid, std::uint64_t now_ms) -> bool;
        };

        std::array<KeySlot, 2> slots_{};
        std::size_t active_idx_{0};
        std::optional<std::size_t> secondary_idx_;
        bool secondary_is_staged_{false};
        std::uint32_t peer_id_{0};
        bool use_data_v2_{true};
        RenegotiationPolicy policy_{};
        bool ready_{false};

        [[nodiscard]] auto active_slot() noexcept -> KeySlot& { return slots_[active_idx_]; }
        [[nodiscard]] auto active_slot() const noexcept -> KeySlot const& { return slots_[active_idx_]; }

    public:
        DataChannel() = default;
        ~DataChannel() = default;
        DataChannel(DataChannel const&) = delete;
        auto operator=(DataChannel const&) -> DataChannel& = delete;

        [[nodiscard]] auto init(Cipher cipher, KeyMaterial const& keys,
                                std::uint32_t peer_id, std::uint8_t key_id = 0,
                                std::uint64_t now_ms = 0) -> std::expected<void, std::string>;
        [[nodiscard]] auto init_v1(Cipher cipher, KeyMaterial const& keys,
                                   std::uint8_t key_id = 0,
                                   std::uint64_t now_ms = 0) -> std::expected<void, std::string>;

        auto set_renegotiation_policy(RenegotiationPolicy policy) noexcept -> void { policy_ = policy; }
        [[nodiscard]] auto renegotiation_policy() const noexcept -> RenegotiationPolicy const& { return policy_; }

        // Install a newly negotiated key as active TX/RX while keeping the previous active key
        // in the grace (lame-duck) slot for RX decryption during the transition window.
        [[nodiscard]] auto rotate_key(Cipher cipher, KeyMaterial const& keys,
                                      std::uint8_t new_key_id, std::uint64_t now_ms,
                                      std::optional<std::uint64_t> transition_window_ms = std::nullopt)
            -> std::expected<void, std::string>;

        // Stage a newly negotiated key for RX decryption before switching TX encryption to it.
        [[nodiscard]] auto stage_key(Cipher cipher, KeyMaterial const& keys,
                                     std::uint8_t new_key_id, std::uint64_t now_ms)
            -> std::expected<void, std::string>;

        // Promote a previously staged key to active TX/RX and move the prior active key to grace.
        [[nodiscard]] auto promote_staged_key(std::uint64_t now_ms,
                                              std::optional<std::uint64_t> transition_window_ms = std::nullopt)
            -> std::expected<void, std::string>;

        auto abort_staged_key() noexcept -> void;
        auto expire_grace(std::uint64_t now_ms) noexcept -> void;

        [[nodiscard]] auto seal_data_v2_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> plaintext)
            -> std::expected<std::size_t, std::string>;
        [[nodiscard]] auto open_data_v2_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> frame,
                                           std::uint64_t now_ms = 0)
            -> std::expected<std::size_t, std::string>;

        [[nodiscard]] auto seal_data_v2(std::span<std::uint8_t const> plaintext)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto open_data_v2(std::span<std::uint8_t const> frame, std::uint64_t now_ms = 0)
            -> std::expected<std::vector<std::uint8_t>, std::string>;

        [[nodiscard]] auto seal_data_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> plaintext)
            -> std::expected<std::size_t, std::string>;
        [[nodiscard]] auto open_data_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> frame,
                                        std::uint64_t now_ms = 0)
            -> std::expected<std::size_t, std::string>;
        [[nodiscard]] auto seal_data(std::span<std::uint8_t const> plaintext)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto open_data(std::span<std::uint8_t const> frame, std::uint64_t now_ms = 0)
            -> std::expected<std::vector<std::uint8_t>, std::string>;

        [[nodiscard]] auto use_data_v2() const noexcept -> bool { return use_data_v2_; }
        [[nodiscard]] auto overhead() const noexcept -> std::size_t { return use_data_v2_ ? kDataV2Overhead : kDataV1Overhead; }

        [[nodiscard]] auto needs_renegotiation(std::uint64_t now_ms) const noexcept -> bool;
        [[nodiscard]] auto ready() const noexcept -> bool { return ready_; }
        [[nodiscard]] auto active_key_id() const noexcept -> std::uint8_t { return active_slot().key_id; }
        [[nodiscard]] auto grace_key_id() const noexcept -> std::optional<std::uint8_t>;
        [[nodiscard]] auto staged_key_id() const noexcept -> std::optional<std::uint8_t>;
        [[nodiscard]] auto active_cipher() const noexcept -> Cipher { return active_slot().cipher; }
        [[nodiscard]] auto peer_id() const noexcept -> std::uint32_t { return peer_id_; }
        [[nodiscard]] auto active_tx_packets() const noexcept -> std::uint64_t { return active_slot().tx_packets; }
    };
}
