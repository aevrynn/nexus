module;
#include <nexus/protocol_keyed.h>
export module plugin.openvpn.session;
import std;
export import plugin.openvpn.types;
export import plugin.openvpn.wire;

export namespace ovpn {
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
        enum class Secondary { empty, staged, grace };
        struct Usage {
            std::uint64_t tx_bytes{}, rx_bytes{}, tx_packets{}, rx_packets{};
            std::uint32_t tx_id{};
        };
        struct KeyState {
            std::uint64_t activated{}, expires{};
            std::uint8_t active{};
            Secondary secondary{};
            std::array<std::uint8_t, 2> ids{};
        };
        Services const& api_;
        using Key = std::unique_ptr<nx_aead, void(*)(nx_aead*)>;
        struct KeySlot {
            Cipher cipher{Cipher::aes_256_gcm};
            std::array<std::uint8_t, 8> tx_iv{};
            std::array<std::uint8_t, 8> rx_iv{};
            Key tx_aead{nullptr, nullptr};
            Key rx_aead{nullptr, nullptr};
            ReplayWindow rx_replay{};
            Usage usage{};

            ~KeySlot() { clear(); }
            auto clear() noexcept -> void;
            [[nodiscard]] auto init(Services const& api, Cipher c, KeyMaterial const& keys) -> bool;
        };

        std::array<KeySlot, 2> slots_{};
        KeyState keys_{};
        std::uint32_t peer_id_{0};
        bool use_data_v2_{true};
        RenegotiationPolicy policy_{};
        bool ready_{false};

        [[nodiscard]] auto active_slot(this auto& self) noexcept -> decltype(auto) { return self.slots_[self.keys_.active]; }

    public:
        explicit DataChannel(Services const& api) noexcept : api_(api) {}
        ~DataChannel() = default;
        DataChannel(DataChannel const&) = delete;
        auto operator=(DataChannel const&) -> DataChannel& = delete;

        [[nodiscard]] auto init(Cipher cipher, KeyMaterial const& keys,
                                std::optional<std::uint32_t> peer_id, std::uint64_t now) -> bool;
        auto set_renegotiation_policy(RenegotiationPolicy policy) noexcept -> void { policy_ = policy; }

        // Accept RX on a new key before switching TX. Keep the previous key
        // for delayed packets only after a successful promotion.
        [[nodiscard]] auto stage_key(Cipher cipher, KeyMaterial const& keys, std::uint8_t new_key_id) -> bool;
        [[nodiscard]] auto promote_staged_key(std::uint64_t now_ms) -> bool;
        auto abort_staged_key() noexcept -> void;
        auto expire_grace(std::uint64_t now_ms) noexcept -> void;
        [[nodiscard]] auto grace_deadline(this DataChannel const& self) noexcept -> std::uint64_t {
            return self.keys_.secondary == Secondary::grace ? self.keys_.expires : std::numeric_limits<std::uint64_t>::max();
        }

        [[nodiscard]] auto seal_data_to(std::span<std::uint8_t> out, Packet plaintext) -> std::optional<std::size_t>;
        [[nodiscard]] auto open_data_to(std::span<std::uint8_t> out, Packet frame, std::uint64_t now_ms)
            -> std::optional<std::size_t>;

        [[nodiscard]] auto overhead() const noexcept -> std::size_t { return use_data_v2_ ? kDataV2Overhead : kDataV1Overhead; }

        [[nodiscard]] auto needs_renegotiation(std::uint64_t now_ms) const noexcept -> bool;
        [[nodiscard]] auto ready() const noexcept -> bool { return ready_; }
        [[nodiscard]] auto active_key_id() const noexcept -> std::uint8_t { return keys_.ids[keys_.active]; }
        [[nodiscard]] auto staged_key_id() const noexcept -> std::optional<std::uint8_t>;
        [[nodiscard]] auto active_cipher() const noexcept -> Cipher { return active_slot().cipher; }
        [[nodiscard]] auto peer_id() const noexcept -> std::uint32_t { return peer_id_; }
    };
}
