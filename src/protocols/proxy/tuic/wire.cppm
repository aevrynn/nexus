export module tuic.wire;
import std;
export import functional;
import crypto;
import tls.schedule;

export namespace tuic {
    inline constexpr std::uint8_t version = 5;
    inline constexpr std::size_t max_address_size = 1 + 1 + 255 + 2; // domain type, length, name, port
    inline constexpr std::size_t max_connect_size = 2 + max_address_size;
    inline constexpr std::size_t authenticate_size = 50;
    inline constexpr std::size_t dissociate_size = 4;
    inline constexpr std::size_t heartbeat_size = 2;
    inline constexpr std::size_t max_defrag_entries = 64;
    inline constexpr std::size_t max_defrag_packet_bytes = 65535;
    inline constexpr std::size_t max_defrag_fragments = 64;
    inline constexpr std::uint64_t defrag_entry_ttl_ns = 5'000'000'000ULL;

    enum class Command : std::uint8_t {
        authenticate = 0,
        connect = 1,
        packet = 2,
        dissociate = 3,
        heartbeat = 4,
    };

    enum class AddressType : std::uint8_t {
        domain = 0x00,
        ipv4 = 0x01,
        ipv6 = 0x02,
        none = 0xff,
    };

    struct TargetAddress {
        AddressType type = AddressType::none;
        std::string domain;
        std::array<std::uint8_t, 16> address{};
        std::uint16_t port = 0;
        auto operator==(TargetAddress const&) const -> bool = default;
    };

    enum class WireError { incomplete, invalid, unsupported_version, unsupported_command, too_large, duplicate, conflict };

    struct Authenticate {
        std::array<std::uint8_t, 16> uuid{};
        std::array<std::uint8_t, 32> token{};
        auto operator==(Authenticate const&) const -> bool = default;
    };

    struct PacketHeader {
        std::uint16_t assoc_id = 0;
        std::uint16_t packet_id = 0;
        std::uint8_t frag_total = 1;
        std::uint8_t frag_id = 0;
        std::uint16_t payload_size = 0;
        TargetAddress destination;
    };

    struct PacketView {
        PacketHeader header;
        std::span<std::uint8_t const> payload;
    };

    [[nodiscard]] auto parse_uuid(std::string_view text) noexcept -> std::optional<std::array<std::uint8_t, 16>>;
    [[nodiscard]] auto encoded_address_size(TargetAddress const& addr) noexcept -> std::optional<std::size_t>;
    [[nodiscard]] auto encode_address(TargetAddress const& addr, std::vector<std::uint8_t>& out) -> bool;
    [[nodiscard]] auto decode_address(std::span<std::uint8_t const> input)
        -> std::expected<std::pair<TargetAddress, std::size_t>, WireError>;

    // Compute TUIC v5 32-byte auth token using RFC 8446 TLS exporter:
    // ExportKeyingMaterial(label = uuid_bytes, context = password_bytes, length = 32).
    [[nodiscard]] auto derive_auth_token(
        crypto::Hash hash,
        std::span<std::uint8_t const> exporter_master,
        std::span<std::uint8_t const, 16> uuid,
        std::string_view password) -> std::expected<std::array<std::uint8_t, 32>, crypto::Error>;

    [[nodiscard]] auto encode_authenticate(Authenticate const& msg) -> std::array<std::uint8_t, authenticate_size>;
    [[nodiscard]] auto decode_authenticate(std::span<std::uint8_t const> input)
        -> std::expected<Authenticate, WireError>;

    [[nodiscard]] auto encode_connect(TargetAddress const& target) -> std::expected<std::vector<std::uint8_t>, WireError>;
    [[nodiscard]] auto encode_connect(TargetAddress const& target, std::span<std::uint8_t> out) noexcept
        -> std::expected<std::span<std::uint8_t const>, WireError>;
    [[nodiscard]] auto decode_connect(std::span<std::uint8_t const> input)
        -> std::expected<std::pair<TargetAddress, std::size_t>, WireError>;

    [[nodiscard]] auto encode_dissociate(std::uint16_t assoc_id) noexcept -> std::array<std::uint8_t, dissociate_size>;
    [[nodiscard]] auto decode_dissociate(std::span<std::uint8_t const> input) noexcept
        -> std::expected<std::uint16_t, WireError>;

    [[nodiscard]] auto encode_heartbeat() noexcept -> std::array<std::uint8_t, heartbeat_size>;
    [[nodiscard]] auto decode_heartbeat(std::span<std::uint8_t const> input) noexcept
        -> std::expected<void, WireError>;

    [[nodiscard]] auto encode_packet(
        std::uint16_t assoc_id,
        std::uint16_t packet_id,
        std::uint8_t frag_total,
        std::uint8_t frag_id,
        TargetAddress const& destination,
        std::span<std::uint8_t const> payload) -> std::expected<std::vector<std::uint8_t>, WireError>;

    [[nodiscard]] auto decode_packet(std::span<std::uint8_t const> input)
        -> std::expected<PacketView, WireError>;

    // Both spans are borrowed for one synchronous callback. Encode directly
    // into the final datagram slot or a stable unidirectional stream prefix.
    struct UdpFragment {
        std::span<std::uint8_t const> header, payload;
        std::uint8_t count, index;
        auto size() const noexcept -> std::size_t { return header.size() + payload.size(); }
        auto write(std::span<std::uint8_t> out) const noexcept -> bool {
            if (out.size() != size()) return false;
            std::ranges::copy(header, out.begin());
            std::ranges::copy(payload, out.begin() + header.size());
            return true;
        }
        auto assign(std::vector<std::uint8_t>& out) const -> void {
            out.reserve(size());
            out.assign(header.begin(), header.end());
            out.insert(out.end(), payload.begin(), payload.end());
        }
    };

    [[nodiscard]] auto for_each_udp_fragment(
        std::uint16_t assoc_id,
        std::uint16_t packet_id,
        TargetAddress const& destination,
        std::span<std::uint8_t const> payload,
        std::size_t max_packet_size,
        functional::function_ref<bool(UdpFragment const&)> emit) -> std::expected<bool, WireError>;

    [[nodiscard]] auto fragment_udp_packet(
        std::uint16_t assoc_id,
        std::uint16_t packet_id,
        TargetAddress const& destination,
        std::span<std::uint8_t const> payload,
        std::size_t max_packet_size) -> std::expected<std::vector<std::vector<std::uint8_t>>, WireError>;

    // Bounded UDP fragment reassembler keyed by (assoc_id, packet_id).
    class UdpDefragmenter {
        struct Entry {
            std::uint16_t assoc_id = 0;
            std::uint16_t packet_id = 0;
            std::uint64_t stamp = 0;
            std::uint64_t expires_ns = 0;
            std::uint8_t frag_total = 0;
            std::uint8_t received_count = 0;
            std::uint64_t received_mask = 0;
            TargetAddress destination;
            std::vector<std::vector<std::uint8_t>> fragments;
            std::size_t total_bytes = 0;
        };
        // Only the occupied prefix is searched. Fragment buffers never escape
        // this table, so removing an entry can move the last one into its slot.
        std::array<std::optional<Entry>, max_defrag_entries> slots_{};
        std::size_t size_ = 0;
        std::uint64_t clock_ = 0, next_expiry_ns_ = 0;
        auto note_expiry(std::uint64_t deadline) noexcept -> void {
            if (deadline && (!next_expiry_ns_ || deadline < next_expiry_ns_)) next_expiry_ns_ = deadline;
        }
        auto erase_at(std::size_t index) noexcept -> void;
        auto prune(std::uint64_t now_ns, std::optional<std::uint16_t> assoc_id) noexcept -> void;
    public:
        struct Completed {
            std::uint16_t assoc_id = 0;
            std::uint16_t packet_id = 0;
            TargetAddress destination;
            std::vector<std::uint8_t> payload;
        };
        [[nodiscard]] auto feed(PacketView const& packet, std::uint64_t now_ns = 0) -> std::expected<std::optional<Completed>, WireError>;
        [[nodiscard]] auto active_entries() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto next_expiry_ns() const noexcept -> std::uint64_t { return next_expiry_ns_; }
        auto expire(std::uint64_t now_ns) noexcept -> void {
            if (next_expiry_ns_ && now_ns >= next_expiry_ns_) prune(now_ns, {});
        }
        auto clear_association(std::uint16_t assoc_id) noexcept -> void {
            if (size_) prune(0, assoc_id);
        }
        auto clear() noexcept -> void {
            while (size_) slots_[--size_].reset();
            next_expiry_ns_ = 0;
        }
    };
}
