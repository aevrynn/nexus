export module tcp.receive;
import std;

export namespace tcp {
    enum class ReceiveError { invalid_capacity };
    enum class FinResult { accepted, duplicate, outside, conflict };
    struct SackBlock {
        std::uint32_t left = 0, right = 0;
        [[nodiscard]] auto empty() const noexcept -> bool { return left == right; }
        [[nodiscard]] auto contains(SackBlock part) const noexcept -> bool {
            auto const size = right - left, offset = part.left - left;
            return offset < size && part.right - part.left <= size - offset;
        }
    };
    struct ReceiveResult {
        std::size_t accepted = 0, duplicate = 0, outside = 0;
        SackBlock duplicate_block; // Only for the ACK triggered by this segment.
    };
    inline constexpr std::size_t max_sack_option_bytes = 4 + 3 * 8;
    // Offsets into the receive ring. No allocation on the packet path.
    class ReceiveBuffer {
        std::vector<std::uint8_t> data_;
        std::array<SackBlock, 32> ooo_{};
        std::uint32_t ooo_len_ = 0, recent_ = 0;
        std::uint32_t base_ = 0, history_ = 0;
        std::size_t head_ = 0, ready_ = 0;
        std::optional<std::uint32_t> fin_;
        ReceiveBuffer(std::uint32_t initial, std::size_t capacity);
        [[nodiscard]] auto received_range() const noexcept -> SackBlock;
        auto write_ring(std::size_t offset, std::span<std::uint8_t const> bytes) noexcept -> void;
    public:
        [[nodiscard]] static auto create(std::uint32_t initial, std::size_t capacity)
            -> std::expected<ReceiveBuffer, ReceiveError>;
        [[nodiscard]] auto insert(std::uint32_t sequence, std::span<std::uint8_t const> data) -> ReceiveResult;
        [[nodiscard]] auto insert_fin(std::uint32_t sequence) noexcept -> FinResult;
        [[nodiscard]] auto read(std::span<std::uint8_t> output) noexcept -> std::size_t;
        [[nodiscard]] auto capacity() const noexcept -> std::size_t { return data_.size(); }
        [[nodiscard]] auto grow_if_empty(std::size_t capacity) -> bool;
        auto release_storage() noexcept -> void { std::vector<std::uint8_t>{}.swap(data_); }
        [[nodiscard]] auto next() const noexcept -> std::uint32_t;
        [[nodiscard]] auto ready() const noexcept -> std::size_t { return ready_; }
        [[nodiscard]] auto finished() const noexcept -> bool;
        [[nodiscard]] auto window() const noexcept -> std::size_t { return finished() ? 0 : data_.size() - ready_; }
        [[nodiscard]] auto has_gaps() const noexcept -> bool { return ooo_len_ != 0; }
        [[nodiscard]] auto sack_options(std::span<std::uint8_t> storage, SackBlock duplicate = {}) const noexcept
            -> std::span<std::uint8_t const>;
        // The first block covers the segment that triggered the ACK (RFC 2018 section 4).
        [[nodiscard]] auto sack_blocks() const noexcept -> std::pair<std::array<SackBlock, 3>, std::size_t>;
    };
}
