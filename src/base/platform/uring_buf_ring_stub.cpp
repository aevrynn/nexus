module;
#include <cerrno>

module platform.uring_buf_ring;
import std;

namespace platform {
    auto UringMultishotLoop::reset() noexcept -> void {
        buf_ring_ = nullptr;
        ring_init_ = false;
        entries_ = 0;
        buf_size_ = 0;
        bgid_ = 0;
        ring_mask_ = 0;
        slab_.clear();
        leased_.clear();
        stats_ = {};
    }
    UringMultishotLoop::UringMultishotLoop(UringMultishotLoop&&) noexcept = default;
    auto UringMultishotLoop::operator=(UringMultishotLoop&&) noexcept -> UringMultishotLoop& = default;
    UringMultishotLoop::~UringMultishotLoop() = default;
    auto UringMultishotLoop::create(UringBufRingConfig) -> std::expected<UringMultishotLoop, int> {
        return std::unexpected(EOPNOTSUPP);
    }
    auto UringMultishotLoop::arm_read_multishot(int, std::uint64_t) noexcept -> std::expected<void, int> {
        return std::unexpected(EOPNOTSUPP);
    }
    auto UringMultishotLoop::submit() noexcept -> std::expected<void, int> { return std::unexpected(EOPNOTSUPP); }
    auto UringMultishotLoop::cancel_fd(int) noexcept -> std::expected<void, int> { return {}; }
    auto UringMultishotLoop::poll_events(std::span<MultishotEvent>, std::uint32_t, std::uint32_t) noexcept
        -> std::expected<std::size_t, int> { return std::unexpected(EOPNOTSUPP); }
    auto UringMultishotLoop::buffer_view(std::uint16_t, std::size_t) const noexcept -> std::span<std::uint8_t const> {
        return {};
    }
    auto UringMultishotLoop::recycle(std::uint16_t) noexcept -> bool { return false; }
    auto UringMultishotLoop::ring_fd() const noexcept -> int { return -1; }
    auto UringMultishotLoop::ring_entries() const noexcept -> std::uint32_t { return 0; }
    auto UringMultishotLoop::buffer_size() const noexcept -> std::uint32_t { return 0; }
    auto UringMultishotLoop::leased_count() const noexcept -> std::uint32_t { return 0; }
    auto UringMultishotLoop::stats() const noexcept -> UringMultishotStats { return {}; }
}
