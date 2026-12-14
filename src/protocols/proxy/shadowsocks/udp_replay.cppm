export module shadowsocks.udp_replay;
import std;

export namespace shadowsocks {
    enum class UdpReplayResult { fresh, duplicate, too_old };

    // One owner serializes access. Each instance belongs to exactly one peer
    // session ID and direction. Packet IDs never wrap within a session.
    class UdpReplayWindow {
        static constexpr std::size_t width_=8192;
        std::bitset<width_> seen_;
        std::uint64_t highest_=0;
        bool initialized_=false;
    public:
        static constexpr std::size_t width=width_;
        UdpReplayWindow() = default;
        UdpReplayWindow(UdpReplayWindow const&) = delete;
        auto operator=(UdpReplayWindow const&) -> UdpReplayWindow& = delete;
        UdpReplayWindow(UdpReplayWindow&&) = delete;
        auto operator=(UdpReplayWindow&&) -> UdpReplayWindow& = delete;

        // Speculative check does not modify state. Authentication, timestamp,
        // session and semantic checks must succeed before commit is called.
        [[nodiscard]] auto check(std::uint64_t packet_id) const noexcept -> UdpReplayResult;
        // Rechecks against the current state, so delayed validation cannot
        // authorize the same ID twice or revive a now-expired packet.
        [[nodiscard]] auto commit(std::uint64_t packet_id) noexcept -> UdpReplayResult;
    };
}

module :private;

namespace shadowsocks {
    auto UdpReplayWindow::check(std::uint64_t packet_id) const noexcept -> UdpReplayResult {
        if (!initialized_ || packet_id>highest_) return UdpReplayResult::fresh;
        auto distance=highest_-packet_id;
        if (distance>=width_) return UdpReplayResult::too_old;
        return seen_[static_cast<std::size_t>(distance)] ? UdpReplayResult::duplicate : UdpReplayResult::fresh;
    }
    auto UdpReplayWindow::commit(std::uint64_t packet_id) noexcept -> UdpReplayResult {
        auto result=check(packet_id);
        if (result!=UdpReplayResult::fresh) return result;
        if (!initialized_) {
            initialized_=true; highest_=packet_id; seen_.set(0);
        } else if (packet_id>highest_) {
            auto distance=packet_id-highest_;
            if (distance>=width_) seen_.reset();
            else seen_ <<= static_cast<std::size_t>(distance);
            highest_=packet_id; seen_.set(0);
        } else seen_.set(static_cast<std::size_t>(highest_-packet_id));
        return UdpReplayResult::fresh;
    }
}
