export module shadowsocks.udp_replay;
import std;

export namespace shadowsocks {
    enum class UdpReplayResult { fresh, duplicate, too_old };

    // One owner serializes access. Each instance belongs to exactly one peer
    // session ID and direction. Packet IDs never wrap within a session.
    class UdpReplayWindow {
        static constexpr std::size_t width_=8192;
        static constexpr std::size_t word_bits=std::numeric_limits<std::uint64_t>::digits;
        static_assert(width_%word_bits==0);
        std::array<std::uint64_t,width_/word_bits> seen_{};
        std::uint64_t highest_=0;
        bool initialized_=false;

        static constexpr auto word(std::uint64_t id) noexcept -> std::size_t {
            return (id%width_)/word_bits;
        }
        static constexpr auto bit(std::uint64_t id) noexcept -> std::uint64_t {
            return std::uint64_t{1}<<(id%word_bits);
        }
        auto clear_gap(std::uint64_t first,std::size_t count) noexcept -> void;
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
    auto UdpReplayWindow::clear_gap(std::uint64_t first,std::size_t count) noexcept -> void {
        while (count) {
            auto const offset=static_cast<std::size_t>(first%word_bits);
            auto const n=std::min(count,word_bits-offset);
            auto const mask=(~std::uint64_t{0}>>(word_bits-n))<<offset;
            seen_[word(first)]&=~mask;
            first+=n;
            count-=n;
        }
    }
    auto UdpReplayWindow::check(std::uint64_t packet_id) const noexcept -> UdpReplayResult {
        if (!initialized_ || packet_id>highest_) return UdpReplayResult::fresh;
        if (highest_-packet_id>=width_) return UdpReplayResult::too_old;
        return (seen_[word(packet_id)]&bit(packet_id)) ? UdpReplayResult::duplicate : UdpReplayResult::fresh;
    }
    auto UdpReplayWindow::commit(std::uint64_t packet_id) noexcept -> UdpReplayResult {
        auto result=check(packet_id);
        if (result!=UdpReplayResult::fresh) return result;
        if (!initialized_) {
            initialized_=true;
            highest_=packet_id;
        } else if (packet_id>highest_) {
            // Consecutive IDs overwrite exactly the slot leaving the window.
            // Only skipped slots can contain stale bits from the previous lap.
            auto const distance=packet_id-highest_;
            if (distance>=width_) seen_.fill(0);
            else if (distance>1) clear_gap(highest_+1,static_cast<std::size_t>(distance-1));
            highest_=packet_id;
        }
        seen_[word(packet_id)]|=bit(packet_id);
        return UdpReplayResult::fresh;
    }
}
