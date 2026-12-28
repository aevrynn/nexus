export module relay.tun_tcp_resets;
import std;

export namespace relay {
    // The local TUN stack accepted a reset for an established flow. Reasons
    // describe the failing operation, without retaining connection metadata.
    enum class TcpResetReason : std::uint8_t {
        quota, drain, fakeip, route, reject, resolve, resolve_timeout, dns,
        connect, connect_timeout, replay, transfer, finish, canceled
    };
    inline constexpr auto tcp_reset_reason_names = std::to_array<std::string_view>({
        "quota", "drain", "fakeip", "route", "reject", "resolve", "resolve_timeout", "dns",
        "connect", "connect_timeout", "replay", "transfer", "finish", "canceled"
    });
    static_assert(tcp_reset_reason_names.size() == std::to_underlying(TcpResetReason::canceled) + 1u);
    using TcpResetCounts = std::array<std::uint64_t, tcp_reset_reason_names.size()>;

    auto record_tun_tcp_reset(TcpResetReason reason) noexcept -> void;
    [[nodiscard]] auto tun_tcp_reset_counts() noexcept -> TcpResetCounts;
}

module :private;

namespace relay {
    namespace {
        constinit std::array<std::atomic<std::uint64_t>, tcp_reset_reason_names.size()> counts{};
    }

    auto record_tun_tcp_reset(TcpResetReason reason) noexcept -> void {
        counts[std::to_underlying(reason)].fetch_add(1, std::memory_order_relaxed);
    }

    auto tun_tcp_reset_counts() noexcept -> TcpResetCounts {
        TcpResetCounts result;
        for (std::size_t i = 0; i < result.size(); ++i)
            result[i] = counts[i].load(std::memory_order_relaxed);
        return result;
    }
}
