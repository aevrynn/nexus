module platform.network_state;
import std;
import :darwin_interfaces;

namespace platform::network {
    auto Monitor::started() const noexcept -> bool { return backend_.active; }

    auto Monitor::start(Clock::time_point deadline) -> std::expected<void, MonitorFailure> {
        if (backend_.active) return fail_monitor(MonitorError::configuration);
        backend_.active = true;
        auto loaded = refresh(deadline);
        if (!loaded) stop();
        return loaded;
    }

    auto Monitor::poll(Clock::time_point deadline) -> std::expected<bool, MonitorFailure> {
        if (!backend_.active) return fail_monitor(MonitorError::closed);
        if (backend_.observed == detail::MonitorBackend::generation.load(std::memory_order_acquire)) return false;
        if (auto loaded = refresh(deadline); !loaded) return std::unexpected(loaded.error());
        return true;
    }

    auto Monitor::refresh(Clock::time_point deadline) -> std::expected<void, MonitorFailure> {
        if (!backend_.active) return fail_monitor(MonitorError::closed);
        if (Clock::now() >= deadline) return fail_monitor(MonitorError::timeout);
        if (generation_ == std::numeric_limits<std::uint64_t>::max())
            return fail_monitor(MonitorError::sequence_exhausted);
        invalidate();
        backend_.observed = 0;
        // The provider's NWPathMonitor signals changes through the embedded
        // host. A second signal during enumeration must trigger another read.
        auto const observed = detail::MonitorBackend::generation.load(std::memory_order_acquire);
        auto candidate = std::make_shared<Snapshot>();
        auto routed = darwin::read_interfaces(*candidate,
            [](std::string_view name) { return name == "en0"; },
            [](std::string_view name) {
                // Keep virtual links in the snapshot for explicitly bound
                // traffic, but never pick the packet tunnel as its own uplink.
                return !name.starts_with("utun") && !name.starts_with("awdl") && !name.starts_with("llw");
            });
        if (!routed) return std::unexpected(routed.error());
        darwin::finish_snapshot(*candidate, *routed, 0);
        candidate->generation = ++generation_;
        candidate->observed = Clock::now();
        live_.store(std::move(candidate), std::memory_order_release);
        backend_.observed = observed;
        return {};
    }

    auto Monitor::stop() noexcept -> void {
        invalidate();
        backend_ = {};
    }
}
