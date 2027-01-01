// Control plane wakeup bridge for ProxyRun / ProxyHost (Windows).
export module cli.proxy_control_wake;
import std;
import corosio;
import platform.os_fs;

export namespace cli::run_detail {
    class SignalStopBridge {
        std::optional<platform::ProcessStopEvent> event_;
        void* wait_ = nullptr;
        bool console_handler_ = false;
    public:
        SignalStopBridge() = default;
        SignalStopBridge(SignalStopBridge const&) = delete;
        auto operator=(SignalStopBridge const&) -> SignalStopBridge& = delete;
        ~SignalStopBridge();
        [[nodiscard]] auto arm() noexcept -> bool;
    };
    inline auto notify_fetch_stop_signal_safe() noexcept -> void {}

    class ControlEventBridge {
    public:
        ControlEventBridge() noexcept = default;
        ControlEventBridge(ControlEventBridge const&) = delete;
        auto operator=(ControlEventBridge const&) -> ControlEventBridge& = delete;
        ~ControlEventBridge() = default;

        auto attach(corosio::io_context*, int, int) noexcept -> void {}
        [[nodiscard]] auto has_events() const noexcept -> bool { return false; }
        auto arm() -> void {}
        auto drain_wake_pipe() noexcept -> void {}
        auto wait_idle(std::chrono::milliseconds wait) noexcept -> void;
        auto detach() noexcept -> void {}
    };

    [[nodiscard]] inline auto compute_host_poll_wait(bool shared_driven, bool has_events, bool single_worker_multi_ctx,
        std::size_t listener_count, std::optional<std::chrono::milliseconds> uds_delay,
        std::optional<std::chrono::milliseconds> http_delay, bool has_retired, bool has_timers) noexcept
        -> std::chrono::milliseconds {
        using namespace std::chrono_literals;
        auto wait = (shared_driven || has_events) ? 500ms : 100ms;
        if (has_timers) wait = std::min(wait, 100ms);
        if (has_retired) wait = std::min(wait, 20ms);
        if (uds_delay) wait = std::min(wait, *uds_delay);
        if (http_delay) wait = std::min(wait, *http_delay);
        if (single_worker_multi_ctx && listener_count > 1)
            wait = std::max(1ms, wait / static_cast<long long>(listener_count));
        return wait;
    }
}
