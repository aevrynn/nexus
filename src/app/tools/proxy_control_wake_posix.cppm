// Event-driven control plane & self-pipe wakeup bridge for ProxyRun / ProxyHost (POSIX).
export module cli.proxy_control_wake;
import std;
import corosio;

export namespace cli::run_detail {
    // Only the CLI needs to relay asynchronous stop signals to a foreground fetch.
    class SignalStopBridge {
        std::thread reader_;
    public:
        ~SignalStopBridge();
        [[nodiscard]] auto arm() noexcept -> bool;
    };
    auto notify_fetch_stop_signal_safe() noexcept -> void;

    class ControlEventBridge {
        struct Watcher {
            std::optional<corosio::posix_stream_descriptor> desc;
            bool in_flight = false;
        };
        struct SharedState {
            corosio::io_context* io = nullptr;
            std::atomic_bool detached{false};
            std::array<Watcher, 3> watchers{};
        };

        std::shared_ptr<SharedState> state_;
        corosio::io_context* io_ = nullptr;
        int wake_rd_ = -1, wake_wr_ = -1;
        int uds_fd_ = -1, http_fd_ = -1;

        auto arm_one(std::size_t idx, int src_fd) -> void;
    public:
        ControlEventBridge() noexcept;
        ControlEventBridge(ControlEventBridge const&) = delete;
        auto operator=(ControlEventBridge const&) -> ControlEventBridge& = delete;
        ~ControlEventBridge();

        auto attach(corosio::io_context* io, int uds_listen_fd, int http_listen_fd) noexcept -> void;
        [[nodiscard]] auto has_events() const noexcept -> bool;
        auto arm() -> void;
        auto drain_wake_pipe() noexcept -> void;
        auto wait_idle(std::chrono::milliseconds wait) noexcept -> void;
        auto detach() noexcept -> void;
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
