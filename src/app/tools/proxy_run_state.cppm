// Shared runtime atomic signal state, secret key buffer & control formatting helpers.
module;
#include <csignal>

export module cli.proxy_run_state;
import std;
import cli.proxy_control_wake;
import encoding.base64_key;
import platform.os_fs;
import utility;

export namespace cli::run_detail {
    struct SecretKey {
        std::array<std::uint8_t, 32> bytes{};
        ~SecretKey() { utility::secure_zero(bytes.data(), bytes.size()); }
    };

    using ::encoding::decode_key;

    inline std::atomic<int> wake_write_fd{-1};
    inline std::atomic<std::uint32_t> wake_write_inflight{0};
    inline std::atomic<std::uint64_t> wake_seq{0};
    inline auto wake_pipe_mutex() noexcept -> std::mutex& {
        static std::mutex mu;
        return mu;
    }
    inline auto wake_cv_mutex() noexcept -> std::mutex& {
        static std::mutex mu;
        return mu;
    }
    inline auto wake_cv() noexcept -> std::condition_variable& {
        static std::condition_variable cv;
        return cv;
    }
    inline auto notify_proxy_wakeup() noexcept -> void {
        wake_seq.fetch_add(1, std::memory_order_release);
        wake_write_inflight.fetch_add(1, std::memory_order_seq_cst);
        platform::write_fd_signal_safe(wake_write_fd.load(std::memory_order_seq_cst), 1);
        wake_write_inflight.fetch_sub(1, std::memory_order_seq_cst);
    }
    inline auto notify_proxy_control_wakeup() noexcept -> void {
        notify_proxy_wakeup();
        {
            std::lock_guard lock(wake_cv_mutex());
        }
        wake_cv().notify_all();
    }

    inline std::atomic<bool> stopped{false};
    extern "C" inline auto handle_signal(int) -> void {
        stopped.store(true, std::memory_order_release);
        notify_fetch_stop_signal_safe();
        notify_proxy_wakeup();
    }

    inline std::atomic<bool> reload_requested{false};
    extern "C" inline auto handle_reload(int) -> void { reload_requested.store(true, std::memory_order_release); notify_proxy_wakeup(); }

    inline std::atomic<bool> traffic_requested{false};
    extern "C" inline auto handle_traffic(int) -> void { traffic_requested.store(true, std::memory_order_release); notify_proxy_wakeup(); }

    inline std::atomic<bool> network_change_requested{false};

    // Borrowed on the host thread only. Background refreshes keep their own
    // worker tokens and never need to install a process signal handler.
    struct ConfigFetchStop {
        std::stop_token token;
        SignalStopBridge* signals = nullptr;
        std::atomic<bool> const* stop_flag = nullptr;
        ConfigFetchStop(std::stop_token stop = {}, SignalStopBridge* bridge = nullptr,
            std::atomic<bool> const* flag = nullptr) noexcept
            : token(std::move(stop)), signals(bridge), stop_flag(flag) {}
        [[nodiscard]] auto stop_requested() const noexcept -> bool {
            return token.stop_requested() || (stop_flag && stop_flag->load(std::memory_order_acquire));
        }
        [[nodiscard]] auto arm() const noexcept -> bool { return !signals || signals->arm(); }
    };

    class ProxyRunStop {
        inline static std::stop_source active_{std::nostopstate};
        std::stop_source source_;
        SignalStopBridge signals_;
    public:
        ProxyRunStop() {
            std::lock_guard lock(wake_cv_mutex());
            active_ = source_;
            if (stopped.load(std::memory_order_acquire)) source_.request_stop();
        }
        ~ProxyRunStop() {
            std::lock_guard lock(wake_cv_mutex());
            if (active_ == source_) active_ = std::stop_source{std::nostopstate};
        }
        [[nodiscard]] auto fetch_stop(bool install_signals) noexcept -> ConfigFetchStop {
            return {source_.get_token(), install_signals ? &signals_ : nullptr, &stopped};
        }
        // Snapshot the active generation under the lifecycle lock. The
        // caller releases it before invoking potentially reentrant callbacks.
        [[nodiscard]] static auto mark_stopping() noexcept -> std::stop_source {
            std::lock_guard lock(wake_cv_mutex());
            stopped.store(true, std::memory_order_release);
            return active_;
        }
    };

    inline auto wait_proxy_wakeup(std::chrono::milliseconds wait) noexcept -> void {
        if (wait <= std::chrono::milliseconds::zero()) return;
        auto const observed = wake_seq.load(std::memory_order_acquire);
        auto has_event = [&]() noexcept {
            return stopped.load(std::memory_order_acquire) ||
                   reload_requested.load(std::memory_order_acquire) ||
                   traffic_requested.load(std::memory_order_acquire) ||
                   network_change_requested.load(std::memory_order_acquire) ||
                   wake_seq.load(std::memory_order_acquire) != observed;
        };
        if (has_event()) return;
        auto const deadline = std::chrono::steady_clock::now() + wait;
        std::unique_lock lock(wake_cv_mutex());
        // POSIX signal delivery uses the wake pipe. This fallback only needs
        // one interruptible wait, bounded by the caller's next maintenance event.
        (void)wake_cv().wait_until(lock, deadline, has_event);
    }

    class SignalGuard {
        using Handler = void (*)(int);
        struct Saved { int sig = 0; Handler prev = SIG_DFL; bool set = false; };
        std::array<Saved, 4> saved_{};
        std::size_t count_ = 0;

        auto hook(int sig, Handler fn) noexcept -> bool {
            Handler prev = std::signal(sig, fn);
            if (prev == SIG_ERR) return false;
            saved_[count_++] = {sig, prev, true};
            return true;
        }
    public:
        SignalGuard() noexcept = default;
        SignalGuard(SignalGuard const&) = delete;
        auto operator=(SignalGuard const&) -> SignalGuard& = delete;
        ~SignalGuard() { reset(); }

        auto reset() noexcept -> void {
            while (count_ > 0) {
                auto const& s = saved_[--count_];
                if (s.set) (void)std::signal(s.sig, s.prev);
            }
        }

        [[nodiscard]] auto install(bool with_reload, bool with_traffic) noexcept
            -> std::expected<void, std::string_view> {
            if (with_reload) {
                if (auto const sig = platform::reload_signal_number(); sig && !hook(*sig, handle_reload)) {
                    reset();
                    return std::unexpected("cannot install traffic rule reload signal handler");
                }
            }
            if (with_traffic) {
                if (auto const sig = platform::traffic_signal_number(); sig && !hook(*sig, handle_traffic)) {
                    reset();
                    return std::unexpected("cannot install traffic snapshot signal handler");
                }
            }
            if (!hook(SIGINT, handle_signal) || !hook(SIGTERM, handle_signal)) {
                reset();
                return std::unexpected("cannot install proxy stop signal handlers");
            }
            return {};
        }
    };

    class WinStopEventGuard {
        platform::ProcessStopEvent event_;
    public:
        [[nodiscard]] auto signaled() const noexcept -> bool {
            if (event_.signaled()) {
                stopped.store(true, std::memory_order_relaxed);
                return true;
            }
            return false;
        }
    };

    auto control_name(std::string_view name) -> std::string {
        if (std::ranges::all_of(name, [](unsigned char byte) {
            return byte > 32 && byte < 127 && byte != '"' && byte != '\\';
        })) return std::string(name);
        return std::format("{:?}", name);
    }

    struct CoreComponentHealthState {
        bool active = false;
        std::string listeners_state = "stopped";
        bool listeners_healthy = true;
        std::size_t listeners_count = 0;
        std::string dns_state = "disabled";
        bool dns_healthy = true;
        std::string tun_state = "disabled";
        bool tun_healthy = true;
        std::string endpoints_state = "disabled";
        bool endpoints_healthy = true;
        std::size_t endpoints_count = 0;
        bool restart_required = false;
        std::vector<std::string> restart_reasons;
    };

    inline auto runtime_health_mutex() noexcept -> std::mutex& {
        static std::mutex mu;
        return mu;
    }

    inline auto runtime_health_storage() noexcept -> CoreComponentHealthState& {
        static CoreComponentHealthState state{};
        return state;
    }

    inline auto publish_runtime_health(CoreComponentHealthState next) -> void {
        std::lock_guard lock(runtime_health_mutex());
        runtime_health_storage() = std::move(next);
    }

    inline auto read_runtime_health() -> CoreComponentHealthState {
        std::lock_guard lock(runtime_health_mutex());
        return runtime_health_storage();
    }

    inline auto clear_runtime_health() noexcept -> void {
        try {
            std::lock_guard lock(runtime_health_mutex());
            runtime_health_storage() = CoreComponentHealthState{};
        } catch (...) {}
    }
}

export namespace cli {
    inline auto request_proxy_stop() noexcept -> void {
        run_detail::ProxyRunStop::mark_stopping().request_stop();
        run_detail::notify_proxy_control_wakeup();
    }
    inline auto request_proxy_reload() noexcept -> void {
        run_detail::reload_requested.store(true, std::memory_order_release);
        run_detail::notify_proxy_control_wakeup();
    }
    inline auto request_proxy_network_change() noexcept -> void {
        run_detail::network_change_requested.store(true, std::memory_order_release);
        run_detail::notify_proxy_control_wakeup();
    }
    inline auto reset_proxy_signals() noexcept -> void {
        run_detail::stopped.store(false, std::memory_order_relaxed);
        run_detail::reload_requested.store(false, std::memory_order_relaxed);
        run_detail::traffic_requested.store(false, std::memory_order_relaxed);
        run_detail::network_change_requested.store(false, std::memory_order_relaxed);
    }
}
