// Cross-platform Corosio signal wake arm for rule watch clients.
export module cli.watch_signal_arm;
import std;
import capy;
import corosio;

export namespace cli::rule_fetch_detail {
    inline std::atomic<int> interrupted{0};
    static_assert(std::atomic<int>::is_always_lock_free);

    class Signals {
        corosio::io_context io_{corosio::make_io_context(false)};
        corosio::signal_set set_{io_};
        bool installed_ = false;
        std::jthread worker_;
    public:
        Signals() noexcept;
        ~Signals();
        Signals(Signals const&) = delete;
        auto operator=(Signals const&) -> Signals& = delete;
        [[nodiscard]] auto installed() const noexcept -> bool { return installed_; }
    };

    class WatchSignalArm {
        corosio::io_context* ctx_ = nullptr;
        std::shared_ptr<capy::BoundWake<corosio::io_context>> wake_;
        std::uint64_t reg_id_ = 0;
        bool active_ = false;
    public:
        WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, bool watch_mode = false);
        WatchSignalArm(WatchSignalArm const&) = delete;
        auto operator=(WatchSignalArm const&) -> WatchSignalArm& = delete;
        auto disarm() noexcept -> void;
        ~WatchSignalArm();
    };

    auto wait_watch_interval_on(corosio::io_context* client_ctx,
                                std::chrono::steady_clock::time_point next) -> void;
}
