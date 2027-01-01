export module control_api.listener_user_cache;
import std;
import platform.os_fs;
import relay;

export namespace control_api {
    // Owned by the control thread. Neither credentials nor per-user counters
    // are retained here: the directory owns both for the lifetime of a user.
    class ListenerUserCache {
        using Clock = std::chrono::steady_clock;
        struct Progress {
            std::uint64_t low = 0, high = 0;
            auto operator==(Progress const&) const noexcept -> bool = default;
            auto add(relay::ListenerAccount::Counters const& counters) noexcept -> void;
        };
        std::shared_ptr<relay::ListenerUserDirectory> users_;
        std::string path_;
        platform::OsFileStat file_;
        std::chrono::milliseconds interval_{};
        Clock::time_point next_save_{};
        std::uint64_t saved_revision_ = 0;
        Progress saved_progress_;
        bool warned_ = false;
        auto warn(std::string_view reason) noexcept -> void;

    public:
        ListenerUserCache() = default;
        ListenerUserCache(ListenerUserCache const&) = delete;
        auto operator=(ListenerUserCache const&) -> ListenerUserCache& = delete;
        ~ListenerUserCache() { flush(); }

        [[nodiscard]] auto open(std::shared_ptr<relay::ListenerUserDirectory> users, std::string path,
            std::uint32_t interval_ms) -> std::expected<void, std::string>;
        [[nodiscard]] auto next_poll_delay(Clock::time_point now) const noexcept
            -> std::optional<std::chrono::milliseconds> {
            if (path_.empty()) return {};
            if (now >= next_save_) return std::chrono::milliseconds::zero();
            return std::chrono::ceil<std::chrono::milliseconds>(next_save_ - now);
        }
        auto poll(Clock::time_point now) noexcept -> void {
            if (path_.empty() || now < next_save_) return;
            next_save_ = std::min(now, Clock::time_point::max() - interval_) + interval_;
            flush();
        }
        auto flush() noexcept -> void;
    };
}
