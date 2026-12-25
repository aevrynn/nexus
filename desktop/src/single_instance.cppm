export module desktop.single_instance;

import std;

export namespace desktop {
    // Ensures only one desktop shell instance runs per user session and wakes the
    // existing window when launched a second time (Win32 event / POSIX local socket).
    class SingleInstanceGuard {
        int listener_fd_ = -1;
        int stop_read_ = -1;
        int stop_write_ = -1;
        std::string path_;
        std::thread listener_;

        std::uintptr_t event_ = 0;
        std::uintptr_t registration_ = 0;
        // The Windows thread pool holds this address even when the guard moves.
        std::unique_ptr<std::function<void()>> callback_;

        SingleInstanceGuard() = default;
        auto swap(SingleInstanceGuard& other) noexcept -> void {
            std::swap(listener_fd_, other.listener_fd_);
            std::swap(stop_read_, other.stop_read_);
            std::swap(stop_write_, other.stop_write_);
            path_.swap(other.path_);
            listener_.swap(other.listener_);
            std::swap(event_, other.event_);
            std::swap(registration_, other.registration_);
            callback_.swap(other.callback_);
        }

        [[nodiscard]] static auto valid_app_id(std::string_view id) noexcept -> bool {
            return !id.empty() && id.size() <= 64 && std::ranges::all_of(id, [](unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                       (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            });
        }

    public:
        ~SingleInstanceGuard();
        SingleInstanceGuard(SingleInstanceGuard&& other) noexcept { swap(other); }
        auto operator=(SingleInstanceGuard&& other) noexcept -> SingleInstanceGuard& {
            SingleInstanceGuard moved(std::move(other));
            swap(moved);
            return *this;
        }
        SingleInstanceGuard(SingleInstanceGuard const&) = delete;
        auto operator=(SingleInstanceGuard const&) -> SingleInstanceGuard& = delete;

        // Returns nullptr when another instance is already running (after signalling wakeup).
        [[nodiscard]] static auto acquire(std::string const& app_id, std::function<void()> on_wakeup)
            -> std::unique_ptr<SingleInstanceGuard>;
    };
}
