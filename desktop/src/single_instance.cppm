export module desktop.single_instance;

import std;

export namespace desktop {
    // Ensures only one desktop shell instance runs per user session and wakes the
    // existing window when launched a second time (Win32 event / POSIX local socket).
    class SingleInstanceGuard {
#ifdef _WIN32
        struct State;
        std::unique_ptr<State> state_;
        SingleInstanceGuard();
#else
        std::uintptr_t handle_ = 0;
        int listen_fd_ = -1;
        int wake_pipe_read_ = -1;
        int wake_pipe_write_ = -1;
        std::string sock_path_;
        std::shared_ptr<std::atomic<bool>> stop_;
        std::thread listener_;

        SingleInstanceGuard() = default;
        auto reset() noexcept -> void;
#endif

        [[nodiscard]] static auto valid_app_id(std::string_view id) noexcept -> bool {
            return !id.empty() && id.size() <= 64 && std::ranges::all_of(id, [](unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                       (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            });
        }

    public:
        ~SingleInstanceGuard();
        SingleInstanceGuard(SingleInstanceGuard&& other) noexcept;
        auto operator=(SingleInstanceGuard&& other) noexcept -> SingleInstanceGuard&;
        SingleInstanceGuard(SingleInstanceGuard const&) = delete;
        auto operator=(SingleInstanceGuard const&) -> SingleInstanceGuard& = delete;

        // Returns nullptr when another instance is already running (after signalling wakeup).
        [[nodiscard]] static auto acquire(std::string const& app_id, std::function<void()> on_wakeup)
            -> std::unique_ptr<SingleInstanceGuard>;
    };
}
