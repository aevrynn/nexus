export module xudp.server_activity_wait;
import std;
import capy;
import corosio;

export namespace xudp::detail {
    class ServerActivityWait {
        capy::async_event wake_;
        int ep_ = -1, wake_rd_ = -1, wake_wr_ = -1;
        bool closed_ = false, epoll_failed_ = false;
        std::vector<int> watched_fds_, pending_fds_;
        std::optional<corosio::posix_stream_descriptor> ep_desc_;
    public:
        static constexpr bool kSupportsFdWatch = true;
        ServerActivityWait() = default;
        ~ServerActivityWait();
        ServerActivityWait(ServerActivityWait const&) = delete;
        auto operator=(ServerActivityWait const&) -> ServerActivityWait& = delete;
        auto notify() noexcept -> void;
        auto close() noexcept -> void;
        auto prepare(corosio::io_context& ctx) noexcept -> bool;
        [[nodiscard]] auto sync_epoll() -> bool;
        [[nodiscard]] auto watching() const noexcept -> bool { return ep_desc_.has_value(); }
        auto watch(int fd) -> void { pending_fds_.push_back(fd); }
        auto wait_fds(std::chrono::steady_clock::time_point until,
                      bool const& closed) -> capy::task<bool>;
        auto wait_event(std::chrono::steady_clock::time_point until, bool const& closed) -> capy::task<bool>;
    };
}
