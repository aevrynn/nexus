export module net.packet_activity;
import std;
import capy;
import corosio;

export namespace net::channel::detail {
    class ServerActivityWait {
        capy::async_event wake_;
        int ep_ = -1, wake_fd_ = -1;
        std::atomic_bool signaled_{false};
        auto release() noexcept -> void;
        std::array<std::uint64_t,16> ready_ids_;
        std::size_t begin_=0,end_=0;
        bool closed_ = false, epoll_failed_ = false;
        std::optional<corosio::posix_stream_descriptor> ep_desc_;
    public:
        static constexpr bool kSupportsFdWatch = true;
        ServerActivityWait() = default;
        ~ServerActivityWait();
        ServerActivityWait(ServerActivityWait const&) = delete;
        auto operator=(ServerActivityWait const&) -> ServerActivityWait& = delete;
        auto signal() noexcept -> void;
        auto notify() noexcept -> void;
        auto close() noexcept -> void;
        auto prepare(corosio::io_context& ctx) noexcept -> bool;
        [[nodiscard]] auto watch(int fd, std::uint64_t id) noexcept -> bool;
        [[nodiscard]] auto ready() noexcept -> std::expected<std::optional<std::uint64_t>, int>;
        [[nodiscard]] auto watching() const noexcept -> bool { return ep_desc_.has_value(); }
        auto wait_fds(std::chrono::steady_clock::time_point until,
                      bool const& closed) -> capy::task<bool>;
        auto wait_event(std::chrono::steady_clock::time_point until, bool const& closed) -> capy::task<bool>;
    };
}
