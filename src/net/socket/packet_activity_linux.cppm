export module net.packet_activity;
import std;
import capy;
import corosio;

export namespace net {
    // The executor owns watches and closes the descriptors after detaching
    // producers. Only signal() may run on another thread.
    class PacketFdWait {
        int ep_ = -1, wake_fd_ = -1;
        std::atomic_bool signaled_{false};
        auto release() noexcept -> void;
        bool closed_ = false;
        std::optional<corosio::posix_stream_descriptor> ep_desc_;
    protected:
        [[nodiscard]] auto descriptor() const noexcept -> int { return ep_; }
    public:
        PacketFdWait() = default;
        ~PacketFdWait();
        PacketFdWait(PacketFdWait const&) = delete;
        auto operator=(PacketFdWait const&) -> PacketFdWait& = delete;
        auto signal() noexcept -> void;
        auto close() noexcept -> void;
        auto prepare(corosio::io_context& ctx) noexcept -> bool;
        [[nodiscard]] auto watch(int fd, std::uint64_t id) noexcept -> bool;
        auto unwatch(int fd) noexcept -> void;
        [[nodiscard]] auto watching() const noexcept -> bool { return ep_desc_.has_value(); }
        auto wait_readable() { return ep_desc_->wait(corosio::wait_type::read); }
        auto acknowledge() noexcept -> void;
    };
}

export namespace net::channel::detail {
    class ServerActivityWait : public PacketFdWait {
        capy::async_event wake_;
        std::array<std::uint64_t,16> ready_ids_;
        std::size_t begin_=0,end_=0;
        bool epoll_failed_ = false;
    public:
        static constexpr bool kSupportsFdWatch = true;
        auto prepare(corosio::io_context& ctx) noexcept -> bool {
            if (epoll_failed_) return false;
            if (PacketFdWait::prepare(ctx)) return true;
            epoll_failed_ = true;
            return false;
        }
        auto notify() noexcept -> void;
        auto close() noexcept -> void;
        [[nodiscard]] auto ready() noexcept -> std::expected<std::optional<std::uint64_t>, int>;
        auto wait_fds(std::chrono::steady_clock::time_point until,
                      bool const& closed) -> capy::task<bool>;
        auto wait_event(std::chrono::steady_clock::time_point until, bool const& closed) -> capy::task<bool>;
    };
}
