export module net.stream_datagram_wait;
import std;
import capy;
import corosio;

export namespace net::stream_datagrams {
    class DirectSocketWait {
        int ep_ = -1, wake_rd_ = -1, wake_wr_ = -1;
        std::array<int, 2> watched_{-1, -1};
        std::optional<corosio::posix_stream_descriptor> desc_;
        bool stopped_ = false;
    public:
        explicit DirectSocketWait(corosio::io_context& ctx);
        ~DirectSocketWait();
        DirectSocketWait(DirectSocketWait const&) = delete;
        auto operator=(DirectSocketWait const&) -> DirectSocketWait& = delete;
        auto watch(std::array<int, 2> fds) noexcept -> void;
        auto watch_and_notify(std::array<int, 2> fds) noexcept -> void;
        auto notify() const noexcept -> void;
        auto wait(bool brief) -> capy::task<bool>;
        auto stop() noexcept -> void;
    };
}
