export module net.stream_datagram_wait;
import std;
import capy;
import corosio;

export namespace net::stream_datagrams {
    class DirectSocketWait {
        corosio::io_context& context_;
        capy::async_event started_;
        int ep_ = -1;
        std::array<int, 2> watched_{-1, -1};
        std::optional<corosio::posix_stream_descriptor> desc_;
        bool stopped_ = false;
        auto open() noexcept -> void;
    public:
        explicit DirectSocketWait(corosio::io_context& ctx) noexcept : context_(ctx) {}
        ~DirectSocketWait();
        DirectSocketWait(DirectSocketWait const&) = delete;
        auto operator=(DirectSocketWait const&) -> DirectSocketWait& = delete;
        auto watch(std::array<int, 2> fds) noexcept -> void;
        auto started() noexcept { return started_.wait(); }
        auto wait(bool brief) -> capy::task<bool>;
        auto stop() noexcept -> void;
    };
}
