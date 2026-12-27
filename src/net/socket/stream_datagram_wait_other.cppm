export module net.stream_datagram_wait;
import std;
import capy;
import corosio;

export namespace net::stream_datagrams {
    class DirectSocketWait {
        capy::async_event started_, wake_;
        bool stopped_ = false;
    public:
        explicit DirectSocketWait(corosio::io_context&) noexcept {}
        DirectSocketWait(DirectSocketWait const&) = delete;
        auto operator=(DirectSocketWait const&) -> DirectSocketWait& = delete;
        // A native Windows socket need not fit in the integer fd view.
        // The first direct attempt activates the portable receive loop.
        auto watch(std::array<int, 2>) noexcept -> void {
            if (!started_.is_set()) started_.set();
            else wake_.set();
        }
        auto started() noexcept { return started_.wait(); }
        auto wait(bool brief) -> capy::task<bool> {
            using namespace std::chrono_literals;
            if (stopped_) co_return false;
            wake_.clear();
            auto [ec] = co_await corosio::timeout(
                wake_.wait(), std::chrono::steady_clock::now() + (brief ? 1ms : 5ms));
            co_return !stopped_ && ec != std::errc::operation_canceled;
        }
        auto stop() noexcept -> void { stopped_ = true; started_.set(); wake_.set(); }
    };
}
