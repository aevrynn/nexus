export module net.stream_datagram_wait;
import std;
import capy;
import corosio;

export namespace net::stream_datagrams {
    class DirectSocketWait {
        mutable capy::async_event wake_;
        bool stopped_ = false;
    public:
        explicit DirectSocketWait(corosio::io_context&) noexcept {}
        DirectSocketWait(DirectSocketWait const&) = delete;
        auto operator=(DirectSocketWait const&) -> DirectSocketWait& = delete;
        auto watch(std::array<int, 2>) noexcept -> void {}
        auto watch_and_notify(std::array<int, 2>) noexcept -> void { notify(); }
        auto notify() const noexcept -> void { wake_.set(); }
        auto wait(bool brief) -> capy::task<bool> {
            using namespace std::chrono_literals;
            if (stopped_) co_return false;
            wake_.clear();
            auto [ec] = co_await corosio::timeout(
                wake_.wait(), std::chrono::steady_clock::now() + (brief ? 1ms : 5ms));
            co_return !stopped_ && ec != std::errc::operation_canceled;
        }
        auto stop() noexcept -> void { stopped_ = true; wake_.set(); }
    };
}
