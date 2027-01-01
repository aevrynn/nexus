export module net.packet_activity;
import std;
import capy;
import corosio;

export namespace net::channel::detail {
    class ServerActivityWait {
        capy::async_event wake_;
    public:
        static constexpr bool kSupportsFdWatch = false;
        ServerActivityWait() = default;
        ~ServerActivityWait() = default;
        ServerActivityWait(ServerActivityWait const&) = delete;
        auto operator=(ServerActivityWait const&) -> ServerActivityWait& = delete;
        auto signal() noexcept -> void {}
        auto notify() noexcept -> void { wake_.set(); }
        auto close() noexcept -> void { wake_.set(); }
        auto prepare(corosio::io_context&) noexcept -> bool { return false; }
        [[nodiscard]] auto watching() const noexcept -> bool { return false; }
        auto watch(int, std::uint64_t) noexcept -> bool { return false; }
        auto ready() const noexcept -> std::expected<std::optional<std::uint64_t>, int> { return {}; }
        auto wait_fds(std::chrono::steady_clock::time_point until,
                      bool const& closed) -> capy::task<bool> {
            co_return co_await wait_event(until, closed);
        }
        auto wait_event(std::chrono::steady_clock::time_point until, bool const& closed) -> capy::task<bool> {
            wake_.clear();
            (void)co_await corosio::timeout(wake_.wait(), until);
            co_return !closed;
        }
    };
}
