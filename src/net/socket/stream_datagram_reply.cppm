// Reply transmission helpers for stream datagram routing.
export module net.stream_datagram_reply;
import std;
import capy;
import corosio;
import net.datagram_frame;
import net.udp_direct;
import platform.stream_peer;
export import net.stream_datagram_wait;

export namespace net::stream_datagrams {
    using Clock = std::chrono::steady_clock;
    namespace capy = ::capy;
    namespace io = ::corosio;

    enum class ReplySendStatus : std::uint8_t { sent, dropped, failed };
    enum class SyncReplyResult : std::uint8_t { sent, failed, need_async };

    struct UnmeteredDatagram {
        auto submit() noexcept -> void {}
        auto complete(std::size_t) noexcept -> void {}
    };

    template<class Session>
    auto reserve_datagram_bytes(Session& session, bool upstream, std::size_t size) {
        if constexpr (requires { session.reserve_principal_datagram(upstream, size); })
            return session.reserve_principal_datagram(upstream, size);
        else
            return std::optional<UnmeteredDatagram>(std::in_place);
    }

    template<class State>
    auto count_download(State& state, std::size_t payload_size, bool is_proxy, std::size_t outbound) -> void {
        // Some transports return success for a deliberate drop and report
        // delivery at their own write-completion boundary.
        if constexpr (!requires { state.incoming.accounts_download; })
            state.session.count_traffic(false, payload_size, is_proxy, outbound);
    }

    template<class Stream>
    inline constexpr bool has_sync_send_packet =
        !requires(Stream& s) { s.accounts_download; } &&
        (requires(Stream& s, ProxyAddress const& a, std::span<std::uint8_t const> p, Clock::time_point now) {
            { s.send_packet(a, p, now) } -> std::same_as<ReplySendStatus>;
        } || requires(Stream& s, ProxyAddress const& a, std::span<std::uint8_t const> p) {
            { s.send_packet(a, p) } -> std::same_as<ReplySendStatus>;
        } || requires(Stream& s, ProxyAddress const& a, std::span<std::uint8_t const> p) {
            { s.send_packet(a, p) } -> std::same_as<bool>;
        });

    template<class Stream>
    auto invoke_sync_send_packet(Stream& incoming, ProxyAddress const& address,
        std::span<std::uint8_t const> payload, Clock::time_point now) {
        if constexpr (requires { { incoming.send_packet(address, payload, now) } -> std::same_as<ReplySendStatus>; })
            return incoming.send_packet(address, payload, now);
        else
            return incoming.send_packet(address, payload);
    }

    template<class State>
    auto try_send_reply_sync(State& state, ProxyAddress const& address, std::span<std::uint8_t const> payload,
        bool is_proxy = false, std::size_t outbound = 1) -> SyncReplyResult {
        if constexpr (!has_sync_send_packet<std::remove_reference_t<decltype(state.incoming)>>) {
            (void)state; (void)address; (void)payload; (void)is_proxy;
            return SyncReplyResult::need_async;
        } else {
            auto credit = reserve_datagram_bytes(state.session, false, payload.size());
            if (!credit) return SyncReplyResult::need_async;
            credit->submit();
            auto const now = Clock::now();
            auto res = invoke_sync_send_packet(state.incoming, address, payload, now);
            if constexpr (std::same_as<decltype(res), ReplySendStatus>) {
                if (res == ReplySendStatus::failed) return SyncReplyResult::failed;
                if (res == ReplySendStatus::dropped) { credit->complete(0); return SyncReplyResult::sent; }
            } else if (!res) {
                return SyncReplyResult::failed;
            }
            credit->complete(payload.size());
            count_download(state, payload.size(), is_proxy, outbound);
            state.session.touched = now;
            return SyncReplyResult::sent;
        }
    }

    template<class State>
    auto send_reply(State& state, ProxyAddress const& address, std::span<std::uint8_t const> payload,
        Clock::time_point deadline = Clock::now() + std::chrono::seconds(300), bool is_proxy = false, std::size_t outbound = 1) -> capy::task<bool> {
        using namespace std::chrono_literals;
        // A transport with asynchronous datagram completion reserves and
        // settles its own replies, including deliberate transport drops.
        if constexpr (requires { state.incoming.accounts_download; }) {
            if constexpr (requires { state.incoming.send_packet(address, payload, is_proxy); }) {
                if (!co_await state.incoming.send_packet(address, payload, is_proxy)) co_return false;
            } else {
                if (!co_await state.incoming.send_packet(address, payload)) co_return false;
            }
            state.session.touched = Clock::now();
            co_return true;
        }
        auto credit = reserve_datagram_bytes(state.session, false, payload.size());
        if (!credit) {
            auto [error] = co_await io::delay(1ms);
            co_return !error && !state.session.closed;
        }
        if constexpr (has_sync_send_packet<std::remove_reference_t<decltype(state.incoming)>>) {
            credit->submit();
            auto const now = Clock::now();
            auto res = invoke_sync_send_packet(state.incoming, address, payload, now);
            if constexpr (std::same_as<decltype(res), ReplySendStatus>) {
                if (res == ReplySendStatus::failed) co_return false;
                if (res == ReplySendStatus::dropped) { credit->complete(0); co_return true; }
            } else if (!res) {
                co_return false;
            }
            credit->complete(payload.size());
            count_download(state, payload.size(), is_proxy, outbound);
            state.session.touched = now;
            co_return true;
        } else if constexpr (requires { state.incoming.send_packet(address, payload); }) {
            credit->submit();
            auto res = co_await state.incoming.send_packet(address, payload);
            if constexpr (std::same_as<decltype(res), ReplySendStatus>) {
                if (res == ReplySendStatus::failed) co_return false;
                if (res == ReplySendStatus::dropped) { credit->complete(0); co_return true; }
            } else if (!res) {
                co_return false;
            }
        } else {
            auto wire = encode_datagram(state.framing, address, payload);
            if (!wire) co_return false;
            credit->submit();
            if (!co_await state.incoming.send(*wire, deadline)) co_return false;
        }
        credit->complete(payload.size());
        count_download(state, payload.size(), is_proxy, outbound);
        state.session.touched = Clock::now();
        co_return true;
    }
}
