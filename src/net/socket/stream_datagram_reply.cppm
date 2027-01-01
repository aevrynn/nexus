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

    // Called after the whole datagram has committed. A zero-byte packet
    // consumes no byte credit but is still a delivery for packet accounting.
    template<class Session>
    auto count_datagram_delivery(Session& session, bool upstream, std::size_t size, bool proxy, std::size_t outbound) {
        if constexpr (requires { session.count_datagram(upstream, size, proxy, outbound); })
            session.count_datagram(upstream, size, proxy, outbound);
        else session.count_traffic(upstream, size, proxy, outbound);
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

    // The adapter is copied into each reader's coroutine frame. It borrows
    // the server until the existing join, never a temporary callback.
    struct AsyncReplies {
        void* owner;
        capy::task<bool> (*send)(void*,ProxyAddress const&,std::span<std::uint8_t const>,
                                  Clock::time_point,bool,std::size_t);
    };

    // The synchronous fast path keeps the concrete transport and never
    // dispatches through an indirect call, including after a credit miss.
    template<class Stream>
    struct SyncReplies { Stream& incoming; };

    template<class State,class Replies>
    auto try_send_reply_sync(State& state,Replies replies,ProxyAddress const& address,
        std::span<std::uint8_t const> payload,bool is_proxy=false,std::size_t outbound=1) -> SyncReplyResult {
        if constexpr (std::same_as<Replies,AsyncReplies>) {
            return SyncReplyResult::need_async;
        } else {
            auto credit=reserve_datagram_bytes(state.session,false,payload.size());
            if (!credit) return SyncReplyResult::need_async;
            credit->submit();
            auto const now=Clock::now();
            auto res=invoke_sync_send_packet(replies.incoming,address,payload,now);
            if constexpr (std::same_as<decltype(res),ReplySendStatus>) {
                if (res==ReplySendStatus::failed) return SyncReplyResult::failed;
                if (res==ReplySendStatus::dropped) { credit->complete(0); return SyncReplyResult::sent; }
            } else if (!res) return SyncReplyResult::failed;
            credit->complete(payload.size());
            count_datagram_delivery(state.session,false,payload.size(),is_proxy,outbound);
            state.session.touched=now;
            return SyncReplyResult::sent;
        }
    }

    template<class State,class Stream>
    auto send_reply(State& state,SyncReplies<Stream> replies,ProxyAddress const& address,
        std::span<std::uint8_t const> payload,Clock::time_point,bool is_proxy=false,std::size_t outbound=1)
        -> capy::task<bool> {
        // Recheck credit at the asynchronous boundary just as for a normal send.
        auto result=try_send_reply_sync(state,replies,address,payload,is_proxy,outbound);
        if (result!=SyncReplyResult::need_async) co_return result==SyncReplyResult::sent;
        auto [error]=co_await io::delay(std::chrono::milliseconds(1));
        co_return !error && !state.session.closed;
    }

    template<class State>
    auto send_reply(State&,AsyncReplies replies,ProxyAddress const& address,
        std::span<std::uint8_t const> payload,Clock::time_point deadline,bool is_proxy=false,std::size_t outbound=1)
        -> capy::task<bool> {
        return replies.send(replies.owner,address,payload,deadline,is_proxy,outbound);
    }

    template<class State>
    auto send_async_reply(State& state,ProxyAddress const& address,std::span<std::uint8_t const> payload,
        Clock::time_point deadline,bool is_proxy,std::size_t outbound) -> capy::task<bool> {
        if constexpr (requires { state.incoming.accounts_download; }) {
            // A transport with asynchronous datagram completion settles its
            // own replies, including deliberate drops.
            if constexpr (requires { state.incoming.send_packet(address,payload,is_proxy,outbound); }) {
                if (!co_await state.incoming.send_packet(address,payload,is_proxy,outbound)) co_return false;
            } else if constexpr (requires { state.incoming.send_packet(address,payload,is_proxy); }) {
                if (!co_await state.incoming.send_packet(address,payload,is_proxy)) co_return false;
            } else if (!co_await state.incoming.send_packet(address,payload)) co_return false;
        } else {
            auto credit=reserve_datagram_bytes(state.session,false,payload.size());
            if (!credit) {
                auto [error]=co_await io::delay(std::chrono::milliseconds(1));
                co_return !error && !state.session.closed;
            }
            if constexpr (requires { state.incoming.send_packet(address,payload); }) {
                credit->submit();
                auto res=co_await state.incoming.send_packet(address,payload);
                if constexpr (std::same_as<decltype(res),ReplySendStatus>) {
                    if (res==ReplySendStatus::failed) co_return false;
                    if (res==ReplySendStatus::dropped) { credit->complete(0); co_return true; }
                } else if (!res) co_return false;
            } else {
                auto wire=encode_datagram(state.framing,address,payload);
                if (!wire) co_return false;
                credit->submit();
                if (!co_await state.incoming.send(*wire,deadline)) co_return false;
            }
            credit->complete(payload.size());
            count_datagram_delivery(state.session,false,payload.size(),is_proxy,outbound);
        }
        state.session.touched=Clock::now();
        co_return true;
    }

    template<class State>
    auto replies_for(State& state) noexcept {
        using Stream=std::remove_reference_t<decltype(state.incoming)>;
        if constexpr (has_sync_send_packet<Stream>) return SyncReplies<Stream>{state.incoming};
        else return AsyncReplies{&state,[](void* owner,ProxyAddress const& address,std::span<std::uint8_t const> payload,
                                            Clock::time_point deadline,bool proxy,std::size_t outbound) {
            return send_async_reply(*static_cast<State*>(owner),address,payload,deadline,proxy,outbound);
        }};
    }
}
