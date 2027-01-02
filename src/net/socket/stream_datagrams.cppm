export module net.stream_datagrams;
export import :route;
import std;
import containers.inplace_vector;
import net.datagram_frame;
import net.udp_direct;
import platform.stream_peer;
import platform.byte_pool;
import rules;
import capy;
import corosio;
import net.packet_channel;

export namespace net::stream_datagrams {
    template<class Session,class Stream,class Resolver>
    struct Server : Association<Session> {
        Stream& incoming;
        Resolver resolver;
        auto target_filter() noexcept {
            if constexpr (requires(UdpEndpoint const& peer) { incoming.allows_target(peer); }) return &incoming;
            else return nullptr;
        }
        Server(Session& owner,io::io_context& executor,Stream& stream,rules::RouteProgram const& rules,Resolver resolve,
            DatagramFraming format,ProxyAddress target={},std::optional<UdpEndpoint> peer={},OrderedRouter router={},
            std::size_t routed_cap=Association<Session>::ordinary_slots,std::size_t fixed_cap=Association<Session>::fixed_slots)
            : Association<Session>(owner,executor,rules,format,target,peer,std::move(router),routed_cap,fixed_cap),
              incoming(stream),resolver(std::move(resolve)) {}
    };

    // Keep each transport's exact awaiter (including buffered reads that
    // complete synchronously), sharing the decoder by read result type.
    template<class Session,class Read>
    auto upload_stream(Association<Session>& state,std::span<std::uint8_t const> initial,void* owner,
        Read (*read)(void*,std::span<std::uint8_t>,Clock::time_point),bool (*peer_closed)(void*))
        -> capy::task<capy::results<>> {
        using State=Association<Session>;
        using namespace std::chrono_literals;
        try {
            DatagramDecoder decoder(state.framing,state.destination);
            std::array<std::uint8_t,16384> bytes;
            while (!state.session.closed) {
                auto input=initial; initial={};
                if (input.empty()) {
                    auto n=co_await read(owner,bytes,Clock::now()+300s);
                    if (!n || !*n || *n>bytes.size()) break;
                    input=std::span(bytes).first(*n);
                }
                std::size_t offset=0;
                while (offset<input.size() && !state.session.closed) {
                    auto packet=decoder.next(input.subspan(offset)); offset+=packet.consumed;
                    if (packet.status==DatagramStatus::incomplete) break;
                    if (packet.status!=DatagramStatus::accepted) { state.session.close(); break; }
                    auto received=Clock::now();
                    auto deadline=received+State::Packet::budget;
                    while (!state.session.closed && Clock::now()<deadline && (state.pending.size()>=64 || state.pending_bytes+packet.payload.size()>1024*1024)) {
                        if (peer_closed(owner)) { state.session.close(); break; }
                        state.space_wake.clear();
                        if (state.pending.size()<64 && state.pending_bytes+packet.payload.size()<=1024*1024) break;
                        (void)co_await io::timeout(state.space_wake.wait(),std::min(deadline,Clock::now()+250ms));
                    }
                    if (state.session.closed) break;
                    if(Clock::now()>=deadline) continue;
                    state.pending.push_back({packet.destination,{packet.payload.begin(),packet.payload.end()},received});
                    state.pending_bytes+=packet.payload.size(); state.notify_pending();
                }
            }
        } catch (...) { state.session.close(); state.cancel(); throw; }
        state.session.close(); state.cancel(); co_return capy::results<>{};
    }
    template<class State>
    auto upload(State& state,std::span<std::uint8_t const> initial) -> capy::task<capy::results<>> {
        return upload_stream(state.association(),initial,&state,
            +[](void* owner,std::span<std::uint8_t> bytes,Clock::time_point deadline) {
                return static_cast<State*>(owner)->incoming.read(bytes,deadline);
            },
            +[](void* owner) -> bool {
                auto& server=*static_cast<State*>(owner);
                if constexpr (requires { server.incoming.peer_closed(); }) return server.incoming.peer_closed();
                else return platform::stream_peer_closed(server.session.client.native_handle());
            });
    }

    template<bool Native,class Session,class Resolver,class Filter,class Replies>
    auto process_packets(Association<Session>& state,Resolver& resolver,Filter filter,Replies replies)
        -> capy::task<capy::results<>> {
        using namespace std::chrono_literals;
        try {
            while (!state.session.closed) {
                state.pending_wake.clear();
                if (state.pending.empty()) { auto [error]=co_await state.pending_wake.wait(); if (error) state.session.close(); continue; }
                auto packet=std::move(state.pending.front()); state.pending.pop_front(); state.pending_bytes-=packet.payload.size();
                state.space_wake.set();
                state.sending=true;
                struct SendingGuard { bool& flag; ~SendingGuard() noexcept { flag=false; } } sending_guard{state.sending};
                if constexpr (Native)
                    if (state.ordered) state.session.ingress=packet.ingress;
                auto action=co_await route_packet(state,packet,resolver,filter);
                if (action==PacketAction::reply) {
                    auto sr=try_send_reply_sync(state,replies,packet.destination,packet.payload,false);
                    if (sr==SyncReplyResult::failed || (sr==SyncReplyResult::need_async &&
                        !co_await send_reply(state,replies,packet.destination,packet.payload,packet.deadline,false))) state.session.close();
                }
            }
        } catch (...) { state.session.close(); state.cancel(); throw; }
        co_return capy::results<>{};
    }

    template<class State>
    auto process(State& state) -> capy::task<capy::results<>> {
        constexpr bool native=requires { state.incoming.native_packets; };
        return process_packets<native>(state.association(),state.resolver,state.target_filter(),replies_for(state));
    }

    template<class Session,class Replies>
    auto download(Association<Session>& state,Replies replies) -> capy::task<capy::results<>> {
        using namespace std::chrono_literals;
        try {
            auto [err]=co_await state.direct_wake.started();
            if (err) state.session.close();
            platform::ThreadLocalBytePool<65536,2> buffer;
            while (!state.session.closed) {
                if (!buffer.acquire()) { state.session.close(); break; }
                auto bytes=std::span(buffer.get(),buffer.size);
                bool dropped=false; auto result=state.direct.poll(bytes,&dropped);
                if (!result) { state.session.close(); break; }
                if (*result) {
                    auto const& reply=**result;
                    auto const addr=peer_address(reply.source); auto const data=bytes.first(reply.size);
                    auto const sr=try_send_reply_sync(state,replies,addr,data,false);
                    if (sr==SyncReplyResult::failed || (sr==SyncReplyResult::need_async && !co_await send_reply(state,replies,addr,data,Clock::now()+300s,false))) { state.session.close(); break; }
                    continue;
                }
                // The possibly suspended reply above no longer borrows the packet.
                buffer.reset();
                if (!co_await state.direct_wake.wait(dropped)) { state.session.close(); break; }
            }
        } catch (...) { state.session.close(); state.cancel(); throw; }
        state.session.close(); state.cancel(); co_return capy::results<>{};
    }
    template<class Session,class Replies>
    auto tunnel_download(Association<Session>& state,std::size_t index,Replies replies) -> capy::task<capy::results<>> {
        using namespace std::chrono_literals;
        try {
            auto& slot=state.slot_at(index);
            for (;;) {
                while (!state.session.closed && !state.readers.stopped() && !slot.ready) {
                    auto [error]=co_await slot.readiness.wait();if(error)state.session.close();
                }
                if (state.session.closed || state.readers.stopped()) co_return capy::results<>{};
                slot.reader_active=true;
                if (slot.client) {
                    while (!state.session.closed && !slot.rotating) {
                        auto reply=co_await slot.client->read();
                        if (!reply) { if (!slot.rotating) state.session.close(); break; }
                        auto const& source = reply->address;
                        if (source.family == ProxyAddressFamily::domain) { state.session.close(); break; }
                        auto sr=try_send_reply_sync(state,replies,source,reply->payload,true,slot.outbound);
                        if (sr==SyncReplyResult::failed || (sr==SyncReplyResult::need_async &&
                            !co_await send_reply(state,replies,source,reply->payload,Clock::now()+300s,true,slot.outbound))) {
                            state.session.close(); break;
                        }
                    }
                } else {
                    auto peer=index<state.routed.soft_cap() ? ProxyAddress{} : peer_address(state.fixed.peer(index-state.routed.soft_cap()));
                    DatagramDecoder decoder(slot.framing,peer);
                    platform::ThreadLocalBytePool<16384,4> buffer;
                    if (!slot.native && !buffer.acquire()) { state.session.close(); state.cancel(); co_return capy::results<>{}; }
                    std::size_t offset=0,end=0;
                    while (!state.session.closed && !slot.rotating) {
                        DatagramResult decoded;
                        std::optional<DatagramView> packet;
                        if (slot.native) {
                            packet=co_await slot.native.receive();
                            if (!packet) { if (!slot.rotating) state.session.close(); break; }
                        } else {
                            auto bytes=std::span(buffer.get(),buffer.size);
                            if (offset==end) {
                                auto n=co_await slot.tunnel->read(bytes);
                                if (!n || !*n || *n>bytes.size()) { if (!slot.rotating) state.session.close(); break; }
                                offset=0; end=*n;
                            }
                            if (state.session.closed || slot.rotating) break;
                            decoded=decoder.next(bytes.first(end).subspan(offset));
                            offset+=decoded.consumed;
                            if (decoded.status==DatagramStatus::incomplete) { offset=end; continue; }
                            if (decoded.status!=DatagramStatus::accepted) { state.session.close(); break; }
                            packet=DatagramView{address_view(decoded.destination),decoded.payload};
                        }
                        auto const& address=packet->destination;
                        if (address.family==ProxyAddressFamily::domain) { state.session.close(); break; }
                        UdpEndpoint source{address.family==ProxyAddressFamily::ipv4 ? std::uint8_t{4} : std::uint8_t{6},{},address.port};
                        std::ranges::copy(address.bytes,source.address.begin());
                        while (!state.session.closed && !slot.rotating && slot.authorization.classify(source)==UdpReplyAuthorization::pending) {
                            slot.auth_wake.clear();
                            if (slot.authorization.classify(source)!=UdpReplyAuthorization::pending) break;
                            auto [error]=slot.active_deadline ? co_await io::timeout(slot.auth_wake.wait(),*slot.active_deadline) : co_await slot.auth_wake.wait();
                            if (error && state.session.closed) break;
                        }
                        if (!state.session.closed && !slot.rotating && slot.authorization.accepts(source)) {
                            auto const reply=peer_address(source);
                            auto sr=try_send_reply_sync(state,replies,reply,packet->payload,true,slot.outbound);
                            if (sr==SyncReplyResult::failed || (sr==SyncReplyResult::need_async &&
                                !co_await send_reply(state,replies,reply,packet->payload,Clock::now()+300s,true,slot.outbound))) {
                                state.session.close(); break;
                            }
                        }
                    }
                }
                slot.reader_active=false; slot.reader_done.set();
                if (!slot.rotating || state.session.closed) { state.cancel(); co_return capy::results<>{}; }
            }
        } catch (...) { state.session.close(); state.cancel(); throw; }
        state.cancel(); co_return capy::results<>{};
    }
    template<class State>
    auto tunnel_download(State& state,std::size_t index) -> capy::task<capy::results<>> {
        return tunnel_download(state.association(),index,replies_for(state));
    }

    template<class State>
    auto timeout(State& state) -> capy::task<capy::results<>> {
        auto hook = [&]() noexcept { if constexpr (requires { state.wake_all(); }) state.wake_all(); };
        std::optional<std::stop_callback<decltype(hook)>> stop_cb;
        if constexpr (requires { state.session.stop; }) stop_cb.emplace(state.session.stop.get_token(), hook);
        while (!state.session.closed) {
            state.timeout_wake.clear();
            if (state.session.closed) break;
            auto now=Clock::now(); std::optional<Clock::time_point> next;
            auto clamp=[&](Clock::time_point tp) {if (!next || tp<*next) next=tp;};
            if (state.forwarding && state.forwarding->active_deadline) {
                if (now>=*state.forwarding->active_deadline) { state.session.close(); state.cancel(); break; }
                clamp(*state.forwarding->active_deadline);
            }
            if (state.resolving && !state.canceled) {
                if (now>=state.deadline) { state.canceled=true; if (state.session.cancel_dns) state.session.cancel_dns(state.session.dns_operation); }
                else clamp(state.deadline);
            }
            if (next) (void)co_await io::timeout(state.timeout_wake.wait(),*next);
            else if (auto [error]=co_await state.timeout_wake.wait(); error) break;
        }
        state.cancel(); co_return capy::results<>{};
    }
    // Three mandatory loops, at most one upload loop and one reader supervisor.
    // The number of actual tunnel readers is dynamic and independent of this list.
    using TaskGroup=containers::inplace_vector<capy::task<capy::results<>>,5>;

    auto join(TaskGroup&& tasks) -> capy::task<capy::results<>> {
        return capy::when_all(std::move(tasks));
    }

    template<class State>
    auto run(State& state,std::span<std::uint8_t const> initial={}) -> capy::task<capy::results<>> {
        TaskGroup tasks;
        if constexpr (!requires {state.incoming.native_packets;}) tasks.push_back(upload(state,initial));
        tasks.push_back(process(state));
        tasks.push_back(download(state.association(),replies_for(state)));
        tasks.push_back(timeout(state.association()));
        if (state.session.tunnel_factories && !state.session.tunnel_factories->empty())
            tasks.push_back(state.readers.run([&state](std::size_t index) {return tunnel_download(state,index);}));
        if constexpr (requires {state.incoming.native_packets; state.incoming.upload_task(state);})
            tasks.push_back(state.incoming.upload_task(state));
        return join(std::move(tasks));
    }
}
