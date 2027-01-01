import std;
import net.datagram_frame;
import net.packet_channel;
import plugin.vless.wire;
import plugin.vless.datagram;
import plugin.vless.association;
import net.stream_datagrams;
import net.udp_direct;
import platform.socket_options;
import net.udp_domain_cache;
import rules;
import capy;
import corosio;
#include "protocol/xudp_fixture.hpp"

namespace n=net;
namespace d=net::stream_datagrams;
namespace x=xudp_fixture;
namespace io = ::corosio;
using namespace std::chrono_literals;

struct Tunnel {
    capy::async_event release;
    bool entered=false,canceled=false,borrow_intact=false;
    auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
        entered=true;
        auto saved=std::vector<std::uint8_t>(bytes.begin(),bytes.end());
        (void)co_await release.wait();
        // Model a transport whose cancellation acknowledgement is delayed.
        // The caller must keep encoded bytes alive until this await returns.
        borrow_intact=std::ranges::equal(bytes,saved);
        co_return true;
    }
    auto cancel() noexcept -> void {canceled=true;}
};
struct Session {
    bool closed=false;
    void* dns_operation=nullptr;
    void (*cancel_dns)(void*) noexcept=nullptr;
    auto close() noexcept -> void {closed=true;}
};
struct State {
    struct Slot {std::optional<d::Clock::time_point> active_deadline;};
    Session session;
    Slot slot;
    Slot* forwarding=&slot;
    Tunnel tunnel;
    bool resolving=false,canceled=false;
    d::Clock::time_point deadline{};
    bool writer_done=false,write_failed=false,payload_live=false,held_until_release=false;
    capy::async_event timeout_wake, canceled_wake;
    auto cancel() noexcept -> void {tunnel.cancel(); canceled_wake.set(); timeout_wake.set();}
};

auto write_xudp(State& state) -> capy::task<capy::results<>> {
    auto* pointer=&state.tunnel;
    d::MultiplexStream<Tunnel*> stream{&pointer,&state.slot.active_deadline,&state.session.closed};
    net::PacketChannel client(stream, x::transport());
    std::vector<std::uint8_t> payload(128,0x5a);
    state.payload_live=true;
    struct Guard {bool& live;~Guard(){live=false;}} guard{state.payload_live};
    x::Address target{x::Family::ipv4,{127,0,0,1},4,443};
    state.slot.active_deadline=d::Clock::now()+10ms;
    state.timeout_wake.set();
    auto sent=co_await client.send(target,payload);
    // A transport success after expiry must not become a committed XUDP ID.
    state.write_failed=!sent;
    state.writer_done=true;
    co_return capy::results<>{};
}

auto release_after_timeout(State& state) -> capy::task<capy::results<>> {
    (void)co_await io::timeout(state.canceled_wake.wait(),d::Clock::now()+500ms);
    state.held_until_release=state.session.closed && state.tunnel.canceled &&
        state.tunnel.entered && state.payload_live && !state.writer_done;
    state.tunnel.release.set();
    co_return capy::results<>{};
}

auto supervised(State& state) -> capy::task<> {
    (void)co_await capy::when_all(write_xudp(state),d::timeout(state),release_after_timeout(state));
}

auto timeout_and_drain(bool uring) -> bool {
    auto context=io::make_io_context(uring);
    State state;state.slot.active_deadline=d::Clock::time_point::max();
    bool done=false,failed=false;
    capy::run_async(context.get_executor(),[&]{done=true;},[&](std::exception_ptr){failed=true;})(supervised(state));
    context.run_for(1s);
    auto completed=done;
    if(!done) {
        state.session.close();state.cancel();state.tunnel.release.set();
        context.run_for(100ms);
    }
    return completed && !failed && state.held_until_release && state.writer_done && state.write_failed &&
        !state.payload_live && state.tunnel.borrow_intact;
}

auto deferred_direct(bool uring) -> bool {
    auto ctx=io::make_io_context(uring);
    n::UdpSocket a,b,sender;
    if (!a.open() || !b.open() || !sender.open() ||
        !a.bind({4,{127,0,0,1},0}) || !b.bind({4,{127,0,0,1},0})) return false;
    auto dest=b.local_endpoint();
    if (!dest) return false;
    d::DirectSocketWait ready(ctx);
    bool active=false,delivered=false,done=false;
    auto listen=[&]() -> capy::task<> {
        auto [ec]=co_await ready.started();
        if (ec) co_return;
        active=true;
        std::array<std::uint8_t,32> bytes;
        while (co_await ready.wait(false)) {
            auto received=b.receive(bytes);
            if (!received) co_return;
            if (*received) { delivered=(**received).size==1 && bytes[0]==42; break; }
        }
        done=true;
    };
    capy::run_async(ctx.get_executor())(listen());
    ctx.poll();
    bool deferred=!active;
    ready.watch({a.native_handle(),-1});
    ctx.restart(); ctx.poll();
    // Add a readable second socket while the first wait is outstanding.
    std::array<std::uint8_t,1> payload{42};
    bool sent=sender.send(*dest,payload).has_value();
    ready.watch({a.native_handle(),b.native_handle()});
    ctx.restart(); ctx.run_for(1s);
    ready.stop();
    if (!done) { ctx.restart(); ctx.run_for(100ms); }
    if (!deferred || !active || !sent || !delivered || !done) return false;

    d::DirectSocketWait idle(ctx);
    bool released=false;
    auto cancel=[&]() -> capy::task<> {
        (void)co_await idle.started();
        released=!co_await idle.wait(false);
    };
    capy::run_async(ctx.get_executor())(cancel());
    ctx.restart(); ctx.poll();
    idle.stop();
    ctx.restart(); ctx.run_for(100ms);
    return released;
}

auto expired_direct() -> bool {
    auto policy=::rules::RouteProgram::compile_policy(std::span<::rules::ProgramRule const>{},0,2);
    if(!policy)return false;
    n::UdpSocket origin;
    if(!origin.open() || !origin.bind({4,{127,0,0,1},0}))return false;
    auto endpoint=origin.local_endpoint();if(!endpoint)return false;
    n::UdpDirect direct(*policy);
    n::UdpTarget target{n::UdpTargetKind::ipv4,std::span(endpoint->address).first(4),endpoint->port};
    std::array<std::uint8_t,3> data{1,2,3};
    auto denied=direct.send_selected(target,*endpoint,data,d::Clock::now()-1ms);
    if(denied)return false;
    auto error=std::get_if<std::error_code>(&denied.error());
    if(!error || *error!=std::errc::timed_out)return false;
    std::array<std::uint8_t,32> bytes{};
    auto empty=origin.receive(bytes);if(!empty || *empty)return false;
    // Rejection must release the pending authorization before retrying on
    // the same owner. Neither failed attempt may reach the loopback target.
    platform::SocketBinding binding;
    binding.protect_path="/dev/null/nexus-protect";
    n::UdpDirect protected_direct(*policy,&binding);
    auto ctx=io::make_io_context(false);
    bool closed=false, rolled_back=false;
    auto rejected=[&]() -> capy::task<> {
        for (int attempt=0;attempt!=2;++attempt) {
            if (!protected_direct.needs_protection(*endpoint)) co_return;
            auto result=co_await protected_direct.send_protected(ctx,target,*endpoint,data,d::Clock::now()+1s,closed);
            if (result || !std::holds_alternative<std::error_code>(result.error())) co_return;
        }
        rolled_back=true;
    };
    capy::run_async(ctx.get_executor())(rejected());
    ctx.run();
    empty=origin.receive(bytes);
    if (!rolled_back || !empty || *empty) return false;
    ctx.restart();
    if(!direct.send(target,*endpoint,data,nullptr,{},d::Clock::now()+1s))return false;
    d::DirectSocketWait ready(ctx);
    ready.watch({origin.native_handle(),-1});
    auto receive=[&]() -> capy::task<bool> {
        do {
            auto received=origin.receive(bytes);
            if (!received) co_return false;
            if (*received) co_return (**received).size==data.size() &&
                std::ranges::equal(std::span(bytes).first(data.size()),data);
        } while (co_await ready.wait(false));
        co_return false;
    };
    bool delivered=false;
    capy::run_async(ctx.get_executor(),[&](bool ok){delivered=ok;},[](std::exception_ptr) noexcept {})(receive());
    ctx.run_for(1s);
    ready.stop();
    if (!delivered) ctx.run_for(100ms);
    return delivered;
}

auto domain_cache_views() -> bool {
    n::UdpDomainCache cache;
    auto now=d::Clock::time_point{};
    int route=0;
    cache.sync_version(1,&route,1);
    std::vector<n::UdpEndpoint> peers{{4,{127,0,0,1},443},{4,{127,0,0,2},443}};
    auto const* data=peers.data();
    auto stored=cache.store("a.example",443,std::move(peers),now);
    if (stored.size()!=2 || stored.data()!=data) return false;
    (void)cache.store("b.example",443,{{4,{127,0,0,3},443}},now);
    auto hit=cache.lookup("A.EXAMPLE",443,now);
    if (hit.size()!=2 || hit.data()!=data || hit[1].address[3]!=2) return false;
    if (!cache.lookup("a.example",80,now).empty()) return false;
    cache.invalidate("a.example",443);
    if (!cache.lookup("a.example",443,now).empty()) return false;
    if (!cache.lookup("b.example",443,now+n::UdpDomainCache::kTtl).empty()) return false;
    for (auto [generation, network] : {std::pair{2,1},std::pair{2,2}}) {
        (void)cache.store("a.example",443,{{4,{127,0,0,4},443}},now);
        cache.sync_version(generation,&route,network);
        if (!cache.lookup("a.example",443,now).empty()) return false;
    }
    return true;
}

namespace {
    struct ReplyAccounting {
        struct Credit {
            ReplyAccounting* owner;
            auto submit() noexcept -> void { ++owner->submitted; }
            auto complete(std::size_t bytes) noexcept -> void { owner->completed+=bytes; }
        };
        bool closed=false;
        unsigned submitted=0;
        std::size_t completed=0,download=0,outbound=0;
        bool proxy=false;
        d::Clock::time_point touched{};
        auto reserve_principal_datagram(bool,std::size_t) -> std::optional<Credit> { return Credit{this}; }
        auto count_traffic(bool,std::size_t size,bool routed,std::size_t index) -> void {
            download+=size;
            proxy=routed;
            outbound=index;
        }
    };
    struct SyncTransport {
        d::ReplySendStatus status=d::ReplySendStatus::sent;
        auto send_packet(n::ProxyAddress const&,std::span<std::uint8_t const>) -> d::ReplySendStatus {
            return status;
        }
    };
    struct PacketTransport {
        d::ReplySendStatus status=d::ReplySendStatus::sent;
        auto send_packet(n::ProxyAddress const&,std::span<std::uint8_t const> payload) -> capy::task<d::ReplySendStatus> {
            co_await capy::yield_to_executor();
            co_return payload.size()==3 && payload.front()==42 ? status : d::ReplySendStatus::failed;
        }
    };
    struct MeteredTransport {
        static constexpr bool accounts_download=true;
        bool proxy=false;
        auto send_packet(n::ProxyAddress const&,std::span<std::uint8_t const>,bool routed) -> capy::task<bool> {
            proxy=routed;
            co_return true;
        }
    };
    struct FramedTransport {
        std::vector<std::uint8_t> expected;
        d::Clock::time_point deadline{};
        auto send(std::span<std::uint8_t const> frame,d::Clock::time_point until) -> capy::task<bool> {
            co_await capy::yield_to_executor();
            co_return until==deadline && std::ranges::equal(frame,expected);
        }
    };
    template<class Stream>
    struct ReplyOwner {
        ReplyAccounting session;
        Stream incoming;
        n::DatagramFraming framing{};
    };

    auto reply_paths() -> capy::task<bool> {
        n::ProxyAddress target{n::ProxyAddressFamily::ipv4,{192,0,2,9},4,53};
        std::array<std::uint8_t,3> data{42,7,8};
        auto until=d::Clock::now()+1s;
        ReplyOwner<SyncTransport> sync;
        static_assert(std::same_as<decltype(d::replies_for(sync)),d::SyncReplies<SyncTransport>>);
        if (d::try_send_reply_sync(sync,d::replies_for(sync),target,data,true,7)!=d::SyncReplyResult::sent ||
            sync.session.download!=3 || sync.session.outbound!=7 || !sync.session.proxy ||
            sync.session.touched==d::Clock::time_point{}) co_return false;
        sync.session.touched={};
        sync.incoming.status=d::ReplySendStatus::dropped;
        if (d::try_send_reply_sync(sync,d::replies_for(sync),target,data)!=d::SyncReplyResult::sent ||
            sync.session.download!=3 || sync.session.completed!=3 || sync.session.touched!=d::Clock::time_point{}) co_return false;
        ReplyOwner<PacketTransport> packet;
        ReplyOwner<FramedTransport> framed;
        static_assert(std::same_as<decltype(d::replies_for(packet)),decltype(d::replies_for(framed))>);
        if (!co_await d::send_reply(packet,d::replies_for(packet),target,data,until,true,11) ||
            packet.session.completed!=3 || packet.session.download!=3 || packet.session.outbound!=11) co_return false;
        packet.incoming.status=d::ReplySendStatus::dropped;
        if (!co_await d::send_reply(packet,d::replies_for(packet),target,data,until) ||
            packet.session.completed!=3 || packet.session.download!=3) co_return false;
        packet.incoming.status=d::ReplySendStatus::failed;
        if (co_await d::send_reply(packet,d::replies_for(packet),target,data,until)) co_return false;
        if (packet.session.submitted!=3 || packet.session.download!=3) co_return false;
        ReplyOwner<MeteredTransport> metered;
        if (!co_await d::send_reply(metered,d::replies_for(metered),target,data,until,true,3) ||
            !metered.incoming.proxy || metered.session.submitted || metered.session.download) co_return false;
        framed.incoming.expected=*n::encode_datagram(framed.framing,target,data);
        framed.incoming.deadline=until;
        if (!co_await d::send_reply(framed,d::replies_for(framed),target,data,until)) co_return false;
        co_return framed.session.download==3 && framed.session.completed==3 && !framed.session.proxy;
    }
}

auto main() -> int {
    auto ctx=io::make_io_context(false);
    bool replies=false;
    capy::run_async(ctx.get_executor(),[&](bool ok){ replies=ok; },[](std::exception_ptr) noexcept {})(reply_paths());
    ctx.run_for(1s);
    if (!replies) return 6;
    if(!expired_direct())return 1;
    if(!timeout_and_drain(false))return 2;
    if(io::has_uring && !timeout_and_drain(true))return 3;
    if (!domain_cache_views()) return 4;
    if (!deferred_direct(false) || (io::has_uring && !deferred_direct(true))) return 5;
    std::println("stream datagram deadline: domain cache ownership and invalidation, expired direct skip, late XUDP write rejection and payload held through cancellation acknowledgement passed");
}
