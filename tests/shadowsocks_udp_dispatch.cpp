#include <arpa/inet.h>
#include <sys/socket.h>
#ifdef __linux__
#include <sys/un.h>
#include <cstdlib>
#endif
#include <unistd.h>
import std;
import corosio;
import capy;
import dns.message;
import rules;
import relay.plugin_keys;
import net.udp_flow_dispatch;
import net.datagram_frame;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.directory;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.client;
import plugin.shadowsocks.listener;
import plugin.shadowsocks.packets;
import platform.socket_options;
import net.udp_runtime.ordered_route;
import net.udp_runtime.listener_route;
import net.udp_runtime.listener_ingress;
import net.udp_runtime.receive_drain;
import net.udp_runtime.response_resolve;
#include "support/shadowsocks_packets.hpp"
#include "support/shadowsocks_dispatch.hpp"
namespace s = net::udp_flow;
using namespace std::chrono_literals;
namespace {
    using Bytes = std::vector<std::uint8_t>;
    using Clock = std::chrono::steady_clock;

    auto require(bool ok, std::string_view message) -> void {
        if (!ok) {
            std::cerr << "SS UDP dispatch failure: " << message << '\n';
            std::exit(1);
        }
    }

    auto check_reply_retirement() -> void {
        using Sink = s::detail::UdpTunnelReplySink;
        using Result = s::detail::UdpTunnelReplyResult;
        auto ctx = corosio::make_io_context(false);
        s::UdpSessionHandle session{};
        std::array<std::uint8_t, 1> payload{42};
        Result status = Result::busy;
        int attempts = 0;
        auto queue = [&](auto const& handle, s::UdpPeer, std::span<std::uint8_t const> bytes, std::size_t outbound) {
            require(&handle == &session && bytes.data() == payload.data() && outbound == 7, "reply metadata");
            ++attempts;
            return status;
        };
        Sink retiring(queue), surviving(queue);
        Sink::Link reader, idle, other;
        auto interrupt = [](Sink::Link& link) noexcept { link.interrupt(); };
        reader.attach(retiring, interrupt);
        idle.attach(retiring, [](Sink::Link& link) noexcept { link.detach(); });
        other.attach(surviving, interrupt);
        Clock::time_point touched{};
        std::optional<bool> result;
        auto send = [&](Sink::Link& link) -> capy::task<> {
            result = co_await link.deliver(session, {}, payload, 7, touched);
        };
        auto start = [&](Sink::Link& link) {
            result.reset();
            ctx.restart();
            capy::run_async(ctx.get_executor())(send(link));
            ctx.poll();
        };

        start(reader);
        require(!result && attempts == 1, "full reply queue waits");
        retiring.space.set();
        ctx.poll();
        require(!result && attempts == 2, "another sender took the free slot");
        status = Result::delivered;
        retiring.space.set();
        ctx.poll();
        require(result == true && attempts == 3 && touched != Clock::time_point{}, "reply resumes on space");

        status = Result::busy;
        start(reader);
        reader.interrupt();
        ctx.poll();
        require(result == false && attempts == 4, "rotation interrupts a blocked reader");
        reader.resume_replies();
        start(reader);
        retiring.stop();
        require(!retiring.drained(), "listener holds outstanding completions");
        ctx.poll();
        require(result == false && attempts == 5, "retired listener cannot retry");
        reader.detach();
        require(retiring.drained() && !surviving.drained(), "retire only the affected listener");

        status = Result::dropped;
        start(other);
        require(result == true && attempts == 6, "unrelated listener keeps receiving");
        status = Result::busy;
        start(other);
        status = Result::error;
        surviving.space.set();
        ctx.poll();
        require(result == false && attempts == 8, "send error terminates without waiting");
    }

    auto check_routes() -> void {
        auto policy = rules::RouteProgram::compile_policy(std::span<rules::ProgramRule const>{}, 8, 9);
        require(policy.has_value(), "compile distribution");
        auto dist = std::make_shared<rules::OutboundDistribution>();
        dist->physical_count = 8;
        dist->groups = {{2, 3, 4, 5, 6, 7}};
        policy->set_distribution(dist);
        s::UdpRoutedServer server(std::move(*policy), 2, 2, nullptr, {ss_test::sessions(ss2022::Block{}, 2)});
        s::UdpAccepted packet{};
        packet.source = {4, {127, 0, 0, 1}, 2222};
        s::UdpPeer v4{4, {192, 0, 2, 1}, 53};
        s::UdpPeer v6{6, {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}, 53};
        s::UdpPeer mapped{6, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 1}, 53};
        using Family = net::ProxyAddressFamily;
        auto literal = [](s::UdpPeer const& peer) {
            net::ProxyAddress address;
            address.family = peer.family == 4 ? Family::ipv4 : Family::ipv6;
            address.length = peer.family == 4 ? 4 : 16;
            address.port = peer.port;
            std::copy_n(peer.address.begin(), address.length, address.bytes.begin());
            return address;
        };
        net::ProxyAddress domain{Family::domain, {'o', 'k', '.', 't', 'e', 's', 't'}, 7, 53};
        auto verify = [&](net::ProxyAddress const& address, s::UdpPeer candidate, std::string_view host) {
            packet.packet.address = address;
            auto chosen = server.select_outbound(packet, candidate, nullptr, true);
            require(chosen && *chosen == dist->choose(8, host, true), "host-based UDP distribution");
            auto direct = server.select_outbound(packet, candidate, nullptr);
            require(!direct && direct.error() == s::UdpRouteError::unsupported, "direct-only route rejects tunnels");
        };
        verify(literal(v4), v4, "192.0.2.1");
        verify(literal(v6), v6, "2001:db8::2");
        verify(literal(mapped), v4, "::ffff:192.0.2.1");
        verify(domain, v4, "ok.test");
        rules::RuleSet not_ok{{{"not", "", {{"domain-suffix", "ok.test", {}}}}}};
        auto block = rules::RouteProgram::compile_policy(
            std::array{rules::ProgramRule{not_ok, {rules::ProgramActionKind::route, 1}}}, 0, 2);
        require(block && server.select_outbound(packet, v4, &*block) == 0, "domain override");
        for (auto const& candidate : {v4, v6, mapped}) {
            packet.packet.address = literal(candidate);
            auto denied = server.select_outbound(packet, candidate, &*block);
            require(!denied && denied.error() == s::UdpRouteError::blocked, "negated domain blocks numeric target");
        }
        require(server.validate_selected(packet, mapped) == v4, "mapped literal canonicalization");
        require(!server.validate_selected(packet, v6), "mismatched candidate");
        auto matcher = rules::Matcher::compile({{{"ip-cidr", "192.0.2.0/24"}}});
        require(matcher.has_value(), "compile mapped matcher");
        server.replace_policy(std::move(*matcher));
        auto denied = server.select_outbound(packet, v4, nullptr);
        require(!denied && denied.error() == s::UdpRouteError::blocked, "mapped literal matches IPv4");
        for (auto const& malformed : {net::ProxyAddress{}, net::ProxyAddress{Family::ipv4, {1}, 1, 53},
                net::ProxyAddress{Family::domain, {}, 0, 53}, net::ProxyAddress{Family::ipv4, {127, 0, 0, 1}, 4, 0}}) {
            packet.packet.address = malformed;
            require(!server.preflight(packet), "reject malformed or missing address");
        }
    }

    auto check_ingress() -> void {
        struct Owner {
            unsigned accepts = 0, retired = 0;
            s::detail::UdpListenerIngress::Registration slot{std::stop_source{}};
        };
        Owner first, second;
        s::detail::UdpListenerIngress ingress;
        auto ep = corosio::endpoint(corosio::ipv4_address::loopback(), 12000);
        auto key = ingress.make_endpoint_key(ep);
        auto bind = [&](Owner& owner, std::uint64_t generation) {
            ingress.add(ep, generation, 0, &owner, 0, nullptr,
                [](void* raw, std::size_t, std::span<std::uint8_t const>, s::UdpPeer, bool active,
                    std::optional<s::UdpRequestIdentity>) {
                    auto& state = *static_cast<Owner*>(raw);
                    if (active) ++state.accepts;
                    else ++state.retired;
                    return true;
                }, owner.slot);
        };
        bind(first, 1);
        ingress.publish(1);
        ingress.route(key, 1, {}, {});
        bind(second, 2);
        ingress.route(key, 1, {}, {});
        ingress.publish(2);
        ingress.route(key, 2, {}, {});
        ingress.route(key, 1, {}, {});
        ingress.remove({&first.slot, 1});
        ingress.route(key, 2, {}, {});
        ingress.remove({&second.slot, 1});
        ingress.route(key, 2, {}, {});
        require(first.accepts == 2 && first.retired == 1 && first.slot.receiver.stop_requested() && !second.slot.receiver.stop_requested() && second.accepts == 2,
            "cached endpoint follows publish, retirement and removal");
    }

#ifdef __linux__
    auto check_protected(int fd,s::UdpPeer target) -> void {
        char base[]="/tmp/nx-ss-XXXXXX";
        require(::mkdtemp(base)!=nullptr,"control directory");
        platform::SocketBinding binding;
        binding.protect_path=std::string(base)+"/socket";
        int bridge=::socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
        sockaddr_un path{}; path.sun_family=AF_UNIX;
        std::ranges::copy(binding.protect_path,path.sun_path);
        require(bridge>=0 && !::bind(bridge,reinterpret_cast<sockaddr*>(&path),sizeof(path)) && !::listen(bridge,4),"control socket");
        auto ctx=corosio::make_io_context(false);
        auto policy=rules::Matcher::compile({});
        ss2022::Block key{};
        ss_test::PacketCodec codec(key);
        s::UdpDispatcher d(std::move(*policy),8,4,3,1024,&binding,{ss_test::sessions(key,8)});
        d.attach_direct(ctx);
        std::size_t sent=0;
        d.observe_traffic({&sent,nullptr,[](void* p,s::UdpSessionHandle,bool,std::size_t n,std::size_t) noexcept {
            *static_cast<std::size_t*>(p)+=n;
        }});
        auto run_until=[&](auto ready) {
            auto deadline=Clock::now()+2s;
            do { ctx.restart(); ctx.poll(); if (ready()) return; } while (Clock::now()<deadline);
            require(false,"protection completion timeout");
        };
        auto control=[&] {
            int conn=-1;
            run_until([&] { return (conn=::accept4(bridge,nullptr,nullptr,SOCK_NONBLOCK|SOCK_CLOEXEC))>=0; });
            std::uint8_t request=0;
            run_until([&] { return ::recv(conn,&request,1,MSG_DONTWAIT)==1; });
            require(request==1 && ::recv(fd,&request,1,MSG_DONTWAIT)<0,"no UDP before ACK");
            return conn;
        };
        auto answer=[](int conn,std::uint8_t ack) {
            require(::send(conn,&ack,1,MSG_NOSIGNAL)==1,"protection reply");
            ::close(conn);
        };
        auto submit=[&](std::uint8_t id,std::uint8_t value,bool ordered=false) {
            Bytes address{1,127,0,0,1,static_cast<std::uint8_t>(target.port>>8),static_cast<std::uint8_t>(target.port)};
            auto wire=codec.encode({id,value,1000,address,{&value,1}});
            auto now=Clock::now();
            auto item=d.begin_listener(*wire,target,now,1000,now+5s,nullptr,{},ordered);
            require(item.has_value(),"authenticated packet");
            s::UdpSessionHandle handle{item->packet.packet.session_id,item->packet.generation,item->packet.owner};
            std::array candidates{s::UdpPeer{},target};
            auto done=ordered ? d.complete_selected(item->token,candidates,now,now+1s) : d.complete(item->token,candidates,now);
            require(done.has_value(),"ordered and indexed protected dispatch");
            return handle;
        };
        std::uint8_t value=0;
        submit(1,1); int a=control();
        submit(1,2,true); submit(2,3); int b=control();
        require(d.pending()==3 && !sent,"pending sends retained without accounting");
        answer(b,0);
        run_until([&] {return sent==1;});
        require(::recv(fd,&value,1,MSG_DONTWAIT)==1 && value==3,"independent protected session");
        answer(a,1);
        run_until([&] {return d.direct_drained();});
        require(!d.pending() && d.sockets()==1 && sent==1,"denial drops queued batch");
        submit(1,4); a=control(); submit(1,5,true); answer(a,0);
        run_until([&] {return d.direct_drained();});
        submit(1,6);
        for (int i=4;i<=6;++i) require(::recv(fd,&value,1,MSG_DONTWAIT)==1 && value==i,"protected FIFO and ready reuse");
        auto retired=submit(3,7); a=control();
        require(d.retire(retired,Clock::now()),"retire awaiting socket");
        submit(4,8,true); b=control(); d.close_relays();
        run_until([&] {return d.direct_drained();});
        require(!d.pending() && !d.sockets() && sent==4 && ::recv(fd,&value,1,MSG_DONTWAIT)<0,"cancel and drain");
        ::close(a); ::close(b); ::close(bridge); ::unlink(path.sun_path); ::rmdir(base);
    }
#endif
    auto check_replies(int fd, s::UdpDispatcher& dispatcher, std::span<std::uint8_t const> key,
        ss2022::Packet const& request, Clock::time_point now) -> void {
        std::array<std::uint8_t, 16> buffer;
        sockaddr_in back{};
        socklen_t size = sizeof(back);
        require(::recvfrom(fd, buffer.data(), buffer.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&back), &size) == 3,
            "forwarded request");
        auto id = request.session;
        ss_test::PacketCodec codec(key);
        s::UdpResponse output;
        for (unsigned i = 0; i < 3; ++i) {
            Bytes payload(128 + i, static_cast<std::uint8_t>(i));
            ss_test::send_to(fd, back, payload, require);
            if (i == 0) {
                auto ready = dispatcher.poll_into(output, id, now, 1001);
                require(ready && *ready, "keyed reply");
            } else {
                auto reply = i == 1 ? dispatcher.poll(now, 1001) : dispatcher.poll_session(id, now, 1001);
                require(reply && *reply, "owned dispatcher reply");
                output = std::move(**reply);
            }
            Bytes scratch(output.wire.size());
            auto opened = codec.read(output.wire, scratch, 1001, id);
            require(opened && std::ranges::equal(opened->payload, payload) && opened->number == i, "round trip and packet numbering");
        }
    }

    auto sniff_outbound(std::vector<std::uint8_t> const& payload, std::uint32_t mask) -> std::size_t {
        using enum rules::ProgramActionKind;
        std::array program_rules{
            rules::ProgramRule{{}, {.kind = sniff, .sniff_protocols = mask}},
            rules::ProgramRule{{{{"client", "tailscale"}}}, {route, 1}},
            rules::ProgramRule{{{{"protocol", "wireguard"}}}, {route, 2}},
        };
        auto program = rules::RouteProgram::compile(program_rules, 3);
        if (!program) return 99;
        s::UdpAccepted packet{};
        packet.packet.address = {net::ProxyAddressFamily::ipv4, {192, 0, 2, 1}, 4, 443};
        packet.packet.payload = payload;
        packet.source = {4, {192, 0, 2, 2}, 1234};
        s::detail::OrderedUdpRoute decision(packet, *program, {});
        auto result = decision.poll(true, 0);
        if (result.stop != s::detail::OrderedUdpStop::route) return 99;
        return result.outbound;
    }
}

int main() {
    auto primary = corosio::endpoint(corosio::ipv4_address::loopback(), 53);
    s::detail::UdpUpstreams upstreams(primary);
    require(upstreams.endpoints.data() == &primary && upstreams.resolved.empty(), "borrow static DNS upstream");
    std::array<dns::Address, 67> addresses{};
    for (auto& address : addresses) address.size = 4;
    addresses.back().size = 16;
    addresses.back().bytes[15] = 1;
    require(upstreams.replace(addresses, 5353) && upstreams.endpoints.size() == addresses.size() &&
        upstreams.endpoints.back() == corosio::endpoint(corosio::ipv6_address::loopback(), 5353),
        "keep the entire dynamic IPv4 and IPv6 list");
    addresses.back().size = 8;
    require(!upstreams.replace(addresses, 53) && upstreams.endpoints.empty(), "reject a partial upstream list");
    check_reply_retirement();
    check_routes();
    check_ingress();
    std::vector<std::uint8_t> disco{'T', 'S', 0xf0, 0x9f, 0x92, 0xac};
    disco.resize(62);
    auto wg_only = rules::protocol_mask(rules::Protocol::wireguard);
    if (sniff_outbound(disco, 0) != 1 || sniff_outbound(disco, wg_only) != 0) return 91;
    std::vector<std::uint8_t> handshake(148);
    handshake[0] = 1;
    if (sniff_outbound(handshake, wg_only) != 2) return 92;

    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0); sockaddr_in addr{};
    addr.sin_family=AF_INET; addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if (fd<0 || bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))) return 1;
    socklen_t len=sizeof(addr); getsockname(fd,reinterpret_cast<sockaddr*>(&addr),&len);
    ss_test::check_drain(fd,addr,require);
    auto policy=::rules::Matcher::compile({{{"ip-cidr","192.0.2.0/24"},{"domain-suffix","blocked.example"}}});
    if (!policy) return 2;
    auto t=std::chrono::steady_clock::time_point{}; ss2022::Block key{};
    ss_test::PacketCodec codec(key);
    s::UdpDispatcher dispatcher(std::move(*policy),2,2,2,100,nullptr,{ss_test::sessions(key,2)});
    auto port=ntohs(addr.sin_port);
    s::UdpPeer peer{4,{127,0,0,1},2222}, target{4,{127,0,0,1},port}, blocked{4,{192,0,2,1},port};
    ss_test::check_relay(fd,target,require);
#ifdef __linux__
    check_protected(fd,target);
#endif
    Bytes address{3,7,'o','k','.','t','e','s','t',static_cast<std::uint8_t>(port>>8),static_cast<std::uint8_t>(port)};
    Bytes payload{1,2,3};
    ss2022::Packet packet{1,0,1000,address,payload};
    auto begin=[&](auto now,auto wall,auto deadline) {
        packet.time=wall; auto wire=*codec.encode(packet); ++packet.number;
        return dispatcher.begin(wire,peer,now,wall,deadline);
    };
    auto op=begin(t,1000,t+10s); if (!op || dispatcher.pending()!=1 ||
        op->address != net::parse_proxy_address(address, net::AddressWire::socks).address) return 3;
    auto deny_all=::rules::Matcher::compile({{{"ip-cidr","0.0.0.0/0"}}});
    if (!deny_all || dispatcher.replace_policy(std::move(*deny_all))) return 24;
    payload[0]=9;
    auto second=begin(t,1000,t+10s);
    if (!second || begin(t,1000,t+10s).error()!=s::UdpDispatchError::full || !dispatcher.cancel(second->token)) return 4;
    auto const* held=dispatcher.pending_packet(op->token);
    require(held && held->packet.payload==Bytes{1,2,3},"canceling another packet preserves pending bytes");
    auto const* payload_storage=held->packet.payload.data();
    std::array<s::UdpPeer,2> candidates{blocked,target};
    if (!dispatcher.complete(op->token,candidates,t+1s) || dispatcher.pending()!=0) return 5;
    deny_all=::rules::Matcher::compile({{{"ip-cidr","0.0.0.0/0"}}});
    if (!deny_all || dispatcher.replace_policy(std::move(*deny_all))) return 25;
    if (dispatcher.complete(op->token,candidates,t+1s).error()!=s::UdpDispatchError::stale) return 6;
    check_replies(fd,dispatcher,key,packet,t+1s);
    std::array<std::uint8_t,16> buf{};
    op=begin(t+1s,1001,t+2s); if (!op) return 8;
    held=dispatcher.pending_packet(op->token);
    require(held && held->packet.payload.data()==payload_storage &&
            held->packet.payload==payload,"completed direct request storage is reclaimed");
    payload[0]=8;
    auto concurrent=begin(t+1s,1001,t+2s);
    held=dispatcher.pending_packet(op->token);
    require(concurrent && held && held->packet.payload==Bytes{9,2,3} &&
            dispatcher.pending_packet(concurrent->token)->packet.payload==payload,
            "recycled buffers remain exclusive while two packets wait");
    require(dispatcher.cancel(concurrent->token),"cancel concurrent packet");
    if (dispatcher.complete(op->token,candidates,t+2s).error()!=s::UdpDispatchError::timeout || dispatcher.pending()) return 9;
    op=begin(t+2s,1002,t+10s); if (!op || !dispatcher.cancel(op->token) || dispatcher.cancel(op->token)) return 10;
    op=begin(t+2s,1002,t+3s); if (!op) return 11;
    auto expired=dispatcher.expire(t+3s,1003); if (!expired || *expired!=1 || dispatcher.pending()) return 12;
    address={3,15,'b','l','o','c','k','e','d','.','e','x','a','m','p','l','e',static_cast<std::uint8_t>(port>>8),static_cast<std::uint8_t>(port)};
    packet.address = address;
    if (begin(t+3s,1003,t+5s).error()!=s::UdpDispatchError::route || dispatcher.pending()) return 13;
    packet.time=1003;auto ordered_wire=*codec.encode(packet);++packet.number;
    auto ordered=dispatcher.begin_ordered(ordered_wire,peer,t+3s,1003,t+5s);
    if(!ordered || !dispatcher.pending_packet(ordered->token) || dispatcher.pending_packet(ordered->token)->packet.payload!=payload)return 26;
    auto wrong=target;wrong.port=port+1;
    std::array wrong_candidate{wrong};
    if(dispatcher.complete_selected(ordered->token,wrong_candidate,t+3s).error()!=s::UdpDispatchError::no_candidate || dispatcher.pending_packet(ordered->token))return 27;
    ordered_wire=*codec.encode(packet);++packet.number;
    ordered=dispatcher.begin_ordered(ordered_wire,peer,t+3s,1003,t+5s);
    std::array<s::UdpPeer,65> late_target;
    late_target.fill(wrong);
    late_target.back()=target;
    if(!ordered || !dispatcher.complete_selected(ordered->token,late_target,t+3s) ||
        dispatcher.pending_packet(ordered->token) || recv(fd,buf.data(),buf.size(),MSG_DONTWAIT)!=3)return 28;
    address={3,7,'o','k','.','t','e','s','t',static_cast<std::uint8_t>(port>>8),static_cast<std::uint8_t>(port)};
    packet.address = address;
    op=begin(t+3s,1003,t+200s); if (!op) return 14;
    expired=dispatcher.expire(t+66s,1066); if (!expired || dispatcher.sockets()!=0) return 15;
    packet.number=0; auto replacement=begin(t+66s,1066,t+70s); if (!replacement) return 16;
    if (dispatcher.complete(op->token,candidates,t+66s).error()!=s::UdpDispatchError::session || dispatcher.sockets()!=0) return 17;
    if (!dispatcher.complete(replacement->token,candidates,t+66s) || recv(fd,buf.data(),buf.size(),MSG_DONTWAIT)!=3) return 18;
    op=begin(t+66s,1066,t+70s); if (!op) return 19;
    late_target.fill(blocked);
    late_target.back()=target;
    if (!dispatcher.complete(op->token,late_target,t+66s) || dispatcher.pending() ||
        recv(fd,buf.data(),buf.size(),MSG_DONTWAIT)!=3) return 20;
    if (begin(t+65s,1065,t+70s).error()!=s::UdpDispatchError::time_reversed) return 21;
    auto later=begin(t+66s,1066,t+80s);
    auto earlier=begin(t+66s,1066,t+68s);
    if (!later || !earlier || !dispatcher.expire(t+67s,1067) || dispatcher.pending()!=2) return 29;
    if (!dispatcher.expire(t+68s,1068) || dispatcher.pending()!=1 || dispatcher.cancel(earlier->token)) return 30;
    if (!dispatcher.cancel(later->token) || dispatcher.cancel(later->token) || dispatcher.pending()) return 31;
    auto empty=::rules::Matcher::compile({}); if (!empty) return 22;
    s::UdpDispatcher tiny(std::move(*empty),1,1,2,13,nullptr,{ss_test::sessions(key,1)});
    packet.time=2000; auto oversized=*codec.encode(packet);
    if (tiny.begin(oversized,peer,t,2000,t+5s).error()!=s::UdpDispatchError::full || tiny.pending()) return 23;
    ::close(fd);
    std::println("SS-2022 UDP bounded dispatch passed");
}
