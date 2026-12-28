#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
import std;
import corosio;
import capy;
import dns.message;
import rules;
import shadowsocks.udp_dispatch;
import shadowsocks.udp_packet;
import shadowsocks.udp_sessions;
import ss_udp.ordered_route;
import ss_udp.listener_route;
import ss_udp.listener_ingress;
import ss_udp.receive_drain;
import ss_udp.response_resolve;
namespace s=shadowsocks;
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
        s::UdpRoutedServer server(std::move(*policy), 2, 2);
        s::UdpAccepted packet{};
        packet.source = {4, {127, 0, 0, 1}, 2222};
        s::UdpPeer v4{4, {192, 0, 2, 1}, 53};
        s::UdpPeer v6{6, {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}, 53};
        s::UdpPeer mapped{6, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 1}, 53};
        auto literal = [](s::UdpPeer const& peer) {
            Bytes address{static_cast<std::uint8_t>(peer.family == 4 ? 1 : 4)};
            auto size = peer.family == 4 ? 4 : 16;
            address.insert(address.end(), peer.address.begin(), peer.address.begin() + size);
            address.insert(address.end(), {0, 53});
            return address;
        };
        Bytes domain{3, 7, 'o', 'k', '.', 't', 'e', 's', 't', 0, 53};
        auto verify = [&](Bytes address, s::UdpPeer candidate, std::string_view host) {
            packet.packet.address = std::move(address);
            auto chosen = server.select_outbound(packet, candidate, nullptr, true);
            require(chosen && *chosen == dist->choose(8, host, true), "host-based UDP distribution");
            auto direct = server.select_outbound(packet, candidate, nullptr);
            require(!direct && direct.error() == s::UdpRouteError::unsupported, "direct-only route rejects tunnels");
        };
        verify(literal(v4), v4, "192.0.2.1");
        verify(literal(v6), v6, "2001:db8::2");
        verify(literal(mapped), v4, "::ffff:192.0.2.1");
        verify(domain, v4, "ok.test");
        rules::RuleSet not_ok{{{"not", "", {{"domain-suffix", "ok.test", {}}}}}, 2};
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
        for (Bytes const& malformed : {Bytes{}, Bytes{1, 1}, Bytes{3, 0, 0, 53}, Bytes{1, 127, 0, 0, 1, 0, 0}}) {
            packet.packet.address = malformed;
            require(!server.preflight(packet), "reject malformed or missing address");
        }
    }

    auto check_ingress() -> void {
        struct Owner { unsigned accepts = 0, retired = 0, canceled = 0; };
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
                }, [](void* raw, std::size_t) noexcept { ++static_cast<Owner*>(raw)->canceled; });
        };
        bind(first, 1);
        ingress.publish(1);
        ingress.route(key, 1, {}, {});
        bind(second, 2);
        ingress.route(key, 1, {}, {});
        ingress.publish(2);
        ingress.route(key, 2, {}, {});
        ingress.route(key, 1, {}, {});
        ingress.remove(&first);
        ingress.route(key, 2, {}, {});
        ingress.remove(&second);
        ingress.route(key, 2, {}, {});
        require(first.accepts == 2 && first.retired == 1 && first.canceled == 1 && second.accepts == 2,
            "cached endpoint follows publish, retirement and removal");
    }

    auto send_to(int fd, sockaddr_in const& address, std::span<std::uint8_t const> data) -> void {
        auto sent = ::sendto(fd, data.data(), data.size(), MSG_DONTWAIT,
            reinterpret_cast<sockaddr const*>(&address), sizeof(address));
        require(sent == static_cast<ssize_t>(data.size()), "loopback sendto");
    }

    auto check_drain(int fd, sockaddr_in const& address) -> void {
        for (std::uint8_t n = 0; n < 33; ++n) send_to(fd, address, Bytes(n == 7 ? 4096 : n, n));
        using Drainer = s::detail::ReadyDatagramDrainer;
        std::stop_source cancel;
        unsigned count = 0;
        auto receive = [&](std::span<std::uint8_t const> payload, s::UdpPeer peer) {
            require(peer.family == 4 && peer.port == ntohs(address.sin_port), "batch source");
            require(payload.size() == (count == 7 ? 4096 : count) &&
                std::ranges::all_of(payload, [&](auto b) { return b == count; }), "batch payload");
            ++count;
        };
#ifdef __linux__
        constexpr unsigned budget = 32;
#else
        constexpr unsigned budget = 16;
#endif
        require(Drainer::drain(fd, cancel, receive) && count == budget, "bounded first drain");
        cancel.request_stop();
        require(Drainer::drain(fd, cancel, receive) && count == budget, "canceled task leaves queue intact");
        std::stop_source next;
        for (unsigned i = 0; i < 3; ++i) require(Drainer::drain(fd, next, receive), "drain and would-block");
        require(count == 33, "successor drains exactly once");

        // Reentrant drains cannot overwrite a live packet. Idle listeners share
        // scratch storage again after their callbacks have returned.
        std::uintptr_t nested_storage=0;
        send_to(fd,address,Bytes(4096,0x31));
        auto outer = [&](std::span<std::uint8_t const> first,s::UdpPeer) {
            send_to(fd,address,Bytes(4096,0x42));
            require(Drainer::drain(fd,next,[&](std::span<std::uint8_t const> second,s::UdpPeer) {
                require(second.size()==4096 && second.front()==0x42 && second.data()!=first.data(),"nested drain isolated");
                nested_storage=reinterpret_cast<std::uintptr_t>(second.data());
            }),"nested drain");
            require(first.size()==4096 && first.front()==0x31 && first.back()==0x31,"outer packet retained");
        };
        require(Drainer::drain(fd,next,outer) && nested_storage,"nested callback executed");
        send_to(fd,address,Bytes(16384,0x53));
        bool reused=false;
        require(Drainer::drain(fd,next,[&](std::span<std::uint8_t const> payload,s::UdpPeer) {
            reused=payload.size()==16384 && payload.back()==0x53 &&
                reinterpret_cast<std::uintptr_t>(payload.data())==nested_storage;
        }) && reused,"subsequent drain reuses returned storage");
    }

    auto check_relay(int fd, s::UdpPeer target) -> void {
        s::UdpRelay relay(1, 1);
        std::array<std::uint8_t, 8> id{8};
        auto key = s::udp_detail::id_to_u64(id);
        Bytes original{0x31, 0x41, 0x59};
        require(relay.send(id, target, original).has_value(), "relay sends request");
        sockaddr_in back{};
        socklen_t size = sizeof(back);
        s::UdpRelay::ReceiveBuffer buffer;
        require(::recvfrom(fd, buffer.data(), buffer.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&back), &size) == 3,
            "backend receives request");
        send_to(fd, back, original);
        auto owned = relay.poll_session(key);
        require(owned && *owned && (**owned).payload == original, "owned session reply");
        Bytes large(16384, 0xa6);
        send_to(fd, back, large);
        auto borrowed = relay.poll_into(buffer);
        require(borrowed && *borrowed && (**borrowed).payload.data() == buffer.data() &&
            std::ranges::equal((**borrowed).payload, large), "round-robin borrowed reply");
        send_to(fd, back, {});
        auto empty = relay.poll_into(buffer, key);
        require(empty && *empty && (**empty).payload.empty() && (**owned).payload == original, "empty UDP reply");
        auto idle = relay.poll_into(buffer, key);
        require(idle && !*idle, "no packet on idle socket");
    }

    auto check_replies(int fd, s::UdpDispatcher& dispatcher, std::span<std::uint8_t const> key,
        s::UdpPacket const& request, Clock::time_point now) -> void {
        std::array<std::uint8_t, 16> buffer;
        sockaddr_in back{};
        socklen_t size = sizeof(back);
        require(::recvfrom(fd, buffer.data(), buffer.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&back), &size) == 3,
            "forwarded request");
        auto id = s::udp_detail::id_to_u64(request.session_id);
        s::UdpResponse output;
        for (unsigned i = 0; i < 3; ++i) {
            Bytes payload(128 + i, static_cast<std::uint8_t>(i));
            send_to(fd, back, payload);
            if (i == 0) {
                auto ready = dispatcher.poll_into(output, id, key, now, 1001);
                require(ready && *ready, "keyed reply");
            } else {
                auto reply = i == 1 ? dispatcher.poll(key, now, 1001) : dispatcher.poll_session(id, key, now, 1001);
                require(reply && *reply, "owned dispatcher reply");
                output = std::move(**reply);
            }
            auto opened = s::decode_udp_packet(key, s::UdpDirection::server, output.wire, 1001, request.session_id);
            require(opened && opened->payload == payload && opened->packet_id == i, "round trip and packet numbering");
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
        shadowsocks::UdpAccepted packet{};
        packet.packet.address = {1, 192, 0, 2, 1, 1, 187};
        packet.packet.payload = payload;
        packet.source = {4, {192, 0, 2, 2}, 1234};
        shadowsocks::detail::OrderedUdpRoute decision(packet, *program, {});
        auto result = decision.poll(true, 0);
        if (result.stop != shadowsocks::detail::OrderedUdpStop::route) return 99;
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
    check_drain(fd,addr);
    auto policy=::rules::Matcher::compile({{{"ip-cidr","192.0.2.0/24"},{"domain-suffix","blocked.example"}}});
    if (!policy) return 2;
    s::UdpDispatcher dispatcher(std::move(*policy),2,2,2,100);
    auto t=std::chrono::steady_clock::time_point{}; std::array<std::uint8_t,16> key{};
    auto port=ntohs(addr.sin_port);
    s::UdpPeer peer{4,{127,0,0,1},2222}, target{4,{127,0,0,1},port}, blocked{4,{192,0,2,1},port};
    check_relay(fd,target);
    s::UdpPacket packet{{1},0,1000,{}, {3,7,'o','k','.','t','e','s','t',static_cast<std::uint8_t>(port>>8),static_cast<std::uint8_t>(port)}, {1,2,3}};
    auto begin=[&](auto now,auto wall,auto deadline) {
        packet.timestamp=wall; auto wire=*s::encode_udp_packet(key,s::UdpDirection::client,packet,{}); ++packet.packet_id;
        return dispatcher.begin(key,wire,peer,now,wall,deadline);
    };
    auto op=begin(t,1000,t+10s); if (!op || dispatcher.pending()!=1 || op->address!=packet.address) return 3;
    auto deny_all=::rules::Matcher::compile({{{"ip-cidr","0.0.0.0/0"}}});
    if (!deny_all || dispatcher.replace_policy(std::move(*deny_all))) return 24;
    packet.payload[0]=9;
    auto second=begin(t,1000,t+10s);
    if (!second || begin(t,1000,t+10s).error()!=s::UdpDispatchError::full || !dispatcher.cancel(second->token)) return 4;
    auto const* held=dispatcher.pending_packet(op->token);
    require(held && held->packet.payload==Bytes{1,2,3},"canceling another packet preserves pending bytes");
    auto const* payload_storage=held->packet.payload.data();
    auto const* address_storage=held->packet.address.data();
    std::array<s::UdpPeer,2> candidates{blocked,target};
    if (!dispatcher.complete(op->token,candidates,t+1s) || dispatcher.pending()!=0) return 5;
    deny_all=::rules::Matcher::compile({{{"ip-cidr","0.0.0.0/0"}}});
    if (!deny_all || dispatcher.replace_policy(std::move(*deny_all))) return 25;
    if (dispatcher.complete(op->token,candidates,t+1s).error()!=s::UdpDispatchError::stale) return 6;
    check_replies(fd,dispatcher,key,packet,t+1s);
    std::array<std::uint8_t,16> buf{};
    op=begin(t+1s,1001,t+2s); if (!op) return 8;
    held=dispatcher.pending_packet(op->token);
    require(held && held->packet.address.data()==address_storage && held->packet.payload.data()==payload_storage &&
            held->packet.payload==packet.payload,"completed direct request storage is reclaimed");
    packet.payload[0]=8;
    auto concurrent=begin(t+1s,1001,t+2s);
    held=dispatcher.pending_packet(op->token);
    require(concurrent && held && held->packet.payload==Bytes{9,2,3} &&
            dispatcher.pending_packet(concurrent->token)->packet.payload==packet.payload,
            "recycled buffers remain exclusive while two packets wait");
    require(dispatcher.cancel(concurrent->token),"cancel concurrent packet");
    if (dispatcher.complete(op->token,candidates,t+2s).error()!=s::UdpDispatchError::timeout || dispatcher.pending()) return 9;
    op=begin(t+2s,1002,t+10s); if (!op || !dispatcher.cancel(op->token) || dispatcher.cancel(op->token)) return 10;
    op=begin(t+2s,1002,t+3s); if (!op) return 11;
    auto expired=dispatcher.expire(t+3s,1003); if (!expired || *expired!=1 || dispatcher.pending()) return 12;
    packet.address={3,15,'b','l','o','c','k','e','d','.','e','x','a','m','p','l','e',static_cast<std::uint8_t>(port>>8),static_cast<std::uint8_t>(port)};
    if (begin(t+3s,1003,t+5s).error()!=s::UdpDispatchError::route || dispatcher.pending()) return 13;
    packet.timestamp=1003;auto ordered_wire=*s::encode_udp_packet(key,s::UdpDirection::client,packet,{});++packet.packet_id;
    auto ordered=dispatcher.begin_ordered(key,ordered_wire,peer,t+3s,1003,t+5s);
    if(!ordered || !dispatcher.pending_packet(ordered->token) || dispatcher.pending_packet(ordered->token)->packet.payload!=packet.payload)return 26;
    auto wrong=target;wrong.port=port+1;
    std::array wrong_candidate{wrong};
    if(dispatcher.complete_selected(ordered->token,wrong_candidate,t+3s).error()!=s::UdpDispatchError::no_candidate || dispatcher.pending_packet(ordered->token))return 27;
    ordered_wire=*s::encode_udp_packet(key,s::UdpDirection::client,packet,{});++packet.packet_id;
    ordered=dispatcher.begin_ordered(key,ordered_wire,peer,t+3s,1003,t+5s);
    std::array<s::UdpPeer,65> late_target;
    late_target.fill(wrong);
    late_target.back()=target;
    if(!ordered || !dispatcher.complete_selected(ordered->token,late_target,t+3s) ||
        dispatcher.pending_packet(ordered->token) || recv(fd,buf.data(),buf.size(),MSG_DONTWAIT)!=3)return 28;
    packet.address={3,7,'o','k','.','t','e','s','t',static_cast<std::uint8_t>(port>>8),static_cast<std::uint8_t>(port)};
    op=begin(t+3s,1003,t+200s); if (!op) return 14;
    expired=dispatcher.expire(t+66s,1066); if (!expired || dispatcher.sockets()!=0) return 15;
    packet.packet_id=0; auto replacement=begin(t+66s,1066,t+70s); if (!replacement) return 16;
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
    s::UdpDispatcher tiny(std::move(*empty),1,1,2,13);
    packet.timestamp=2000; auto oversized=*s::encode_udp_packet(key,s::UdpDirection::client,packet,{});
    if (tiny.begin(key,oversized,peer,t,2000,t+5s).error()!=s::UdpDispatchError::full || tiny.pending()) return 23;
    ::close(fd);
    std::println("SS-2022 UDP bounded dispatch passed");
}
