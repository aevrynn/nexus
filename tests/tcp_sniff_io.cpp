import std;
import sniff.tcp;
import sniff.tcp_io;
import sniff.route_tcp;
import rules;
import capy;
import corosio;

namespace s=sniff;
namespace c = ::capy;
namespace io = ::corosio;
using Clock=std::chrono::steady_clock;
using namespace std::chrono_literals;

auto exercise(io::local_stream_socket& reader,io::local_stream_socket& writer,bool& passed) -> c::task<> {
    std::array<std::uint8_t,1024> after{};
    s::TcpSniffer sniff;
    std::string_view first="GET / HTTP/1.1\r\nHost: ";
    auto [write_error,written]=co_await writer.write_some(c::const_buffer(first.data(),first.size()));
    if(write_error || written!=first.size())co_return;
    auto result=co_await s::read_tcp_sniff(reader,sniff,Clock::now()+20ms);
    if(result.stop!=s::TcpReadStop::deadline || result.sniff.status!=s::TcpStatus::need_more ||
       !std::ranges::equal(sniff.wire(),first))co_return;
    std::string_view remainder="site.example\r\n\r\nbody";
    auto [error,count]=co_await writer.write_some(c::const_buffer(remainder.data(),remainder.size()));
    if(error || count!=remainder.size())co_return;
    auto [read_error,size]=co_await io::timeout(reader.read_some(c::mutable_buffer(after.data(),after.size())),Clock::now()+1s);
    if(read_error || size!=remainder.size() || !std::ranges::equal(std::span(after).first(size),remainder))co_return;
    std::string_view full="GET / HTTP/1.1\r\nHost: site.example\r\n\r\nbody";
    auto [second_error,second_size]=co_await writer.write_some(c::const_buffer(full.data(),full.size()));
    if(second_error || second_size!=full.size())co_return;
    s::TcpSniffer classified;
    auto second=co_await s::read_tcp_sniff(reader,classified,Clock::now()+1s);
    auto kept=classified.wire();
    if(second.stop!=s::TcpReadStop::classified || second.sniff.status!=s::TcpStatus::matched ||
        second.sniff.domain!="site.example" || kept.size()>full.size() ||
        !std::ranges::equal(kept,full.substr(0,kept.size())))co_return;
    auto offset=kept.size();
    while(offset<full.size()) {
        auto [tail_error,tail_size]=co_await io::timeout(reader.read_some(c::mutable_buffer(after.data(),after.size())),Clock::now()+1s);
        if(tail_error || !tail_size || tail_size>full.size()-offset ||
            !std::ranges::equal(std::span(after).first(tail_size),full.substr(offset,tail_size)))co_return;
        offset+=tail_size;
    }
    passed=true;
}

auto canceled(io::local_stream_socket& reader,bool& passed) -> c::task<> {
    s::TcpSniffer sniff(64);
    auto result=co_await s::read_tcp_sniff(reader,sniff,Clock::now()+1s);
    passed=result.stop==s::TcpReadStop::canceled && sniff.wire().empty() && reader.is_open();
}

auto route(io::local_stream_socket& reader,io::local_stream_socket& writer,bool& passed) -> c::task<> {
    namespace r = ::rules;
    std::vector<r::ProgramRule> rules{
        {r::RuleSet{},{r::ProgramActionKind::sniff}},
        {r::RuleSet{{{"domain","site.example"}}},{r::ProgramActionKind::route,1},r::DomainSource::sniffed},
        {r::RuleSet{},{r::ProgramActionKind::reject}}
    };
    auto program=r::RouteProgram::compile(rules,2);if(!program)co_return;
    r::ProgramCursor cursor;r::ProgramInput input{.network=r::Network::tcp};
    s::TcpSniffer sniff;
    std::string_view request="GET / HTTP/1.1\r\nHost: site.example\r\n\r\nbody";
    auto [error,size]=co_await writer.write_some(c::const_buffer(request.data(),request.size()));
    if(error || size!=request.size())co_return;
    auto result=co_await s::run_tcp_route(*program,cursor,input,reader,sniff,Clock::now()+1s,false);
    if(result.stop!=s::RouteTcpStop::terminal || !result.step || result.step->action.kind!=r::ProgramActionKind::route ||
       result.step->action.outbound!=1 || input.sniffed_domain!="site.example" ||
       !std::ranges::equal(sniff.wire(),request.substr(0,sniff.wire().size())))co_return;

    // Narrow the first action, then let the default action reconsider the same prefix.
    auto restricted=rules.front(), repeated_default=rules.front();
    restricted.action.sniff_protocols=r::protocol_mask(r::Protocol::tls);
    rules.front().action.sniff_override_destination=true;
    rules.insert(rules.begin(),{restricted,repeated_default});
    auto repeated=r::RouteProgram::compile(rules,2);if(!repeated)co_return;
    auto bytes=std::span(reinterpret_cast<std::uint8_t const*>(request.data()),request.size());
    auto const header_size=request.size()-4;
    for (auto prefix_size : {request.size(),std::size_t{8}}) {
        r::ProgramCursor next;
        r::ProgramInput metadata{.port=80,.network=r::Network::tcp};
        s::TcpSniffer target(header_size);
        s::TcpPrefetch prefetch;
        if(!prefetch.feed(target,bytes.first(prefix_size)))co_return;
        unsigned calls=0;
        auto const deadline=Clock::now()+1s;
        auto read=[&](s::TcpSniffer& sn,Clock::time_point until) -> c::task<s::TcpReadResult> {
            if(++calls!=1 || prefix_size==request.size() || until!=deadline)
                co_return {s::TcpReadStop::io_error,sn.current(),{}};
            co_return {s::TcpReadStop::classified,sn.feed(bytes.subspan(prefix_size,header_size-prefix_size)),{}};
        };
        auto outcome=co_await s::run_tcp_route_with_reader(*repeated,next,metadata,target,read,deadline,false);
        auto tail=prefix_size>header_size ? bytes.subspan(header_size) : bytes.first(0);
        if(outcome.stop!=s::RouteTcpStop::terminal || !outcome.step || outcome.step->action.outbound!=1 ||
           !outcome.override_destination_with_sniff || metadata.protocol!=r::Protocol::http ||
           metadata.sniffed_domain!="site.example" || calls!=(prefix_size==request.size()?0u:1u) ||
           !std::ranges::equal(target.wire(),bytes.first(header_size)) || !std::ranges::equal(prefetch.tail(),tail))co_return;
    }
    passed=true;
}

auto candidates() -> bool {
    namespace r = ::rules;
    s::RouteCandidates owner;
    ::rules::ProgramInput input;
    if(owner.view())return false;
    std::array<io::endpoint,2> endpoints{io::endpoint(io::ipv4_address::loopback(),80),io::endpoint(io::ipv6_address::loopback(),80)};
    if(!owner.assign(endpoints,input) || !input.candidates || !owner.view() || owner.view()->size()!=2 || (*owner.view())[0].size!=4 ||
        (*owner.view())[0].bytes[0]!=127 || (*owner.view())[1].size!=16 || (*owner.view())[1].bytes[15]!=1)return false;
    std::ranges::reverse(endpoints);
    if(!owner.assign(endpoints,input) || (*owner.view())[1].size!=4 ||
       !std::ranges::all_of(std::span((*owner.view())[1].bytes).subspan(4), [](auto b){return !b;}))return false;
    std::array<io::endpoint,257> many{};
    for(auto& ep : many) ep = io::endpoint(io::ipv4_address::loopback(), 80);
    // Default RouteCandidates is unbounded (dynamic spill past 8-entry SBO).
    if(!owner.assign(many,input) || !owner.view() || owner.view()->size()!=257)return false;
    // Explicit max_candidates bound still enforces cap transactionally.
    s::RouteCandidates bounded(256);
    if(!bounded.assign(endpoints,input) || bounded.assign(many,input) || !bounded.view() || bounded.view()->size()!=2)return false;
    input.ip="127.0.0.1";
    if(owner.assign({},input) || owner.view()->size()!=257)return false;
    if (bounded.replace_literal(many,input) || input.ip!="127.0.0.1") return false;
    if (!owner.replace_literal(endpoints,input) || input.ip || owner.view()->size()!=2) return false;
    r::RouteDestination dest;
    input.explicit_domain="original.example";
    input.sniffed_domain="detected.example";
    dest.apply({.kind=r::ProgramActionKind::sniff,.sniff_override_destination=true});
    if (dest.domain(input)!="detected.example" || dest.lookup_domain(input)!="original.example") return false;
    input.protocol=r::Protocol::dns;
    if (dest.domain(input)!="original.example") return false;
    input.protocol.reset();
    dest.apply({.kind=r::ProgramActionKind::route_options,.override_address="final.example",.override_port=8443});
    if (dest.sniffed(input) || dest.domain(input)!="original.example" || dest.dial_port(443)!=8443) return false;
    return owner.assign({},input) && owner.view() && owner.view()->empty() && input.candidates && input.candidates->empty();
}

struct FakeResolver {
    auto operator()(std::string_view name,std::uint16_t port,Clock::time_point) -> c::task<std::expected<std::vector<io::endpoint>,int>> {
        if(name!="site.example" || port!=443)co_return std::unexpected(1);
        co_return std::vector<io::endpoint>{io::endpoint(io::ipv4_address::loopback(),port),io::endpoint(io::ipv6_address::loopback(),port)};
    }
};
auto resolve(bool& passed) -> c::task<> {
    namespace r = ::rules;
    std::vector<r::ProgramRule> rules{
        {r::RuleSet{},{r::ProgramActionKind::resolve}},
        {r::RuleSet{{{"ip-cidr","127.0.0.0/8"}}},{r::ProgramActionKind::route,1}}
    };
    auto program=r::RouteProgram::compile(rules,2);if(!program)co_return;
    r::ProgramCursor cursor;r::ProgramInput input{.explicit_domain="site.example",.port=443};
    auto pending=cursor.poll(*program,input);if(!pending || !pending->step)co_return;
    s::RouteCandidates candidates;std::vector<io::endpoint> endpoints;FakeResolver resolver;
    s::TcpResolution resolution;
    auto result=co_await s::resolve_tcp_action(cursor,*pending->step,input,candidates,endpoints,resolver,resolution,Clock::now()+1s);
    if(!result || endpoints.size()!=2 || !input.candidates || input.candidates->size()!=2)co_return;
    auto next=cursor.poll(*program,input);
    if(!next || !next->step || next->step->action.kind!=r::ProgramActionKind::route || next->step->action.outbound!=1)co_return;
    // Two resolutions exercise the retained literal after input.ip has been
    // replaced by candidates. Only the latest action controls the dial target.
    for (bool route_only : {false, true}) {
        rules.front().action.route_only = !route_only;
        auto again = rules.front();
        again.action.route_only = route_only;
        std::array ordered{rules.front(), again, rules.back()};
        auto compiled = r::RouteProgram::compile(ordered, 2);
        if (!compiled) co_return;
        for (std::string_view ip : {"192.0.2.90", "2001:db8::90"}) {
            r::ProgramCursor steps;
            r::ProgramInput request{.reverse_domain="reverse.example", .sniffed_domain="site.example",
                                    .ip=ip, .port=443, .network=r::Network::tcp, .protocol=r::Protocol::tls, .tls_ech=true};
            s::TcpResolution target;
            s::RouteCandidates addresses;
            for (unsigned i=0; i<2; ++i) {
                auto action=steps.poll(*compiled,request);
                if (!action || !action->step) co_return;
                auto ok=co_await s::resolve_tcp_action(steps,*action->step,request,addresses,endpoints,resolver,target,Clock::now()+1s);
                if (!ok || request.ip || !request.candidates || request.candidates->size()!=2) co_return;
            }
            auto matched=steps.poll(*compiled,request);
            if (!matched || !matched->step || matched->step->action.outbound!=1) co_return;
            auto dial=target.dial_address({},false);
            if (route_only ? dial!=ip : dial.has_value()) co_return;
            if (!target.sniffed || target.dial_address({},true) ||
                target.dial_address("override.example",false)!="override.example") co_return;
        }
    }
    rules.front().action.route_only=true;
    auto only=r::RouteProgram::compile(rules,2);
    if (!only) co_return;
    for (bool fakeip : {false, true}) {
        r::ProgramInput request{.sniffed_domain="outer.example",.port=443,.network=r::Network::tcp};
        if (fakeip) request.fakeip_domain="site.example";
        else request.explicit_domain="site.example";
        r::ProgramCursor steps;
        auto action=steps.poll(*only,request);
        if (!action || !action->step) co_return;
        s::TcpResolution target;
        s::RouteCandidates addresses;
        auto ok=co_await s::resolve_tcp_action(steps,*action->step,request,addresses,endpoints,resolver,target,Clock::now()+1s);
        if (!ok || target.sniffed || !target.route_only || target.dial_address({},false) || endpoints.size()!=2) co_return;
    }
    for (bool missing : {true, false}) {
        r::ProgramInput request{.sniffed_domain=missing ? "missing.example" : "site.example",.ip="192.0.2.90",
                                .port=443,.network=r::Network::tcp};
        r::ProgramCursor steps;
        auto action=steps.poll(*only,request);
        if (!action || !action->step) co_return;
        s::TcpResolution target;
        s::RouteCandidates bounded(1);
        std::vector<io::endpoint> original{io::endpoint(io::ipv4_address({192,0,2,90}),443)};
        auto failed=co_await s::resolve_tcp_action(steps,*action->step,request,bounded,original,resolver,target,Clock::now()+1s);
        if (failed || failed.error()!=(missing ? s::RouteResolveError::lookup : s::RouteResolveError::invalid_candidates) ||
            request.ip!="192.0.2.90" || request.candidates || !steps.pending() || target.route_only ||
            original.size()!=1 || original.front().address().to_string()!="192.0.2.90") co_return;
    }
    passed=true;
}

auto replay(io::local_stream_socket& sender,io::local_stream_socket& receiver,bool& passed) -> c::task<> {
    std::string_view first="retained ",tail="pre-read tail";
    auto bytes=[](std::string_view value){return std::span(reinterpret_cast<std::uint8_t const*>(value.data()),value.size());};
    s::TcpReplay replay(bytes(first),bytes(tail));
    if(!co_await replay.send(sender,Clock::now()+1s) || replay.status()!=s::ReplayStatus::complete ||
        replay.committed()!=first.size()+tail.size() || co_await replay.send(sender,Clock::now()+1s))co_return;
    std::array<std::uint8_t,64> output{};std::size_t total=0;
    while(total<first.size()+tail.size()) {
        auto [error,size]=co_await io::timeout(receiver.read_some(c::mutable_buffer(output.data()+total,output.size()-total)),Clock::now()+1s);
        if(error || !size)co_return;total+=size;
    }
    auto expected=std::string(first)+std::string(tail);
    if(!std::ranges::equal(std::span(output).first(total),expected))co_return;
    s::TcpReplay expired(bytes(first));
    if(co_await expired.send(sender,Clock::now()) || expired.status()!=s::ReplayStatus::failed ||
       expired.committed()!=0 || co_await expired.send(sender,Clock::now()+1s))co_return;
    passed=true;
}

auto ech_outer_name_route(bool& passed) -> c::task<> {
    namespace r = ::rules;
    auto build_ech_hello = [](std::string_view sni) {
        std::vector<std::uint8_t> exts;
        auto push16 = [](std::vector<std::uint8_t>& b, std::size_t v) {
            b.push_back(static_cast<std::uint8_t>(v >> 8)); b.push_back(static_cast<std::uint8_t>(v));
        };
        // SNI extension (0x0000)
        push16(exts, 0x0000); push16(exts, sni.size() + 5);
        push16(exts, sni.size() + 3); exts.push_back(0); push16(exts, sni.size());
        exts.insert(exts.end(), sni.begin(), sni.end());
        // ECH extension (0xfe0d)
        push16(exts, 0xfe0d); push16(exts, 4);
        exts.insert(exts.end(), {0x00, 0x00, 0x01, 0x01});
        std::vector<std::uint8_t> body{0x03, 0x03};
        body.insert(body.end(), 32, 0x11);
        body.push_back(0); // session_id len
        push16(body, 2); push16(body, 0x1301); // cipher suites
        body.push_back(1); body.push_back(0); // compression
        push16(body, exts.size());
        body.insert(body.end(), exts.begin(), exts.end());
        std::vector<std::uint8_t> hs{1, static_cast<std::uint8_t>(body.size() >> 16),
            static_cast<std::uint8_t>(body.size() >> 8), static_cast<std::uint8_t>(body.size())};
        hs.insert(hs.end(), body.begin(), body.end());
        std::vector<std::uint8_t> rec{22, 3, 1, static_cast<std::uint8_t>(hs.size() >> 8), static_cast<std::uint8_t>(hs.size())};
        rec.insert(rec.end(), hs.begin(), hs.end());
        return rec;
    };
    auto hello = build_ech_hello("outer.example");
    std::vector<r::ProgramRule> rules{
        {r::RuleSet{},{r::ProgramActionKind::sniff}},
        {r::RuleSet{{{"domain","outer.example"}}},{r::ProgramActionKind::route,1},r::DomainSource::sniffed},
        {r::RuleSet{},{r::ProgramActionKind::route,0}}
    };
    auto program = r::RouteProgram::compile(rules, 2); if (!program) co_return;
    r::ProgramCursor cursor; r::ProgramInput input{.network=r::Network::tcp,.port=443};
    s::TcpSniffer sniffer;
    auto reader = [&](s::TcpSniffer& target, Clock::time_point) -> c::task<s::TcpReadResult> {
        auto step = target.feed(hello);
        co_return s::TcpReadResult{s::TcpReadStop::classified, step, {}};
    };
    auto res = co_await s::run_tcp_route_with_reader(*program, cursor, input, sniffer, reader,
        Clock::now() + 1s, false, s::UnknownRoutePolicy::pause);
    passed = res.stop == s::RouteTcpStop::terminal && res.step && res.step->action.outbound == 1 &&
             input.protocol == r::Protocol::tls && input.tls_ech.value_or(false) && input.sniffed_domain == "outer.example";
}

int main() {
    if(!candidates())return 9;
    auto context=io::make_io_context(false);io::local_stream_socket reader(context),writer(context);
    if(io::connect_pair(reader,writer))return 1;
    bool passed=false,done=false,exception=false;
    c::run_async(context.get_executor(),[&] {done=true;},[&](std::exception_ptr) noexcept {done=true;exception=true;})(exercise(reader,writer,passed));
    context.run_for(2s);
    if(!done || exception || !passed)return 2;
    auto canceled_context=io::make_io_context(false);io::local_stream_socket a(canceled_context),b(canceled_context);
    if(io::connect_pair(a,b))return 3;
    std::stop_source stop;stop.request_stop();bool cancel_passed=false,cancel_done=false,cancel_exception=false;
    c::run_async(canceled_context.get_executor(),stop.get_token(),[&] {cancel_done=true;},
        [&](std::exception_ptr) noexcept {cancel_done=true;cancel_exception=true;})(canceled(a,cancel_passed));
    canceled_context.run_for(2s);
    if(!cancel_done || cancel_exception || !cancel_passed)return 4;
    auto route_context=io::make_io_context(false);io::local_stream_socket x(route_context),y(route_context);
    if(io::connect_pair(x,y))return 5;
    bool route_passed=false,route_done=false,route_exception=false;
    c::run_async(route_context.get_executor(),[&] {route_done=true;},
        [&](std::exception_ptr) noexcept {route_done=true;route_exception=true;})(route(x,y,route_passed));
    route_context.run_for(2s);
    if(!route_done || route_exception || !route_passed)return 6;
    auto replay_context=io::make_io_context(false);io::local_stream_socket p(replay_context),q(replay_context);
    if(io::connect_pair(p,q))return 7;
    bool replay_passed=false,replay_done=false,replay_exception=false;
    c::run_async(replay_context.get_executor(),[&] {replay_done=true;},
        [&](std::exception_ptr) noexcept {replay_done=true;replay_exception=true;})(replay(p,q,replay_passed));
    replay_context.run_for(2s);
    if(!replay_done || replay_exception || !replay_passed)return 8;
    auto resolve_context=io::make_io_context(false);bool resolve_passed=false,resolve_done=false,resolve_exception=false;
    c::run_async(resolve_context.get_executor(),[&] {resolve_done=true;},
        [&](std::exception_ptr) noexcept {resolve_done=true;resolve_exception=true;})(resolve(resolve_passed));
    resolve_context.run_for(2s);
    if(!resolve_done || resolve_exception || !resolve_passed)return 10;
    auto ech_context=io::make_io_context(false);bool ech_passed=false,ech_done=false,ech_exception=false;
    c::run_async(ech_context.get_executor(),[&] {ech_done=true;},
        [&](std::exception_ptr) noexcept {ech_done=true;ech_exception=true;})(ech_outer_name_route(ech_passed));
    ech_context.run_for(2s);
    if(!ech_done || ech_exception || !ech_passed)return 11;
    std::cout << "TCP sniff deadline, cancellation, retained input and subsequent socket reads passed\n";
    return 0;
}
