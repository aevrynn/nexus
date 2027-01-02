import std;
import net.datagram_frame;
import net.packet_channel;
import plugin.vless.wire;
import plugin.vless.datagram;
import plugin.vless.association;
import packet;
import capy;
import corosio;
import cli.tun_udp_proxy;
import cli.tun_udp_quic;
import dns.message;
import net.udp_dial;
import platform.ip_address;
import rules;
import sniff.route_tcp;
import sniff.udp_quic;
import cli.tun_udp_fragments;
import cli.tun_udp_reply_fragments;
#include "protocol/xudp_fixture.hpp"

using cli::tun_enabled::TunUdpFragments;
using packet::Bytes;

static auto put16(Bytes& p, std::size_t i, std::size_t n) -> void {
    p[i] = static_cast<std::uint8_t>(n >> 8);
    p[i+1] = static_cast<std::uint8_t>(n);
}

static auto fragment(Bytes const& packet, std::size_t start, std::size_t length, bool more, bool hop) -> Bytes {
    auto prefix = hop ? 48u : 40u;
    Bytes part(prefix + 8 + length);
    std::copy_n(packet.begin(), 40, part.begin());
    put16(part, 4, part.size()-40);
    part[6] = hop ? 0 : 44;
    if (hop) part[40] = 44;
    part[prefix] = 17;
    put16(part, prefix+2, start | std::size_t(more));
    std::copy_n(packet.begin()+40+start, length, part.begin()+prefix+8);
    return part;
}

struct UdpTestPolicy {
    rules::RouteProgram program;
    std::size_t fallback = 1;
    std::chrono::milliseconds sniff_timeout{100};
    sniff::UnknownRoutePolicy unknown_policy = sniff::UnknownRoutePolicy::skip;
    std::uint32_t sniff_max_bytes = 65535;
};

static auto udp_destination() -> bool {
    using namespace cli::tun_enabled;
    using namespace rules;
    std::vector<ProgramRule> steps{
        {RuleSet{}, {.kind=ProgramActionKind::route_options, .udp_adaptive_timeout=true,
            .override_address="192.0.2.8", .override_port=53, .udp_disable_domain_unmapping=true}},
        {RuleSet{}, {.kind=ProgramActionKind::sniff, .sniff_override_destination=true}},
        {RuleSet{{{"and","",{{"domain","site.example"},{"port","443"},{"ip-cidr","203.0.113.1/32"}}}}},
            {.kind=ProgramActionKind::route, .outbound=2, .override_port=8443}, DomainSource::sniffed}
    };
    auto compiled = RouteProgram::compile(steps, 3);
    if (!compiled) return false;
    UdpTestPolicy policy{std::move(*compiled), 0};
    auto update = [&] {
        auto program = RouteProgram::compile(steps, 3);
        if (!program) return false;
        policy.program = std::move(*program);
        return true;
    };
    std::array<std::uint8_t, 4> ip{203,0,113,1};
    auto start = std::chrono::steady_clock::now();
    auto deadline = start + std::chrono::seconds(10);
    bool cacheable = true;
    std::optional<std::size_t> rule;
    std::uint32_t idle = 0;
    auto select = [&](std::span<std::uint8_t const> payload, sniff::QuicProbeResult const* hello = nullptr) {
        return TunUdpProxyOps::route_ordered_udp(payload,
            ProgramInput{.port=443, .network=Network::udp, .ip_bytes=std::span(ip)}, policy, start, deadline,
            nullptr, {}, 0, 60000, &idle, hello, nullptr, nullptr, &cacheable, &rule);
    };
    sniff::QuicProbeResult hello{sniff::QuicProbeStatus::matched, "site.example", "chrome"};
    auto route = select({}, &hello);
    auto expected = platform::parse_ip_address("192.0.2.8");
    if (!route || route->outbound != 2 || route->dial_address != expected || route->dial_port != 8443 ||
        !route->udp_disable_domain_unmapping || rule != 2 || cacheable || idle != 30000) return false;
    steps.pop_back();
    if (!update()) return false;
    auto fallback = select({}, &hello);
    if (!fallback || fallback->outbound || fallback->dial_address != expected || fallback->dial_port != 53 ||
        !fallback->udp_disable_domain_unmapping || rule || cacheable) return false;
    steps[0].action.override_address.reset();
    if (!update() || select({}, &hello)) return false;
    auto query = dns::make_query(0x4020, {"site.example", 1});
    if (!query) return false;
    auto dns_route = select(*query);
    if (!dns_route || dns_route->dial_address || dns_route->dial_port != 53 || idle != 10000) return false;
    steps.pop_back();
    if (!update() || !select({}) || idle != 30000 || cacheable) return false;
    steps[0].action.override_address = "other.example";
    if (!update() || select({})) return false;
    steps[0].action.override_address = "2001:db8::1";
    if (!update() || select({})) return false;
    steps[0] = {RuleSet{}, {ProgramActionKind::route, 2}};
    if (!update() || !select({}) || rule != 0 || !cacheable) return false;
    steps.insert(steps.begin(), ProgramRule{RuleSet{{{"port","443"}}}, {ProgramActionKind::hijack_dns}});
    if (!update() || !select({}) || rule != 1 || cacheable) return false;
    auto hijacked = select(*query);
    return hijacked && hijacked->kind == ProgramActionKind::hijack_dns && !cacheable && !rule;
}

static auto quic_routing() -> bool {
    using namespace cli::tun_enabled;
    using namespace rules;
    RuleSet match{{{"and","",{{"domain","site.example"},{"protocol","quic"},{"client","chrome"}}}}};
    std::vector<ProgramRule> steps{
        {RuleSet{},{ProgramActionKind::sniff}},
        {match,{ProgramActionKind::route,2},DomainSource::sniffed},
        {RuleSet{{{"protocol","dns"}}},{ProgramActionKind::route,0}},
        {RuleSet{},{ProgramActionKind::reject}}
    };
    auto compiled = RouteProgram::compile(steps, 3);
    if (!compiled) return false;
    UdpTestPolicy policy{std::move(*compiled)};
    UdpQuicFlowKey key{false, {10,0,0,2}, 43210, {203,0,113,1}, 443};
    CachedUdpRoute cache;
    auto start = std::chrono::steady_clock::now();
    auto deadline = start + std::chrono::seconds(10);
    auto select = [&](UdpQuicObservation& obs, sniff::QuicProbeResult const* replay = nullptr) {
        obs.inspect(cache);
        return TunUdpProxyOps::route_ordered_udp(obs.packet.payload,
            ProgramInput{.port=443, .network=Network::udp}, policy, start, deadline, nullptr, {}, 0, 100,
            nullptr, replay, nullptr, nullptr, nullptr, nullptr, &obs);
    };
    Bytes initial{0xc0,0,0,0,1,8,1,2,3,4,5,6,7,8,2,9,10};
    initial.resize(64);
    UdpDatagramRef packet{.payload=initial};
    sniff::QuicProbeResult hello{sniff::QuicProbeStatus::matched, "site.example", "chrome"};
    auto seed = [&] {
        UdpQuicObservation first{key, packet, 9, 10, 100};
        auto action = select(first, &hello);
        first.remember(cache);
        return action && action->outbound == 2 && cache.quic.size() == 1 && !cache.valid;
    };
    if (!seed()) return false;
    Bytes server{0xc0,0,0,0,1,2,9,10,3,20,21,22};
    server.resize(64);
    Bytes ack{0xc0,0,0,0,1,3,20,21,22,2,9,10};
    ack.resize(64);
    cache.learn_quic_reply({4,key.dst_ip,53}, server);
    if (cache.quic.front().continues(ack)) return false;
    cache.learn_quic_reply({4,key.dst_ip,443}, server);
    if (!cache.quic.front().continues(ack)) return false;
    ack[11]++;
    if (cache.quic.front().continues(ack)) return false;
    Bytes short_header(32, 0x40);
    UdpDatagramRef next{.payload=short_header};
    UdpQuicObservation follow{key, next, 9, 11, 100};
    auto routed = select(follow);
    if (!routed || routed->outbound != 2 || !follow.reused) return false;
    follow.remember(cache);
    auto dns_wire = dns::make_query(0x4020, {"other.example", 1});
    if (!dns_wire) return false;
    UdpDatagramRef dns_packet{.payload=*dns_wire};
    UdpQuicObservation query{key, dns_packet, 9, 12, 100};
    auto dns_action = select(query);
    if (!dns_action || dns_action->kind != ProgramActionKind::route || dns_action->outbound || query.reused) return false;
    auto misses = [&](UdpQuicFlowKey changed, UdpDatagramRef datagram, std::uint64_t gen, std::uint64_t now) {
        UdpQuicObservation obs{changed, datagram, gen, now, 100};
        obs.inspect(cache);
        return !obs.previous;
    };
    auto other = key;
    other.dst_port++;
    if (!misses(other, next, 9, 13)) return false;
    // A second destination on the same NAT mapping cannot steal the
    // first connection's name or server connection ID.
    UdpQuicObservation second{other, packet, 9, 13, 100};
    sniff::QuicProbeResult peer{sniff::QuicProbeStatus::matched, "peer.example", "chrome"};
    (void)select(second, &peer);
    second.remember(cache);
    if (cache.quic.size() != 2) return false;
    UdpQuicObservation again{key, next, 9, 14, 100}, other_next{other, next, 9, 14, 100};
    auto original = select(again), peer_action = select(other_next);
    if (!original || original->outbound != 2 || !again.reused || !peer_action ||
        peer_action->kind != ProgramActionKind::reject || !other_next.reused) return false;
    if (!misses(other, packet, 9, 15) || cache.quic.size() != 1) return false;
    other = key;
    other.src_port++;
    if (!misses(other, next, 9, 13)) return false;
    auto tagged = next;
    tagged.ingress.dscp = 7;
    if (!misses(key, tagged, 9, 13) || cache.quic.empty() || !misses(key, next, 9, 111) || !cache.quic.empty()) return false;
    if (!seed() || !misses(key, next, 10, 13) || !cache.quic.empty()) return false;
    if (!seed() || !misses(key, packet, 9, 13) || !cache.quic.empty()) return false;
    if (!seed()) return false;
    Bytes initial_v2{0xd0,0x6b,0x33,0x43,0xcf,0,0};
    initial_v2.resize(64);
    if (!misses(key, UdpDatagramRef{.payload=initial_v2}, 9, 14) || !cache.quic.empty()) return false;
    initial[14] = 0;
    if (!seed() || !cache.quic.front().continues(short_header) || cache.quic.front().continues(initial)) return false;
    cache.quic.clear();
    UdpQuicObservation unknown{key, packet, 9, 15, 100};
    sniff::QuicProbeResult incomplete{sniff::QuicProbeStatus::waiting, {}};
    (void)select(unknown, &incomplete);
    unknown.remember(cache);
    return cache.quic.empty();
}

namespace {
    struct Tunnel {
        capy::async_event eof;
        bool cancelled = false, reading = false;
        auto cancel() noexcept -> void { cancelled = true; eof.set(); }
        bool echo = false;
        Bytes replies;
        unsigned writes = 0;
        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!echo || cancelled) co_return false;
            auto parsed = xudp_fixture::parse(bytes);
            if (!parsed || parsed->packet.id != 1 ||
                parsed->packet.kind != (writes ? xudp_fixture::Kind::data : xudp_fixture::Kind::open)) co_return false;
            ++writes;
            xudp_fixture::Frame reply{parsed->packet.id, parsed->packet.kind, true, false,
                                      parsed->address(), {}, parsed->payload};
            reply.kind = xudp_fixture::Kind::data;
            if (writes == 1) {
                auto wrong = reply;
                if (!wrong.address) co_return false;
                ++wrong.address->port;
                auto rejected = xudp_fixture::encode(wrong);
                if (!rejected) co_return false;
                replies.insert(replies.end(), rejected->begin(), rejected->end());
            }
            auto encoded = xudp_fixture::encode(reply);
            if (!encoded) co_return false;
            replies.insert(replies.end(), encoded->begin(), encoded->end());
            eof.set();
            co_return true;
        }
        auto read(std::span<std::uint8_t> out) -> capy::task<std::expected<std::size_t, std::string>> {
            reading = true;
            if (!echo) { (void)co_await eof.wait(); co_return std::size_t{0}; }
            while (!cancelled && replies.empty()) {
                eof.clear();
                (void)co_await eof.wait();
            }
            auto size = std::min({replies.size(), out.size(), std::size_t{1400}});
            std::copy_n(replies.begin(), size, out.begin());
            replies.erase(replies.begin(), replies.begin() + static_cast<std::ptrdiff_t>(size));
            co_return size;
        }
    };
    struct ProxyHost {
        struct Pending {
            Bytes bytes;
            std::size_t payload_size = 0;
            std::chrono::steady_clock::time_point deadline{};
            net::UdpEndpoint target{};
        };
        struct UdpProxyFlow {
            struct Session { void count_traffic(bool, std::size_t, bool) {} } session;
            std::unique_ptr<Tunnel> tunnel = std::make_unique<Tunnel>();
            std::unique_ptr<net::PacketChannel<Tunnel>> channel;
            void cancel_packets() noexcept { if (channel) channel->cancel(); else tunnel->cancel(); }
            net::DatagramFraming framing{};
            net::NativePacketPort native;
            net::ProxyAddress first_target{};
            bool failed = false;
            capy::async_event work;
            std::deque<Pending> tx_queue;
        };
        struct UdpReply {
            bool ipv6;
            std::uint64_t flow;
            std::array<std::uint8_t, 16> source;
            std::uint16_t port;
            Bytes payload;
            std::shared_ptr<UdpProxyFlow> owner;
        };
        struct Replies {
            bool full() const { return false; }
            std::vector<UdpReply> delivered;
            void push_back(UdpReply reply) { delivered.push_back(std::move(reply)); }
        } udp_replies;
        std::atomic_bool stop_flag{false};
        void notify_tx() {}
    };

    auto proxy_xudp(bool retire_before_write) -> bool {
        using cli::tun_enabled::TunUdpProxyOps;
        auto ctx = corosio::make_io_context(false);
        ProxyHost host;
        auto owner = std::make_shared<ProxyHost::UdpProxyFlow>();
        owner->tunnel->echo = true;
        owner->channel = std::make_unique<net::PacketChannel<Tunnel>>(*owner->tunnel, xudp_fixture::transport());
        bool joined = false;
        auto worker = [&]() -> capy::task<> {
            (void)co_await capy::when_all(TunUdpProxyOps::udp_proxy_writer(host, owner),
                                         TunUdpProxyOps::udp_proxy_reader(host, false, 1, owner));
            joined = true;
        };
        capy::run_async(ctx.get_executor())(worker());
        ctx.poll();
        auto queue = [&](std::uint8_t ip, Bytes data) {
            auto size = data.size();
            owner->tx_queue.push_back({std::move(data),size,std::chrono::steady_clock::time_point::max(),{4,{192,0,2,ip},443}});
            owner->work.set();
        };
        if (!retire_before_write) {
            queue(1,Bytes(8972,42));
            queue(2,Bytes{8});
            ctx.poll();
            queue(1,Bytes{9,10});
            ctx.poll();
        }
        owner->failed = true;
        owner->work.set();
        owner->cancel_packets();
        ctx.poll();
        if (!joined || !owner->tunnel->cancelled) return false;
        auto const& got = host.udp_replies.delivered;
        if (retire_before_write) return got.empty() && !owner->tunnel->writes;
        return got.size()==3 && got[0].source[3]==1 && got[0].payload==Bytes(8972,42) &&
               got[1].source[3]==2 && got[1].payload==Bytes{8} && got[2].source[3]==1 &&
               got[2].payload==Bytes{9,10} && got[0].port==443 && owner->tunnel->writes==3;
    }

    auto proxy_shutdown(bool send_failure) -> bool {
        using cli::tun_enabled::TunUdpProxyOps;
        auto ctx = corosio::make_io_context(false);
        ProxyHost host;
        auto owner = std::make_shared<ProxyHost::UdpProxyFlow>();
        bool joined = false;
        auto worker = [&]() -> capy::task<> {
            (void)co_await capy::when_all(TunUdpProxyOps::udp_proxy_writer(host, owner),
                                         TunUdpProxyOps::udp_proxy_reader(host, false, 1, owner));
            joined = true;
        };
        capy::run_async(ctx.get_executor())(worker());
        ctx.poll();
        if (joined || !owner->tunnel->reading) return false;
        if (send_failure) {
            owner->tx_queue.push_back({{1}, 1, std::chrono::steady_clock::time_point::max()});
            owner->work.set();
        } else owner->tunnel->eof.set();
        ctx.poll();
        bool ok = joined && owner->failed && owner->tunnel->cancelled;
        if (!joined) { owner->work.set(); owner->tunnel->cancel(); ctx.poll(); }
        return ok;
    }
}

int main() {
    if (!udp_destination()) return 34;
    if (!proxy_xudp(false) || !proxy_xudp(true)) return 33;
    if (!proxy_shutdown(false) || !proxy_shutdown(true)) return 32;
    if (!quic_routing()) return 31;
    auto now = std::chrono::steady_clock::now();
    auto whole = packet::make_udp6({}, {}, 1234, 4321, Bytes(65527, 0xab), 65575);
    if (!whole) return 1;
    auto first = fragment(*whole, 0, 32768, true, false);
    auto last = fragment(*whole, 32768, 32767, false, false);
    for (bool reverse : {false, true}) {
        TunUdpFragments sets;
        if (sets.feed(reverse ? last : first, now)) return 2;
        auto out = sets.feed(reverse ? first : last, now);
        if (!out || *out != *whole || !packet::parse_udp6(*out)) return 3;
        if (sets.feed(reverse ? last : fragment(*whole, 0, 32768, true, true), now)) return 4;
        if (sets.feed(reverse ? fragment(*whole, 0, 32768, true, true) : last, now)) return 5;
    }
    TunUdpFragments sets;
    if (sets.feed(first, now)) return 27;
    sets.clear();
    if (sets.feed(last, now)) return 28;
    sets.clear();
    if (sets.feed(first, now) || sets.feed(first, now) || sets.feed(last, now)) return 6;
    sets.expire(now + std::chrono::seconds(16));
    if (sets.feed(first, now) || sets.feed(last, now) != whole.value()) return 7;
    auto small = packet::make_udp6({}, {}, 1234, 4321, Bytes(15, 42));
    if (!small || sets.feed(fragment(*small, 0, 23, false, false), now) != *small) return 8;
    auto v4 = packet::make_udp4({}, {}, 1234, 4321, Bytes(65507, 0xcd), 65535);
    if (!v4) return 9;
    auto part4 = [&](std::size_t offset, std::size_t length, bool more) {
        Bytes part(v4->begin(), v4->begin()+20);
        part.insert(part.end(), v4->begin()+20+offset, v4->begin()+20+offset+length);
        put16(part, 2, part.size());
        put16(part, 6, offset/8 | (more ? 0x2000u : 0u));
        put16(part, 10, 0);
        put16(part, 10, packet::internet_checksum(std::span(part).first(20)));
        return part;
    };
    if (sets.feed(part4(32768,32747,false), now)) return 10;
    auto complete = sets.feed(part4(0,32768,true), now);
    if (!complete || !packet::parse_udp4(*complete) || complete->size()!=65535) return 11;
    // A blocked fragment group is retried intact, with no partial delivery.
    using cli::tun_enabled::TunUdpReplyFragments;
    for (bool ipv6 : {false, true}) {
        TunUdpReplyFragments replies;
        auto udp = ipv6 ? packet::make_udp6({}, {}, 4321, 1234, Bytes(100, 0x6b), 1500)
                        : packet::make_udp4({}, {}, 4321, 1234, Bytes(100, 0x6b), 1500);
        if (!udp) return 12;
        auto const mtu = ipv6 ? 112u : 84u;
        auto const total = 108u + 2 * (ipv6 ? 48u : 20u);
        for (bool byte_limit : {false, true}) {
            packet::MemoryLink link({mtu, byte_limit ? 3u : 2u, byte_limit ? total : total + 1});
            if (!link.send_owned(packet::Side::second, Bytes{0x7b})) return 13;
            if (!replies.send(link, *udp, mtu) || !replies.blocked() || replies.flush(link, mtu)) return 14;
            if (replies.send(link, *udp, mtu)) return 15;
            auto old = link.receive(packet::Side::first);
            auto empty = link.receive(packet::Side::first);
            if (!old || !*old || **old != Bytes{0x7b} || !empty || *empty) return 16;
            if (!replies.flush(link, mtu) || replies.blocked()) return 17;
            auto a = link.receive(packet::Side::first), b = link.receive(packet::Side::first);
            if (!a || !*a || !b || !*b || (**a).size() + (**b).size() != total) return 18;
            if (sets.feed(**a, now)) return 19;
            auto restored = sets.feed(**b, now);
            if (!restored) return 20;
            if (ipv6) {
                if (*restored != *udp) return 21;
            } else if (!packet::parse_udp4(*restored) ||
                       !std::ranges::equal(std::span(*restored).subspan(20), std::span(*udp).subspan(20))) return 22;
        }
        packet::MemoryLink tiny({mtu, 1, total});
        if (replies.send(tiny, *udp, mtu) || replies.blocked()) return 23;
        if (!replies.send(tiny, *small, mtu) || !replies.send(tiny, *small, mtu) || !replies.blocked()) return 24;
        auto one = tiny.receive(packet::Side::first);
        if (!one || !*one || **one != *small || !replies.flush(tiny, mtu)) return 25;
        auto two = tiny.receive(packet::Side::first);
        if (!two || !*two || **two != *small || replies.blocked()) return 26;
        if (!replies.send(tiny, *small, mtu) || !replies.send(tiny, *small, mtu) || !replies.blocked()) return 29;
        replies.clear();
        if (replies.blocked() || replies.flush(tiny, mtu)) return 30;
    }
    std::println("IPv4 and IPv6 UDP maximum payload, ordering, extension limits, overlap, expiry and atomic fragments passed");
}
