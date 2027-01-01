#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

import std;
import cli.tun_owner_lookup;
import config;
import corosio;
import dns.group_snapshot;
import packet;
import platform.process_owner;
import platform.udp_batch;
import platform.uring_buf_ring;
import relay;
import relay.principal_limits;
import rules;
import tcp.connection;
import tcp.dispatch;
import tcp.receive;
import tcp.table;
import tls.corosio_application_io;
import udp;
import udp.route;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) {
            std::cerr << "FAIL [udp-fastpath]: " << msg << '\n';
            std::exit(1);
        }
    }

    struct FdGuard {
        int fd = -1;
        ~FdGuard() { if (fd >= 0) ::close(fd); }
    };

    auto ref_checksum(std::span<std::uint8_t const> bytes) noexcept -> std::uint16_t {
        std::uint64_t sum = 0;
        std::size_t i = 0;
        for (; i + 1 < bytes.size(); i += 2) sum += (std::uint64_t{bytes[i]} << 8) | bytes[i + 1];
        if (i < bytes.size()) sum += std::uint64_t{bytes[i]} << 8;
        while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
        return static_cast<std::uint16_t>(~sum);
    }

    auto test_172a() -> void {
        static_assert(tls::detail::ApplicationInput::kMinDirectReadBuffer <= 16640);
        corosio::io_context io;
        relay::PrincipalRegistry reg;
        std::array limits{
            relay::PrincipalLimits{.name = "free"},
            relay::PrincipalLimits{.name = "metered", .bytes = {.quota = 1024 * 1024}}
        };
        auto policy = reg.prepare("in0", limits);
        auto now_tp = std::chrono::steady_clock::now();
        policy->find("free")->publish_bytes(now_tp);
        policy->find("metered")->publish_bytes(now_tp);
        relay::Session s_free(io), s_metered(io);
        require(!s_free.meters_principal_bytes(), "default session should not meter");
        s_free.principal = policy->find("free");
        require(!s_free.meters_principal_bytes(), "unlimited principal should skip user-space copy");
        s_metered.principal = policy->find("metered");
        require(s_metered.meters_principal_bytes(), "quota principal should meter bytes");

        FdGuard rx{::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)};
        FdGuard tx{::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)};
        require(rx.fd >= 0 && tx.fd >= 0, "udp batch sockets");
        sockaddr_in addr{.sin_family = AF_INET, .sin_port = 0, .sin_addr = {htonl(INADDR_LOOPBACK)}};
        require(::bind(rx.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "bind rx udp");
        socklen_t alen = sizeof(addr);
        require(::getsockname(rx.fd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0, "getsockname udp");
        std::array<std::uint8_t, 5> p0{1, 2, 3, 4, 5}, p1{9, 8, 7, 6, 5};
        std::array send_slots{
            platform::UdpSendSlot{reinterpret_cast<sockaddr const*>(&addr), alen, p0.data(), p0.size()},
            platform::UdpSendSlot{reinterpret_cast<sockaddr const*>(&addr), alen, p1.data(), p1.size()}
        };
        auto sent = platform::send_udp_batch(tx.fd, send_slots);
        require(sent && *sent == 2, "send_udp_batch");
        std::array<std::uint8_t, 64> b0{}, b1{};
        std::array recv_slots{
            platform::UdpRecvSlot{.data = b0.data(), .capacity = b0.size()},
            platform::UdpRecvSlot{.data = b1.data(), .capacity = b1.size()}
        };
        std::size_t got = 0;
        for (int tries = 0; tries < 50 && got < 2; ++tries) {
            auto r = platform::recv_udp_batch(rx.fd, std::span(recv_slots).subspan(got));
            if (r) got += *r;
        }
        require(got == 2 && recv_slots[0].received == 5 && recv_slots[1].received == 5, "recv_udp_batch");

#if defined(__linux__) && defined(NEXUS_ENABLE_IO_URING)
        int sv[2]{-1, -1};
        require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
        FdGuard sv0{sv[0]}, sv1{sv[1]};
        if (auto ring = platform::UringMultishotLoop::create({.ring_entries = 8, .buffer_size = 2048, .buffer_group_id = 3, .sq_entries = 16})) {
            auto armed = ring->arm_read_multishot(sv0.fd, 77);
            if (armed) {
                char msg[] = "uring-tun-fastpath";
                require(::write(sv1.fd, msg, sizeof(msg) - 1) == ssize_t{sizeof(msg) - 1}, "write uring pair");
                std::array<platform::MultishotEvent, 4> ev{};
                std::size_t n = 0;
                for (int tries = 0; tries < 20 && n == 0; ++tries) {
                    if (auto poll_r = ring->poll_events(ev, 1, 10); poll_r) n = *poll_r;
                }
                if (n > 0 && ev[0].has_buffer && ev[0].result > 0) {
                    auto view = ring->buffer_view(ev[0].buffer_id, static_cast<std::size_t>(ev[0].result));
                    require(view.size() == sizeof(msg) - 1, "uring multishot read length");
                    require(ring->recycle(ev[0].buffer_id), "uring recycle");
                }
            }
        }
#endif
    }

    auto test_172b() -> void {
        packet::MemoryLink link({1500, 1, 1500});
        packet::Bytes full_pkt(100, std::uint8_t{0xab});
        packet::Bytes retry_pkt(100, std::uint8_t{0xcd});
        require(link.send_owned(packet::Side::first, std::move(full_pkt)).has_value(), "move send #1");
        auto qfull = link.send_owned(packet::Side::first, std::move(retry_pkt));
        require(!qfull && qfull.error() == packet::DeviceError::queue_full && retry_pkt.size() == 100,
                "queue_full move send must preserve caller buffer");
        auto popped = link.receive(packet::Side::second);
        require(popped && *popped && (*popped)->size() == 100, "move send payload intact");
        require(link.send_owned(packet::Side::first, std::move(retry_pkt)).has_value(), "retry move send succeeds");

        std::vector<std::uint8_t> csum_buf(1403);
        for (std::size_t i = 0; i < csum_buf.size(); ++i) csum_buf[i] = static_cast<std::uint8_t>(i * 31 + 7);
        require(packet::internet_checksum(csum_buf) == ref_checksum(csum_buf), "64-bit internet_checksum odd");
        require(packet::internet_checksum(std::span(csum_buf).first(1400)) == ref_checksum(std::span(csum_buf).first(1400)),
                "64-bit internet_checksum even");
        auto u4 = packet::make_udp4({10, 0, 0, 1}, {1, 1, 1, 1}, 12345, 53, std::span(csum_buf).first(513), 1500);
        require(u4 && packet::parse_udp4(*u4).has_value(), "make/parse udp4 checksum");
        auto u6 = packet::make_udp6({0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
                                    {0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11},
                                    23456, 53, std::span(csum_buf).first(513), 1500);
        require(u6 && packet::parse_udp6(*u6).has_value(), "make/parse udp6 checksum");

        auto rb = tcp::ReceiveBuffer::create(0xfffffffe, 32);
        require(rb.has_value(), "ReceiveBuffer create");
        std::array<std::uint8_t, 4> d1{'c', 'd', 'e', 'f'}, d2{'j', 'k', 'l', 'm'}, d3{'w', 'x', 'y', 'z'};
        auto r1 = rb->insert(1, d1);
        auto r2 = rb->insert(7, d2);
        auto r3 = rb->insert(15, d3);
        require(r1.accepted == 4 && r2.accepted == 4 && r3.accepted == 4, "ReceiveBuffer OOO accept");
        auto [blocks, nblocks] = rb->sack_blocks();
        require(nblocks == 3 && blocks[0].left == 15 && blocks[0].right == 19 &&
                blocks[1].left == 1 && blocks[1].right == 5 && blocks[2].left == 7 && blocks[2].right == 11,
                "ReceiveBuffer SACK interval list");
        std::array<std::uint8_t, 3> d0{'a', 'b', 'c'};
        auto r0 = rb->insert(0xfffffffe, d0);
        require(r0.accepted == 3 && rb->ready() == 7 && rb->next() == 5, "ReceiveBuffer wrap merge");
        std::array<std::uint8_t, 5> out{};
        require(rb->read(out) == 5 && rb->ready() == 2 && rb->next() == 5, "ReceiveBuffer read shift");
        auto [blocks2, nb2] = rb->sack_blocks();
        require(nb2 == 2 && blocks2[0].left == 15 && blocks2[0].right == 19, "ReceiveBuffer SACK post-read");
        require(rb->insert_fin(11) == tcp::FinResult::accepted, "ReceiveBuffer fin trims tail OOO");
        auto [blocks3, nb3] = rb->sack_blocks();
        require(nb3 == 1 && blocks3[0].left == 7 && blocks3[0].right == 11, "ReceiveBuffer tail trimmed at fin");

        auto syn = packet::make_tcp4({.source = {10, 0, 0, 2}, .destination = {1, 1, 1, 1},
            .source_port = 40000, .destination_port = 443, .sequence = 100, .flags = 0x02, .window = 8192}, 1500);
        auto sv = packet::parse_tcp4(*syn);
        auto conn = tcp::PassiveConnection::accept(*sv, 500, 4096, 1);
        require(conn.has_value(), "PassiveConnection accept");
        auto ack3 = packet::Tcp4View{.source = sv->source, .destination = sv->destination,
            .source_port = 40000, .destination_port = 443, .sequence = 101, .acknowledgement = 501, .flags = 0x10, .window = 8192};
        require(conn->input(ack3, 2).has_value(), "handshake complete");
        require(conn->close_send().has_value() && conn->fin_ready() && conn->fin_sent(3).has_value(), "fin sent");
        auto ack_fin_pair = packet::Tcp4View{.source = sv->source, .destination = sv->destination,
            .source_port = 40000, .destination_port = 443, .sequence = 101, .acknowledgement = 502, .flags = 0x11, .window = 8192};
        require(conn->input(ack_fin_pair, 4).has_value(), "enter TIME_WAIT");
        require(conn->time_wait_deadline().has_value(), "TIME_WAIT armed");
        require(conn->input(ack_fin_pair, 5).has_value(), "duplicate FIN in TIME_WAIT after release_storage");

        udp::RoutedBridge4 rb4(udp::Mapping::endpoint_independent, udp::Filtering::endpoint_independent);
        auto parsed_u4 = packet::parse_udp4(*u4);
        auto prep = rb4.prepare_parsed(*parsed_u4, 10);
        require(prep && rb4.complete(prep->flow, prep->token, true, 10), "parsed UDP send ticket");
        auto owned = rb4.prepare(*u4, 11);
        require(owned && owned->flow == prep->flow && owned->payload.data() != parsed_u4->payload.data(), "owned UDP send");
        require(rb4.complete(owned->flow, owned->token, true, 11).has_value(), "owned UDP send completion");

        auto ct = tcp::ConnectionTable::create(64, 4096);
        require(ct.has_value(), "ConnectionTable create");
        auto dr = tcp::dispatch(*ct, *syn, 500, 10, 1500);
        require(dr && dr->reply.has_value(), "tcp::dispatch SYN without speculative make_tcp");
    }

    auto test_172c() -> void {
        std::vector<rules::ProgramRule> route_rules;
        std::vector<rules::ProgramRule> prog_rules;
        rules::RuleSet dom_set{}, suf_set{}, ip_set{}, unidx_set{};
        for (int i = 0; i < 2000; ++i) {
            auto host = "host-" + std::to_string(i) + ".example.test";
            dom_set.rules.push_back({.type = "domain", .value = host});
        }
        for (int i = 0; i < 2000; ++i) {
            auto suf = "suf" + std::to_string(i) + ".org";
            suf_set.rules.push_back({.type = "domain-suffix", .value = suf});
        }
        for (int i = 0; i < 1200; ++i) {
            auto cidr = "10." + std::to_string(i / 256) + "." + std::to_string(i % 256) + ".0/24";
            ip_set.rules.push_back({.type = "ip-cidr", .value = cidr});
        }
        unidx_set.rules.push_back({.type = "port", .value = "8443"});
        route_rules.push_back({dom_set, {rules::ProgramActionKind::route, 1}});
        route_rules.push_back({suf_set, {rules::ProgramActionKind::route, 2}});
        route_rules.push_back({ip_set, {rules::ProgramActionKind::route, 3}});
        route_rules.push_back({unidx_set, {rules::ProgramActionKind::route, 4}});
        auto rm = rules::RouteProgram::compile_policy(route_rules, 0, 5);
        require(rm.has_value(), "RouteProgram compile_policy 5201 rules");
        auto pf_dom = rm->preflight("host-1999.example.test");
        auto pf_suf = rm->preflight("sub.suf1500.org");
        auto pf_miss = rm->preflight("unknown.invalid");
        require(pf_dom && *pf_dom == 1, "preflight indexed domain before IP conflict");
        require(pf_suf && *pf_suf == 2, "preflight indexed suffix");
        require(pf_miss && !pf_miss->has_value(), "preflight miss conflicts with trailing IP rule (outbound 3 != default 0)");
        auto pf_port = rm->preflight(rules::MatchInput{.domain = "unknown.invalid", .port = 8443});
        require(pf_port && !pf_port->has_value(), "preflight port=8443 conflicts with earlier unknown IP outbound=3");
        auto pf_port_with_ip = rm->preflight(rules::MatchInput{.domain = "unknown.invalid", .ip = "9.9.9.9", .port = 8443});
        require(pf_port_with_ip && *pf_port_with_ip == 4, "preflight with non-matching IP matches unindexed port=8443");

        prog_rules.push_back({dom_set, {rules::ProgramActionKind::route, 1}});
        prog_rules.push_back({ip_set, {rules::ProgramActionKind::route, 2}});
        prog_rules.push_back({unidx_set, {rules::ProgramActionKind::route, 3}});
        auto rp = rules::RouteProgram::compile(prog_rules, 4);
        require(rp.has_value(), "RouteProgram compile");
        auto pp_dom = rp->preflight({.explicit_domain = "host-10.example.test"});
        auto pp_unc = rp->preflight({.explicit_domain = "other.test"});
        auto pp_exh = rp->preflight({.explicit_domain = "other.test", .ip = "9.9.9.9", .port = 80});
        require(pp_dom && pp_dom->kind == rules::ProgramPreflightKind::step && pp_dom->step && pp_dom->step->action.outbound == 1,
                "RouteProgram preflight domain hit");
        require(pp_unc && pp_unc->kind == rules::ProgramPreflightKind::uncertain && pp_unc->rule_index == 1,
                "RouteProgram preflight uncertain at IP rule");
        require(pp_exh && pp_exh->kind == rules::ProgramPreflightKind::exhausted, "RouteProgram preflight exhausted");

        udp::FlowTable ft(udp::Mapping::endpoint_independent, udp::Filtering::endpoint_independent, {.flows = 8, .idle_ms = 1000});
        udp::Endpoint4 ep_a{{10, 0, 0, 1}, 1001}, ep_b{{10, 0, 0, 1}, 1002}, rem{{1, 1, 1, 1}, 53};
        auto s1 = ft.open_send(ep_a, rem, 100);
        require(s1 && ft.finish_send(s1->first, s1->second, true, 100).has_value(), "flow a send");
        auto s2 = ft.open_send(ep_b, rem, 200);
        require(s2 && ft.finish_send(s2->first, s2->second, true, 200).has_value(), "flow b send");
        require(ft.accept_reply(s1->first, rem, 900).has_value(), "touch flow a moves to LRU tail");
        auto ex1 = ft.expire(1300);
        require(ex1 && *ex1 == 1 && ft.size() == 1, "O(1) LRU expired b and kept touched a");
        require(ft.set_flow_idle_ms(s1->first, 200), "custom idle override");
        auto ex2 = ft.expire(1400);
        require(ex2 && *ex2 == 1 && ft.size() == 0, "custom idle fallback expiry");

        auto a = ft.open_send(ep_a, rem, 1500);
        auto b = ft.open_send(ep_b, rem, 1500);
        require(a && b && ft.finish_send(a->first, a->second, true, 1500) &&
                ft.finish_send(b->first, b->second, true, 1500), "send both custom flows");
        require(ft.set_flow_idle_ms(a->first, 100) && ft.set_flow_idle_ms(b->first, 120), "custom flow deadlines");
        require(ft.accept_reply(a->first, rem, 1550) && ft.accept_reply(a->first, rem, 1550) &&
                ft.expire(1620) == 1 && ft.accept_reply(a->first, rem, 1620) &&
                ft.expire(1720) == 1, "touch moves heap root later, same-time replies retain deadline");

        std::array<std::size_t, 2> caps{1, 1};
        dns_shared::GroupSnapshot gs(caps, dns_shared::GroupSnapshot::SharedCapacity{16}, 1, 5000);
        auto rdr = gs.reader(0);
        auto miss = gs.lookup(0, {1, "miss.test", 1}, 1000, rdr);
        require(miss && !miss->has_value(), "GroupSnapshot lock-free miss");
        auto tok = gs.begin_query(1, {1, "peer.test", 1});
        require(tok && gs.publish(1, {1, "peer.test", 1}, {.addresses = {{.size = 4, .bytes = {1, 2, 3, 4}}}, .ttl = 60}, 1000, *tok).has_value(),
                "GroupSnapshot publish peer group");
        auto adopt_hit = gs.lookup(0, {1, "peer.test", 1}, 1050, rdr);
        require(adopt_hit && adopt_hit->has_value(), "GroupSnapshot peer adopt on miss");

        std::string const sample_cfg =
            "log { level \"info\"; }\n"
            "dns { listen host=\"127.0.0.1\" port=5353; servers { udp \"plain\" host=\"1.1.1.1\" port=53; }; final \"plain\"; }\n"
            "inbounds { socks5 \"local\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\n"
            "outbounds { direct; selector \"grp\" { member \"direct\"; selected \"direct\"; }; }\n"
            "routing { final \"grp\"; }\n";
        auto ids = config::reload_identities(sample_cfg);
        config::ReloadIdentities parsed;
        require(ids && config::parse_kdl(sample_cfg, &parsed) && ids->full == parsed.full &&
                ids->dns_policy == parsed.dns_policy && ids->tun_live == parsed.tun_live, "single-pass reload identities");
        require(ids && !ids->full.contains("selected") && !ids->full.contains("log {"), "reload excludes mutable fields");
        require(!ids->dns_policy.contains("listen") && !ids->dns_policy.contains("inbounds") &&
                ids->dns_policy.contains("routing") && ids->dns_policy.contains("server"), "DNS policy identity");
        require(ids->tun_live.contains("listen") && ids->tun_live.contains("inbounds") &&
                !ids->tun_live.contains("routing") && !ids->tun_live.contains("server"), "TUN identity");

        FdGuard srv{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        FdGuard cli{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        sockaddr_in sa{.sin_family = AF_INET, .sin_port = 0, .sin_addr = {htonl(INADDR_LOOPBACK)}};
        socklen_t salen = sizeof(sa);
        require(::bind(srv.fd, reinterpret_cast<sockaddr*>(&sa), salen) == 0 && ::listen(srv.fd, 1) == 0, "tcp listen");
        require(::getsockname(srv.fd, reinterpret_cast<sockaddr*>(&sa), &salen) == 0, "getsockname tcp");
        require(::connect(cli.fd, reinterpret_cast<sockaddr const*>(&sa), salen) == 0, "connect tcp");
        sockaddr_in csa{}; socklen_t csalen = sizeof(csa);
        require(::getsockname(cli.fd, reinterpret_cast<sockaddr*>(&csa), &csalen) == 0, "getsockname client");
        std::array<std::uint8_t, 4> lo{127, 0, 0, 1};
        auto tup = platform::make_loopback_socket_tuple(false, lo, ntohs(csa.sin_port), lo, ntohs(sa.sin_port));
        require(tup.has_value(), "loopback socket tuple");
        tup->need_process = false;
        auto owner = platform::lookup_socket_owner(*tup);
        if (owner) require(owner->pid == 0 && owner->uid == static_cast<std::uint32_t>(::getuid()),
                           "NETLINK_SOCK_DIAG need_process=false returns uid without proc scan");

        cli::tun_enabled::TunUdpOwnerCache ucache;
        auto r_uid = rules::RouteProgram::compile_policy(std::array{rules::ProgramRule{{.rules = {{.type = "source-uid", .value = std::to_string(::getuid())}}}, {rules::ProgramActionKind::route, 0}}},
            0, 1, rules::SourceMetadata::provided);
        require(r_uid.has_value(), "compile source-uid rule");
        struct DummyOrd { rules::RouteProgram const& program; };
        DummyOrd const* no_ord = nullptr;
        // UDP lookups only cache successful matches. Keep distinct source ports
        // alive throughout the capacity test, even on a busy host.
        std::array<FdGuard, 6> sources{};
        std::array<std::uint16_t, 6> ports{};
        for (std::size_t i = 0; i < sources.size(); ++i) {
            auto& fd = sources[i].fd;
            fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            require(fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr const*>(&sa), salen) == 0, "connect udp");
            require(::getsockname(fd, reinterpret_cast<sockaddr*>(&csa), &csalen) == 0, "getsockname udp");
            ports[i] = ntohs(csa.sin_port);
        }
        auto lookup = [&](auto& cache, std::uint64_t now, std::uint16_t port) {
            return cli::tun_enabled::lookup_tun_owner_cached(cache, now, lo, port, lo, ntohs(sa.sin_port), *r_uid, no_ord);
        };
        auto first = lookup(ucache, 1000, ports.front());
        require(first && first->uid == ::getuid() && ucache.size() == 1, "TunUdpOwnerCache inserted entry");
        require(lookup(ucache, 7000, ports.front()).has_value() && ucache.size() == 1,
                "TunUdpOwnerCache TTL overwrite updates slot in place");
        cli::tun_enabled::TunUdpOwnerCache bounded_cache(4);
        for (auto port : ports)
            require(lookup(bounded_cache, 1000, port).has_value(), "TunUdpOwnerCache found UDP owner");
        require(bounded_cache.size() == 4, "TunUdpOwnerCache ClockTable enforces capacity bound");
        cli::tun_enabled::TunUdpOwnerCache zero_cache(0);
        require(lookup(zero_cache, 1000, ports.front()).has_value() && zero_cache.size() == 0,
                "TunUdpOwnerCache zero capacity bypasses upsert safely");
        ::close(std::exchange(sources.front().fd, -1));
        require(lookup(ucache, 8000, ports.front()).has_value() && ucache.size() == 1,
                "TunUdpOwnerCache hot hit survives socket close");
        require(!lookup(ucache, 12000, ports.front()), "TunUdpOwnerCache expires at TTL");
        cli::tun_enabled::TunUdpOwnerCache empty;
        require(!lookup(empty, 12000, ports.front()) && empty.size() == 0, "TunUdpOwnerCache skips misses");
    }
    auto list_open_pipes() -> std::set<std::string> {
        std::set<std::string> out;
        std::error_code ec;
        for (auto const& ent : std::filesystem::directory_iterator("/proc/self/fd", ec)) {
            auto target = std::filesystem::read_symlink(ent.path(), ec);
            if (!ec) {
                auto s = target.string();
                if (s.starts_with("pipe:[")) out.insert(std::move(s));
            }
        }
        return out;
    }

    auto test_splice_pipe_pool() -> void {
        ::signal(SIGPIPE, SIG_IGN);
        auto baseline_pipes = list_open_pipes();

        FdGuard origin{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        require(origin.fd >= 0, "splice test origin socket");
        int one = 1;
        (void)::setsockopt(origin.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in oaddr{.sin_family = AF_INET, .sin_port = 0, .sin_addr = {htonl(INADDR_LOOPBACK)}};
        socklen_t olen = sizeof(oaddr);
        require(::bind(origin.fd, reinterpret_cast<sockaddr*>(&oaddr), olen) == 0 && ::listen(origin.fd, 8) == 0, "splice origin listen");
        require(::getsockname(origin.fd, reinterpret_cast<sockaddr*>(&oaddr), &olen) == 0, "splice origin getsockname");
        auto origin_port = ntohs(oaddr.sin_port);

        std::atomic<bool> stop_origin{false};
        std::thread origin_thr([&] {
            for (int conn_idx = 0; conn_idx < 4 && !stop_origin.load(); ++conn_idx) {
                int cfd = ::accept4(origin.fd, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd < 0) break;
                FdGuard cg{cfd};
                if (conn_idx == 2) {
                    // Dirty connection: blast 256 KiB of 'X' until client RSTs without draining.
                    std::vector<char> junk(256 * 1024, 'X');
                    std::size_t off = 0;
                    while (off < junk.size()) {
                        ssize_t w = ::send(cfd, junk.data() + off, junk.size() - off, MSG_NOSIGNAL);
                        if (w <= 0) break;
                        off += static_cast<std::size_t>(w);
                    }
                    continue;
                }
                std::array<char, 8192> buf{};
                for (;;) {
                    ssize_t r = ::recv(cfd, buf.data(), buf.size(), 0);
                    if (r <= 0) break;
                    std::size_t off = 0;
                    while (off < static_cast<std::size_t>(r)) {
                        ssize_t w = ::send(cfd, buf.data() + off, static_cast<std::size_t>(r) - off, MSG_NOSIGNAL);
                        if (w <= 0) break;
                        off += static_cast<std::size_t>(w);
                    }
                }
            }
        });

        auto srv = relay::Server::create();
        require(srv.has_value(), "splice test server create");
        require((*srv)->enable_traffic_stats(), "track fixed TCP sessions");
        require((*srv)->set_tcp_splice_pipes(64), "enable splice pipe pool");
        require((*srv)->set_fixed_tcp_target("127.0.0.1", origin_port), "set fixed tcp target");
        auto bound = (*srv)->start(0, relay::Inbound::fixed_tcp, 1);
        require(bound.has_value(), "start splice fixed_tcp server");

        std::atomic<bool> stop_poll{false};
        std::atomic<bool> awaiting_idle{false};
        std::thread poll_thr([&] {
            while (!stop_poll.load()) {
                (*srv)->poll(std::chrono::milliseconds(5));
                if (awaiting_idle.load() && (*srv)->traffic_totals().active_sessions == 0) {
                    awaiting_idle.store(false);
                    awaiting_idle.notify_one();
                }
            }
        });
        auto await_idle = [&] {
            awaiting_idle.store(true);
            awaiting_idle.wait(true);
        };

        auto connect_proxy = [&]() -> int {
            int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            require(fd >= 0, "connect proxy socket");
            sockaddr_in pa{.sin_family = AF_INET, .sin_port = htons(*bound), .sin_addr = {htonl(INADDR_LOOPBACK)}};
            require(::connect(fd, reinterpret_cast<sockaddr const*>(&pa), sizeof(pa)) == 0, "connect proxy");
            return fd;
        };
        auto run_clean_echo = [&](char fill, std::size_t len) {
            FdGuard cli{connect_proxy()};
            std::string sent(len, fill), got;
            got.reserve(len);
            std::size_t off = 0;
            while (off < sent.size()) {
                ssize_t w = ::send(cli.fd, sent.data() + off, sent.size() - off, MSG_NOSIGNAL);
                require(w > 0, "clean echo send");
                off += static_cast<std::size_t>(w);
            }
            require(::shutdown(cli.fd, SHUT_WR) == 0, "clean echo shutdown wr");
            std::array<char, 8192> buf{};
            for (;;) {
                ssize_t r = ::recv(cli.fd, buf.data(), buf.size(), 0);
                if (r == 0) break;
                require(r > 0, "clean echo recv");
                got.append(buf.data(), static_cast<std::size_t>(r));
            }
            await_idle();
            require(got == sent, "clean splice echo exact payload (zero cross-conn bleed)");
        };

        // 1 & 2: Two clean half-closed relays -> pipe reused cleanly without leak.
        run_clean_echo('A', 64 * 1024);
        auto pipes_after_1 = list_open_pipes();
        require(pipes_after_1.size() > baseline_pipes.size(), "clean splice returned pipe(s) to pool");
        run_clean_echo('B', 64 * 1024);
        auto pipes_after_2 = list_open_pipes();
        require(pipes_after_2.size() <= pipes_after_1.size(), "clean splice reused pooled pipes without growth");

        // 3: Abrupt RST mid-transfer while origin blasts 'X' -> dirty pipe MUST be closed, never reused.
        {
            FdGuard dirty{connect_proxy()};
            linger lg{1, 0};
            (void)::setsockopt(dirty.fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
            char first{};
            require(::recv(dirty.fd, &first, 1, MSG_PEEK) == 1 && first == 'X', "dirty relay has unread data");
        }
        await_idle();

        // 4: Subsequent clean relay MUST see zero 'X' bytes from aborted pipe.
        run_clean_echo('C', 32 * 1024);

        stop_poll.store(true);
        poll_thr.join();
        (*srv)->stop();
        stop_origin.store(true);
        ::shutdown(origin.fd, SHUT_RDWR);
        origin_thr.join();
        auto pipes_after_stop = list_open_pipes();
        require(pipes_after_stop.size() <= baseline_pipes.size(), "server stop closed all pooled splice pipes");
    }
}
#include "support/traffic_registry_growth.hpp"
#include "support/principal_registry.hpp"
int main() {
    test_traffic_registry();
    test_principal_registry();
    test_172a();
    test_172b();
    test_172c();
    test_splice_pipe_pool();
    std::cout << "BATCH 172 FASTPATH + SPLICE PIPE POOL UNIT TESTS PASSED\n";
    return 0;
}
