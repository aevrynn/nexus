#include "../include/nexus/core_c_api.h"
#include <cassert>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

import std;
import config;
import relay;
import relay.tun_tcp_resets;
import rules;
import platform.socket_options;
import platform.network_state;
import platform.tun_bridge;
import platform.nftables;
import packet;
import packet.fd;
import packet.tun_device;
import packet.tun_network_plan;
import packet.tun_network_darwin;
import packet.tun_network_windows;
import cli.tun_host;
import cli.tun_tcp;
import cli.tun_enabled;
import tcp.engine;
import dns.fakeip;
import dns.fakeip_shared;
import state.fakeip;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) {
            std::cerr << "FAIL: " << msg << '\n';
            std::exit(1);
        }
    }

    auto test_protect_fd() -> void {
        struct State { int last_fd = -1; int rc = 0; unsigned calls = 0; } state;
        auto cb = +[](int fd, void* ctx) -> int {
            auto* s = static_cast<State*>(ctx);
            s->last_fd = fd;
            ++s->calls;
            return s->rc;
        };
        nexus_core_set_protect_fd_callback(cb, &state);
        require(platform::has_protect_fd_callback(), "protect_fd registered");
        platform::SocketBinding empty_binding;
        require(empty_binding.configured(), "SocketBinding::configured reflects global protect_fd");

        auto sock = platform::open_physical_socket(false, true, false, {});
        require(sock.has_value(), "open physical UDP socket");
        auto err = platform::apply_socket_binding(*sock, empty_binding, true);
        require(!err && state.calls == 1 && state.last_fd == *sock, "protect_fd invoked on physical socket");

        state.rc = EACCES;
        auto err2 = platform::apply_socket_binding(*sock, empty_binding, true);
        require(err2 == std::errc::permission_denied && state.calls == 2, "protect_fd rejection propagates errno");

        platform::close_unadopted_socket(*sock);
        nexus_core_set_protect_fd_callback(nullptr, nullptr);
        require(!platform::has_protect_fd_callback(), "protect_fd cleared cleanly");
    }

    auto test_fakeip_ranges() -> void {
        using namespace std::chrono_literals;
        constexpr std::uint32_t base = 0xc6120000u;
        dns::FakeIpShared registry(2, {}, dns::FakeIpIpv6Range{{0xfd, 0x12}, 48});
        require(!registry.contains(base) && !registry.acquire(base, 0), "unpublished ranges fail closed");
        require(registry.reserve(base + 256, base + 511) &&
                registry.add(base, base + 255, base + 1, base + 254, 60s, 1s) && registry.seal(),
                "publish the configured and historical ranges");
        require(!registry.reserve(0, 1), "cannot change published bounds");
        std::array<std::uint8_t, 16> mapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 198, 18, 0, 1};
        std::array<std::uint8_t, 16> alias{0xfd, 0x12};
        require(registry.contains(alias).value_or(false) && !registry.acquire(alias, 0),
                "an IPv6 alias with no backing address stays protected");
        alias[7] = 1;
        require(registry.contains(alias).value_or(false) && !registry.acquire(alias, 0),
                "unused portion of the IPv6 prefix stays protected");
        std::latch ready(3);
        auto reader = [&] {
            ready.arrive_and_wait();
            for (int i = 0; i < 4096; ++i) {
                auto outside = registry.acquire(base - 1, 0);
                require(outside && !*outside && !registry.contains(base + 512).value_or(true) &&
                        registry.contains(mapped).value_or(false) && registry.contains(base + 511).value_or(false),
                        "normal addresses bypass the pools while reserved and retiring ranges stay protected");
            }
        };
        std::jthread first(reader), second(reader);
        ready.arrive_and_wait();
        require(registry.retire(base) && !registry.acquire(mapped, 0) && registry.contains(base).value_or(false),
                "retiring a range never makes its addresses routable");
    }

    auto test_route_plans_and_attach() -> void {
        auto v4 = packet::parse_tun_cidr("172.19.0.1/30");
        auto v6 = packet::parse_tun_cidr("fdfe:dcba:9876::1/126");
        require(v4 && v6, "parse IPv4 and IPv6 CIDRs");
        packet::TunRoutePlanInput in{
            .inet4 = *v4, .inet6 = *v6, .mtu = 1500, .auto_route = true, .route_exclude_private = true
        };
        auto plan = packet::plan_cross_platform_tun_routes(in);
        require(plan.has_value() && plan->addresses.size() == 2 &&
            plan->routes.size() == 4 && plan->excludes.size() == 7,
            "dual-stack split default routes + 7 private excludes");

        auto bad_darwin = packet::plan_darwin_tun_network(in, "eth0");
        require(!bad_darwin.has_value(), "Darwin rejects non-utun name");
        auto ok_darwin = packet::plan_darwin_tun_network(in, "utun7");
        require(ok_darwin.has_value(), "Darwin accepts utun7");

        auto bad_v6_mtu = in;
        bad_v6_mtu.mtu = 1200;
        require(!packet::plan_windows_tun_network(bad_v6_mtu).has_value(), "IPv6 rejects MTU < 1280");

        int sv[2]{-1, -1};
        require(::socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0, "socketpair for Android external tun-fd");
        int f0 = ::fcntl(sv[0], F_GETFL, 0);
        require(::fcntl(sv[0], F_SETFL, f0 | O_NONBLOCK) == 0, "nonblock socketpair");
        require(!packet::LinuxTun::attach(sv[0], packet::TunFdOwnership::borrow).has_value(),
            "strict LinuxTun::attach rejects non-TUN fd");
        auto ext = packet::LinuxTun::attach_external(sv[1], packet::TunFdOwnership::borrow, false);
        require(ext.has_value() && ext->name() == "tun-android",
            "Android attach_external skips TUNGETIFF ioctl and sets O_NONBLOCK");
        ext->close();
        require((::fcntl(sv[1], F_GETFL, 0) & O_NONBLOCK) == 0,
            "borrow attach_external restores blocking flag on close");

        nexus_core_set_tun_fd(sv[0], 0, 1);
        auto ov = platform::consume_external_tun_fd();
        require(ov && ov->fd == sv[0] && !ov->adopt && ov->skip_ioctl, "C-API set_tun_fd roundtrip");
        ::close(sv[0]); ::close(sv[1]);
    }

    std::binary_semaphore bridge_failed{0};

    auto test_tun_reset_backpressure() -> void {
        using Reason = relay::TcpResetReason;
        using Ops = cli::tun_enabled::TunTcpOps;
        struct Host { auto notify_tx() noexcept -> void {} } host;
        packet::MemoryLink link({1500, 1, 1500});
        auto table = tcp::ConnectionTable::create(2, 8);
        require(table.has_value(), "create TCP reset table");
        tcp::MemoryEngine engine(link, *table);
        auto open = [&](std::uint16_t port) {
            packet::Tcp4View frame{.source={10,0,0,1}, .destination={10,0,0,2}, .source_port=port,
                                   .destination_port=80, .sequence=99, .flags=2};
            auto id = table->open(frame, 50, 0);
            require(id.has_value(), "open TCP reset flow");
            frame.flags = 0x10;
            frame.sequence = 100;
            frame.acknowledgement = 51;
            frame.window = 8;
            require(table->get(*id)->input(frame, 0).has_value(), "establish TCP reset flow");
            return *id;
        };
        auto id = open(1234);
        auto other = open(1235);
        require(link.send(packet::Side::second, packet::Bytes{42}).has_value(), "fill TCP reset link");
        auto expected = relay::tun_tcp_reset_counts();
        Ops::reset_or_abort(host, *table, engine, id, Reason::connect_timeout);
        ++expected[std::to_underlying(Reason::connect_timeout)];
        require(relay::tun_tcp_reset_counts() == expected, "count the retained local reset once");
        Ops::reset_or_abort(host, *table, engine, id, Reason::finish);
        Ops::reset_or_abort(host, *table, engine, other, Reason::transfer);
        require(!table->get(other) && relay::tun_tcp_reset_counts() == expected,
                "repeated reset and unrelated abort do not increment reset counters");
    }

    auto test_ios_bridge_e2e() -> void {
        struct Capture {
            std::mutex mutex;
            std::condition_variable cv;
            std::vector<std::vector<std::uint8_t>> pkts;
        } cap;
        auto on_out = +[](std::uint8_t const* data, std::size_t len, void* ctx) {
            auto* c = static_cast<Capture*>(ctx);
            {
                std::lock_guard lock(c->mutex);
                c->pkts.emplace_back(data, data + len);
            }
            c->cv.notify_all();
        };
        require(nexus_core_tun_bridge_enable(1, 1500, on_out, &cap) == 0, "enable C-API TUN bridge");
        auto bridge = platform::global_tun_bridge();
        require(bridge != nullptr && bridge->device_name() == "nexus-bridge", "global bridge created");

        auto server = relay::Server::create();
        require(server.has_value(), "create relay::Server");
        require((*server)->set_routes({}, relay::RouteAction::block).has_value(), "block bridged TCP locally");
        config::TunInbound tun_cfg;
        tun_cfg.mtu = 1500;
        tun_cfg.interface_name = "utun-ios";
        cli::tun_enabled::TunHost host(**server, tun_cfg);
        auto started = host.start(bridge);
        require(started.has_value() && *started == "nexus-bridge", "TunHost started on ExternalTunBridge");

        auto expected_resets = relay::tun_tcp_reset_counts();
        packet::Tcp4View client{.source={10,0,0,2}, .destination={198,51,100,42}, .source_port=41234,
            .destination_port=80, .sequence=0x10203040u, .flags=2, .window=65535};
        auto syn = packet::make_tcp4(client);
        require(syn && nexus_core_tun_bridge_inject(syn->data(), syn->size()) == 0, "inject raw IPv4 TCP SYN");

        std::vector<std::uint8_t> reply;
        {
            std::unique_lock lock(cap.mutex);
            bool got = cap.cv.wait_for(lock, std::chrono::seconds(2), [&] { return !cap.pkts.empty(); });
            require(got, "TunHost emits outbound IPv4 TCP SYN-ACK over bridge");
            reply = std::move(cap.pkts.front());
        }
        require(reply.size() >= 40 && (reply[0] >> 4) == 4 && reply[9] == 6 &&
            reply[12] == 198 && reply[13] == 51 && reply[14] == 100 && reply[15] == 42 &&
            reply[16] == 10 && reply[17] == 0 && reply[18] == 0 && reply[19] == 2 &&
            ((reply[33] & 0x12) == 0x12), "valid IPv4 SYN-ACK returned from nexus-bridge");

        require(relay::tun_tcp_reset_counts() == expected_resets, "SYN-ACK does not count as a reset");
        auto syn_ack = packet::parse_tcp4(reply);
        require(syn_ack.has_value(), "parse bridged TCP handshake");
        client.flags = 0x10;
        ++client.sequence;
        client.acknowledgement = syn_ack->sequence + 1;
        auto bytes = packet::make_tcp4(client);
        require(bytes && nexus_core_tun_bridge_inject(bytes->data(), bytes->size()) == 0, "complete bridged TCP handshake");
        {
            std::unique_lock lock(cap.mutex);
            bool got = cap.cv.wait_for(lock, std::chrono::seconds(2), [&] {
                return std::ranges::any_of(cap.pkts, [](auto const& pkt) {
                    auto reset = packet::parse_tcp4(pkt);
                    return reset && reset->flags == 0x14 && reset->destination_port == 41234;
                });
            });
            require(got, "local policy rejection returns a TCP reset");
        }
        ++expected_resets[std::to_underlying(relay::TcpResetReason::reject)];
        require(relay::tun_tcp_reset_counts() == expected_resets, "count only the locally rejected TCP flow");
        host.stop();
        require(nexus_core_tun_bridge_enable(0, 0, nullptr, nullptr) == 0, "disable C-API TUN bridge");

        // Closing bridge triggers fatal error propagation on TunHost::healthy().
        require(nexus_core_tun_bridge_enable(1, 1500, nullptr, nullptr) == 0, "re-enable bridge");
        auto b2 = platform::global_tun_bridge();
        cli::tun_enabled::TunHost host2(**server, tun_cfg, {}, {}, []() noexcept { bridge_failed.release(); });
        require(host2.start(b2).has_value(), "start TunHost for bridge close health test");
        b2->close();
        require(bridge_failed.try_acquire_for(std::chrono::seconds(2)), "bridge failure wakes the supervisor");
        require(!host2.healthy() && host2.failure().has_value(),
            "TunHost marks unhealthy when TUN bridge closes");
        host2.stop();
        require(nexus_core_tun_bridge_enable(0, 0, nullptr, nullptr) == 0, "cleanup bridge");
    }

    auto test_p0_fd_drop_direct_protect_and_fd_sock() -> void {
        int sv[2]{-1, -1};
        require(::socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0, "socketpair for FdPump drop test");
        int f0 = ::fcntl(sv[0], F_GETFL, 0);
        require(::fcntl(sv[0], F_SETFL, f0 | O_NONBLOCK) == 0, "set O_NONBLOCK");
        ::close(sv[1]); // permanent ECONNREFUSED on write

        packet::MemoryLink link({1500, 8, 65536});
        auto pump = packet::FdPump::create(sv[0], link, 1500);
        require(pump.has_value(), "FdPump::create");
        std::vector<std::uint8_t> pkt(20, 0x45);
        require(link.send(packet::Side::second, pkt).has_value(), "enqueue outbound packet");
        auto st = pump->step();
        auto st2 = pump->step();
        require(st.output_error.has_value() && !st2.output_error.has_value(),
            "non-temporary FdPump write error drops bad packet without wedging");
        ::close(sv[0]);

        // NEXUS_TUN_FD_SOCK SCM_RIGHTS handoff end-to-end test.
        auto sock_path = std::filesystem::temp_directory_path() /
            ("nexus-tun-sock-" + std::to_string(::getpid()) + ".sock");
        std::error_code ec;
        std::filesystem::remove(sock_path, ec);
        int srv = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        require(srv >= 0, "create AF_UNIX server");
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::ranges::copy(sock_path.string(), addr.sun_path);
        require(::bind(srv, reinterpret_cast<sockaddr const*>(&addr), sizeof(addr)) == 0 && ::listen(srv, 1) == 0,
            "bind/listen NEXUS_TUN_FD_SOCK");
        int tun_sv[2]{-1, -1};
        require(::socketpair(AF_UNIX, SOCK_DGRAM, 0, tun_sv) == 0, "socketpair as mock Android TUN");
        std::jthread sender([&] {
            int cli = ::accept(srv, nullptr, nullptr);
            if (cli >= 0) {
                char b = 0;
                if (::recv(cli, &b, 1, 0) == 1) {
                    iovec iov{&b, 1};
                    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> cbuf{};
                    msghdr msg{};
                    msg.msg_iov = &iov; msg.msg_iovlen = 1;
                    msg.msg_control = cbuf.data(); msg.msg_controllen = cbuf.size();
                    auto* cm = CMSG_FIRSTHDR(&msg);
                    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
                    std::memcpy(CMSG_DATA(cm), &tun_sv[0], sizeof(int));
                    (void)::sendmsg(cli, &msg, MSG_NOSIGNAL);
                }
                ::close(cli);
            }
        });
        ::setenv("NEXUS_TUN_FD_SOCK", sock_path.c_str(), 1);
        auto cfg = config::parse_kdl(R"kdl(
inbounds { inbound "android-tun" type="tun" { mtu 1400; }; }
outbounds { outbound "direct" type="direct"; }
routing { final "direct"; }
)kdl");
        require(cfg.has_value(), "parse Android-style TUN config");
        auto r_srv = relay::Server::create();
        require(r_srv.has_value(), "create server for NEXUS_TUN_FD_SOCK");
        require((*r_srv)->set_routes({}, relay::RouteAction::direct).has_value(), "configure direct UDP route");
        cli::tun_enabled::Runtime rt;
        rt.resize(1);
        require(rt.configure(0, cfg->inbounds[0], *cfg).has_value(), "configure TUN runtime");
        auto started_name = rt.start(0, **r_srv);
        require(started_name.has_value() && *started_name == "tun-android",
            "Runtime::start receives TUN FD over NEXUS_TUN_FD_SOCK");
        // Count constructed dial sockets rather than testing ephemeral port numbers,
        // which a kernel is free to reuse immediately after closing a UDP socket.
        int peer = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof(local);
        require(peer >= 0 && !::bind(peer, reinterpret_cast<sockaddr*>(&local), len) &&
            !::getsockname(peer, reinterpret_cast<sockaddr*>(&local), &len), "bind loopback UDP peer");
        std::atomic<unsigned> opened{0};
        nexus_core_set_protect_fd_callback(+[](int, void* ctx) {
            ++*static_cast<std::atomic<unsigned>*>(ctx);
            return 0;
        }, &opened);
        auto send_udp = [&](std::uint8_t marker) {
            auto wire = packet::make_udp4({10,0,0,2}, {127,0,0,1}, 41999, ntohs(local.sin_port), std::array{marker});
            require(wire && ::send(tun_sv[1], wire->data(), wire->size(), 0) == static_cast<ssize_t>(wire->size()),
                    "inject UDP into mock TUN");
            pollfd ready{peer, POLLIN, 0};
            std::uint8_t payload = 0;
            require(::poll(&ready, 1, 2000) == 1 && ::recv(peer, &payload, 1, MSG_DONTWAIT) == 1 && payload == marker,
                    "direct UDP delivered to loopback peer");
        };
        send_udp(1);
        send_udp(2);
        require(opened.load() == 1, "unchanged TUN flow reuses UDP socket");
        // With no packets in flight, processing the request must release
        // the pending snapshot without waiting for another packet or stop.
        std::binary_semaphore consumed{0};
        auto snapshot = std::shared_ptr<platform::network::Snapshot const>(
            new platform::network::Snapshot{}, [&](auto* p) {
                delete p;
                consumed.release();
            });
        rt.request_memory_reclaim(2);
        rt.request_network_change({{}, snapshot});
        snapshot.reset();
        require(consumed.try_acquire_for(std::chrono::seconds(2)), "idle TUN pump consumed network change");
        require(rt.healthy(), "reclaim and network change preserve TUN");
        send_udp(3);
        require(opened.load() == 2, "same tuple after network change uses a new UDP socket");
        rt.stop();
        nexus_core_set_protect_fd_callback(nullptr, nullptr);
        ::close(peer);
        sender.join();
        ::unsetenv("NEXUS_TUN_FD_SOCK");
        ::close(srv);
        ::close(tun_sv[0]);
        ::close(tun_sv[1]);
        std::filesystem::remove(sock_path, ec);
    }

    auto test_linux_redirect_and_config_polish() -> void {
        std::string excludes;
        for (int i = 0; i < 36; ++i)
            excludes += std::format("    route-exclude \"198.18.{}.0/24\"\n", i);
        auto kdl = std::format(R"kdl(
inbounds {{
    inbound "tun" type="tun" {{
        inet4-address "172.19.0.1/30"
        auto-route #true
        auto-redirect #true
        auto-redirect-input-mark 0x1111
        auto-redirect-output-mark 0x2222
        auto-redirect-reset-mark 0x3333
        include-uid 1000
        include-uid "2000:2999"
        exclude-uid 0
        include-android-user 10
        include-interface "wlan0"
        exclude-interface "rmnet0"
{}
    }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
)kdl", excludes);
        auto cfg = config::parse_kdl(kdl);
        require(cfg.has_value(), cfg ? "" : cfg.error());
        auto const& tun = *cfg->inbounds[0].tun;
        require(tun.extra.auto_redirect_input_mark == 0x1111u &&
            tun.extra.auto_redirect_output_mark == 0x2222u &&
            tun.extra.auto_redirect_reset_mark == 0x3333u &&
            tun.extra.include_uids.size() == 2 && tun.extra.include_uids[1].max == 2999u &&
            tun.extra.exclude_uids.size() == 1 && tun.extra.include_android_users.size() == 1 &&
            tun.extra.include_interfaces.size() == 1 && tun.extra.exclude_interfaces.size() == 1 &&
            tun.route_excludes.size() == 36, "KDL auto-redirect marks, uid ranges, interfaces, 36 excludes");

        auto bridge_cfg = config::parse_kdl(R"kdl(
inbounds {
    inbound "tun" type="tun" {
        device-mode "bridge"
        mtu 1400
    }
}
outbounds { outbound "direct" type="direct"; }
routing { final "direct"; }
)kdl");
        require(bridge_cfg.has_value() && bridge_cfg->inbounds[0].tun->extra.bridge_mode, "device-mode bridge parsed");

        auto skip_cfg = config::parse_kdl(R"kdl(
inbounds {
    inbound "tun" type="tun" {
        device-fd 5 ownership="borrow" skip-ioctl=#true
    }
}
outbounds { outbound "direct" type="direct"; }
routing { final "direct"; }
)kdl");
        require(skip_cfg.has_value() && skip_cfg->inbounds[0].tun->extra.device_fd_skip_ioctl,
            "device-fd skip-ioctl parsed");

        namespace nft = platform::nftables;
        std::vector<nft::Prefix> nft_exc;
        for (std::uint8_t i = 0; i < 40; ++i) nft_exc.push_back({4, 24, {198, 18, i, 0}});
        std::array<nft::UidRange, 2> inc_uids{{{1000, 1000}, {1000000, 1099999}}};
        std::array<nft::UidRange, 1> exc_uids{{{0, 0}}};
        std::array<std::array<char, 16>, 1> inc_ifs{{{'w', 'l', 'a', 'n', '0'}}};
        std::array<std::array<char, 16>, 1> exc_ifs{{{'r', 'm', 'n', 'e', 't', '0'}}};
        nft::Redirect rd{
            .port = 32123, .ipv4 = true, .ipv6 = false, .intercept_dns = true, .socket_mark = 0x6e780001u,
            .excludes = nft_exc, .input_mark = 0x1111u, .output_mark = 0x2222u, .reset_mark = 0x3333u,
            .include_uids = inc_uids, .exclude_uids = exc_uids,
            .include_interfaces = inc_ifs, .exclude_interfaces = exc_ifs
        };
        auto tx = nft::encode("nexus_auto_redirect_polish", &rd, 1);
        require(tx.has_value() && tx->end > 80 && tx->bytes.size() > 512,
            "nftables encodes marks, uid ranges, interfaces, and 40 excludes");

        // Batch 169: nftables::Table stop() cleans up cleanly even without active kernel table
        nft::Table tbl;
        require(!tbl.stop(nft::Clock::now() + std::chrono::milliseconds(50)), "nftables unowned stop returns ok");

        // Batch 169: FakeIpStore::flush() + stop() durability roundtrip
        auto fk_dir = std::filesystem::temp_directory_path() / ("nexus-b169-fakeip-" + std::to_string(::getpid()));
        std::error_code ec;
        std::filesystem::remove_all(fk_dir, ec);
        std::filesystem::create_directories(fk_dir, ec);
        std::filesystem::permissions(fk_dir, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace, ec);
        {
            state::FakeIpScope scope{0xc6120000u, 0xc61200ffu, 0xc6120001u, 0xc61200feu};
            auto store = state::FakeIpStore::open(fk_dir, scope, state::CrashMode::range_reserve);
            require(store.has_value(), "FakeIpStore::open");
            auto a1 = (*store)->assign("alpha.example", 0);
            auto a2 = (*store)->assign("beta.example", 0);
            require(a1.has_value() && a2.has_value() && *a1 != *a2, "FakeIpStore::assign");
            require((*store)->flush().has_value() && (*store)->stop().has_value(), "FakeIpStore::flush + stop");
        }
        {
            state::FakeIpScope scope{0xc6120000u, 0xc61200ffu, 0xc6120001u, 0xc61200feu};
            auto reopened = state::FakeIpStore::open(fk_dir, scope, state::CrashMode::range_reserve);
            require(reopened.has_value(), "FakeIpStore::reopen");
            std::vector<std::string> domains;
            require((*reopened)->visit_recovered([&](state::FakeIpRow const& r) {
                domains.push_back(r.domain); return true;
            }), "FakeIpStore::visit_recovered");
            require(std::ranges::contains(domains, "alpha.example") && std::ranges::contains(domains, "beta.example"),
                "FakeIpStore::flush/stop persisted both domains");
            require((*reopened)->stop().has_value(), "reopened stop");
        }
        std::filesystem::remove_all(fk_dir, ec);
    }
}

int main() {
    test_fakeip_ranges();
    test_protect_fd();
    test_route_plans_and_attach();
    test_tun_reset_backpressure();
    test_ios_bridge_e2e();
    test_linux_redirect_and_config_polish();
    test_p0_fd_drop_direct_protect_and_fd_sock();
    std::cout << "BATCH 189 CROSS-PLATFORM TUN TESTS PASSED\n";
    return 0;
}
