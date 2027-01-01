import std;
import config;
import cli.proxy_selector_state;
import net.tcp_connect;
import net.tcp_fast_open_stream;
import platform.network_state;
import platform.network_selection;
import capy;
import corosio;

namespace io = ::corosio;

namespace {
    template<int Name,int Level=platform::linux_socket_abi::tcp_level>
    struct ProbeOption {
        int value=0;
        template<class Family> auto level(Family) const noexcept -> int { return Level; }
        template<class Family> auto name(Family) const noexcept -> int { return Name; }
        template<class Family> auto data(Family) noexcept -> void* { return &value; }
        template<class Family> auto size(Family) const noexcept -> std::size_t { return sizeof(value); }
        template<class Family> auto resize(Family,std::size_t) noexcept -> void {}
    };
    template<int Name,int Level=platform::linux_socket_abi::tcp_level>
    auto read(io::tcp_socket& socket,int expected) -> bool {
        auto [error,option]=socket.get_option<ProbeOption<Name,Level>>();
        return !error && option.value==expected;
    }
    auto verify(io::tcp_socket& socket,platform::TcpSocketOptions const& options) -> bool {
        auto [error,enabled]=socket.get_option<io::socket_option::keep_alive>();
        return !error && enabled.value()==options.keepalive.value_or(true) &&
            (!options.keepalive_idle_seconds || read<4>(socket,static_cast<int>(*options.keepalive_idle_seconds))) &&
            (!options.keepalive_interval_seconds || read<5>(socket,static_cast<int>(*options.keepalive_interval_seconds))) &&
            (!options.keepalive_count || read<6>(socket,static_cast<int>(*options.keepalive_count)));
    }
    struct InterfaceOption {
        std::array<char,16> bytes{};
        template<class Family> auto level(Family) const noexcept -> int { return 1; }
        template<class Family> auto name(Family) const noexcept -> int { return 25; }
        template<class Family> auto data(Family) noexcept -> void* { return bytes.data(); }
        template<class Family> auto size(Family) const noexcept -> std::size_t { return bytes.size(); }
        template<class Family> auto resize(Family,std::size_t) noexcept -> void {}
    };
    auto binding(io::tcp_socket& socket,io::endpoint const& endpoint,bool ipv6) -> bool {
        platform::TcpSocketOptions policy;
        policy.binding.bind_interface[0]='l'; policy.binding.bind_interface[1]='o';
        policy.binding.inet4_bind_address=std::array<std::uint8_t,4>{127,0,0,2};
        std::array<std::uint8_t,16> local6{};local6[15]=1;policy.binding.inet6_bind_address=local6;
        policy.binding.reuse_addr=true;policy.bind_address_no_port=true;
        if (net::prepare_tcp_socket(socket,endpoint,policy)) return false;
        auto [interface_error,device]=socket.get_option<InterfaceOption>();
        auto [keepalive_error,keepalive]=socket.get_option<io::socket_option::keep_alive>();
        auto local=socket.local_endpoint();
        if (interface_error || device.bytes[0]!='l' || device.bytes[1]!='o' || device.bytes[2] ||
            keepalive_error || keepalive.value() || local.port()!=0 || local.is_v6()!=ipv6 ||
            !read<2,1>(socket,1) || !read<15,1>(socket,0) || !read<24,0>(socket,1)) return false;
        if (ipv6) { if (local.address().to_v6().to_bytes()!=local6) return false; }
        else if (local.address().to_v4().to_bytes()!=*policy.binding.inet4_bind_address) return false;
        socket.close();
        policy.bind_address_no_port=false;
        if (net::prepare_tcp_socket(socket,endpoint,policy)) return false;
        auto bound=socket.local_endpoint();
        if (!bound.port() || !read<24,0>(socket,0)) return false;
        socket.close();
        auto wrong=policy;wrong.binding.bind_interface.fill('x');
        if (net::prepare_tcp_socket(socket,endpoint,wrong)!=std::errc::invalid_argument || socket.is_open()) return false;
        policy.binding.bind_interface={};std::ranges::copy(std::string_view("nexus-missing0"),policy.binding.bind_interface.begin());
        if (net::prepare_tcp_socket(socket,endpoint,policy)!=std::errc::no_such_device) return false;
        socket.close();
        policy.binding.bind_interface={};policy.binding.inet4_bind_address=std::array<std::uint8_t,4>{203,0,113,99};
        std::array<std::uint8_t,16> absent6{};absent6[0]=0x20;absent6[1]=0x01;absent6[2]=0x0d;absent6[3]=0xb8;absent6[15]=1;
        policy.binding.inet6_bind_address=absent6;
        if (net::prepare_tcp_socket(socket,endpoint,policy)!=std::errc::address_not_available) return false;
        socket.close();return true;
    }
    auto run(bool uring,bool ipv6) -> bool {
        auto context=io::make_io_context(uring);
        io::tcp_socket socket(context);
        io::endpoint endpoint=ipv6 ? io::endpoint(io::ipv6_address::loopback(),1) : io::endpoint(io::ipv4_address::loopback(),1);
        if (net::prepare_tcp_socket(socket,endpoint,{}) || socket.is_open()) return false;
        platform::TcpSocketOptions invalid; invalid.keepalive_idle_seconds=0;
        if (net::prepare_tcp_socket(socket,endpoint,invalid)!=std::errc::invalid_argument || socket.is_open()) return false;
        platform::TcpSocketOptions enabled{true,17,3,5};
        if (net::prepare_tcp_socket(socket,endpoint,enabled) || !verify(socket,enabled)) return false;
        platform::TcpSocketOptions disabled; disabled.keepalive=false;
        if (platform::apply_tcp_options(socket.native_handle(),disabled) || !verify(socket,disabled)) return false;
        socket.close();
        platform::TcpSocketOptions implicit; implicit.keepalive_idle_seconds=32767; implicit.keepalive_interval_seconds=32767; implicit.keepalive_count=127;
        if (net::prepare_tcp_socket(socket,endpoint,implicit) || !verify(socket,implicit)) return false;
        socket.close();
        if (platform::apply_tcp_options(-1,{}) || platform::apply_tcp_options(-1,enabled)!=std::errc::bad_file_descriptor) return false;
        invalid=enabled; invalid.keepalive=false;
        if (platform::apply_tcp_options(-1,invalid)!=std::errc::invalid_argument) return false;
        socket.close();
        // Keep the privileged operation separate so EPERM cannot mask a bind failure.
        platform::TcpSocketOptions marked;
        marked.binding.routing_mark = 0x4201;
        auto const mark_error = net::prepare_tcp_socket(socket, endpoint, marked);
        if (socket.is_open() && (mark_error == std::errc::operation_not_permitted ||
                                 mark_error == std::errc::permission_denied)) {
            std::println("SKIP SO_MARK ({}, IPv{}) - {}", uring ? "io_uring" : "epoll", ipv6 ? 6 : 4, mark_error.message());
        } else if (mark_error || !read<36,1>(socket, 0x4201)) {
            std::println("SO_MARK failed - {}", mark_error ? mark_error.message() : "mark readback mismatch");
            return false;
        }
        socket.close();
        return binding(socket,endpoint,ipv6);
    }
    auto test_interface_plan() -> bool {
        // The fallback snapshot reader must coalesce concurrent requests and wake
        // its parked worker on process exit, even when no interface was selected.
        {
            std::array<std::jthread, 4> readers;
            for (auto& reader : readers) reader = std::jthread([] {
                for (int tick = 0; tick < 8; ++tick)
                    (void)net::detail::cached_network_snapshot(1000 + 2000 * tick);
            });
        }
        auto mem = std::make_shared<platform::network::FallbackMemory>();
        platform::TcpSocketOptions opts;
        opts.binding.network = std::make_shared<platform::network::InterfaceSelection>(
            [mem](bool) noexcept -> platform::network::InterfaceCandidates {
                platform::network::InterfaceCandidates c{};
                c.indices.push_back(10); c.tiers.push_back(0);
                c.indices.push_back(20); c.tiers.push_back(1);
                c.fallback_delay = std::chrono::milliseconds(300);
                c.parallel_fallback = true;
                c.fallback_memory = mem;
                return c;
            });
        auto p0 = net::detail::plan_tcp_interfaces(opts, true, true, 1000);
        if (p0.entries.size() != 2 || p0.entries[0].index != 10 || p0.entries[1].index != 20 ||
            !p0.entries[0].supports_v4 || !p0.entries[0].supports_v6 || p0.entries[0].all_degraded)
            return false;
        mem->mark_failed(10, 1000, true); // IPv6 degraded only
        auto p1 = net::detail::plan_tcp_interfaces(opts, true, true, 2000);
        if (p1.entries.size() != 2 || p1.entries[0].index != 10 || p1.entries[0].all_degraded) return false;
        auto p2 = net::detail::plan_tcp_interfaces(opts, false, true, 2000);
        if (p2.entries.size() != 2 || p2.entries[0].index != 20 || p2.entries[1].index != 10 || !p2.entries[1].all_degraded)
            return false;
        mem->mark_failed(10, 1000, false); // Both v4 and v6 degraded
        auto p3 = net::detail::plan_tcp_interfaces(opts, true, true, 2000);
        if (p3.entries.size() != 2 || p3.entries[0].index != 20 || p3.entries[1].index != 10 || !p3.entries[1].all_degraded)
            return false;
        net::detail::InterfacePlan zero_delay{};
        zero_delay.fallback_delay = std::chrono::milliseconds(0);
        auto now = std::chrono::steady_clock::now();
        auto far = now + std::chrono::seconds(10);
        auto d1 = net::detail::tcp_planned_deadline(far, zero_delay, true, false, false, false);
        auto d2 = net::detail::tcp_planned_deadline(far, zero_delay, false, false, false, true);
        return d1 > now + std::chrono::milliseconds(100) && d1 < far &&
            d2 > now + std::chrono::milliseconds(100) && d2 < far;
    }

    auto test_auto_detect_and_hybrid() -> bool {
        using namespace platform::network;
        namespace abi = platform::network::constants;
        Snapshot snap{};
        snap.links = {
            {.index = 1, .flags = abi::iff_up | abi::iff_lower_up, .name = "lo"},
            {.index = 2, .flags = abi::iff_up | abi::iff_lower_up, .name = "eth0"},
            {.index = 3, .flags = abi::iff_up | abi::iff_lower_up, .name = "wlan0"},
            {.index = 4, .flags = abi::iff_up, .name = "eth1"}, // no carrier
        };
        Address a2v4{.index = 2, .family = abi::af_inet, .prefix = 24, .scope = abi::rt_scope_universe};
        a2v4.local[0] = 192; a2v4.local[1] = 168; a2v4.local[2] = 1; a2v4.local[3] = 2;
        Address a3v4{.index = 3, .family = abi::af_inet, .prefix = 24, .scope = abi::rt_scope_universe};
        a3v4.local[0] = 10; a3v4.local[3] = 2;
        Address a3v6{.index = 3, .family = abi::af_inet6, .prefix = 64, .scope = abi::rt_scope_universe};
        a3v6.local[0] = 0x20; a3v6.local[1] = 0x01; a3v6.local[15] = 2;
        snap.addresses = {a2v4, a3v4, a3v6};
        snap.routes = {
            {.table = abi::rt_table_main, .priority = 50, .index = 4, .family = abi::af_inet, .type = abi::rtn_unicast}, // down carrier ignored
            {.table = abi::rt_table_main, .priority = 200, .index = 3, .family = abi::af_inet, .type = abi::rtn_unicast},
            {.table = abi::rt_table_main, .priority = 100, .index = 2, .family = abi::af_inet, .type = abi::rtn_unicast},
            {.table = abi::rt_table_main, .priority = 100, .index = 3, .family = abi::af_inet6, .type = abi::rtn_unicast},
        };
        if (net::select_default_egress_interface(snap, false) != 2) return false;
        if (net::select_default_egress_interface(snap, true) != 3) return false;

        Policy hybrid_auto{Strategy::hybrid, Type::wifi, std::nullopt, {}, std::chrono::milliseconds(0)};
        auto hc = select_interfaces(snap, hybrid_auto, false);
        if (!hc.hybrid_race || !hc.parallel_fallback || hc.indices.size() != 2 || hc.indices[0] != 3 || hc.indices[1] != 2)
            return false;

        return true;
    }

#include "support/tcp_attempt_dispatch.hpp"

    auto test_loopback_connections(bool uring) -> bool {
        using namespace platform::network;

        // Live connect_tcp_candidates with auto_detect_interface (loopback safe) and hybrid concurrent race.
        auto ctx = io::make_io_context(uring);
        io::tcp_acceptor srv(ctx);
        if (srv.open(io::family::v4) || srv.bind(io::endpoint(io::ipv4_address::loopback(), 0)) || srv.listen(8))
            return false;
        auto ep = srv.local_endpoint();
        bool ok_auto = false, ok_hybrid = false, ok_deadline = false, ok_cancel = false, ok_fast_fail = false;
        auto run_client = [&]() -> capy::task<> {
            std::array<io::endpoint, 1> eps{ep};
            bool prep_failed = false;
            auto cond = [](std::error_code const&, io::endpoint const&) { return true; };
            {
                io::tcp_socket sock(ctx);
                platform::TcpSocketOptions opt;
                opt.binding.auto_detect_interface = true;
                auto [ec, got] = co_await net::connect_tcp_candidates(
                    sock, eps, cond, opt, prep_failed, std::chrono::steady_clock::now() + std::chrono::seconds(2));
                ok_auto = !ec && !prep_failed && got == ep && sock.is_open();
                sock.close();
            }
            {
                io::tcp_socket sock(ctx);
                platform::TcpSocketOptions opt;
                opt.binding.network = std::make_shared<InterfaceSelection>([](bool) noexcept -> InterfaceCandidates {
                    InterfaceCandidates c{};
                    c.indices.push_back(999999); c.tiers.push_back(0); // non-existent interface
                    c.indices.push_back(0); c.tiers.push_back(1);      // unbound succeeds concurrently
                    c.hybrid_race = true;
                    c.parallel_fallback = true;
                    return c;
                });
                auto [ec, got] = co_await net::connect_tcp_candidates(
                    sock, eps, cond, opt, prep_failed, std::chrono::steady_clock::now() + std::chrono::seconds(2));
                ok_hybrid = !ec && !prep_failed && got == ep && sock.is_open();
                sock.close();
            }
            // Hybrid stagger delay clamped to tight deadline (must not sleep full 5s fallback_delay).
            {
                io::tcp_socket sock(ctx);
                platform::TcpSocketOptions opt;
                opt.binding.network = std::make_shared<InterfaceSelection>([](bool) noexcept -> InterfaceCandidates {
                    InterfaceCandidates c{};
                    c.indices.push_back(999998); c.tiers.push_back(0);
                    c.indices.push_back(999999); c.tiers.push_back(1);
                    c.fallback_delay = std::chrono::milliseconds(5000);
                    c.hybrid_race = true;
                    return c;
                });
                auto t0 = std::chrono::steady_clock::now();
                auto [ec, got] = co_await net::connect_tcp_candidates(
                    sock, eps, cond, opt, prep_failed, t0 + std::chrono::milliseconds(80));
                auto elapsed = std::chrono::steady_clock::now() - t0;
                ok_deadline = bool(ec) && elapsed < std::chrono::milliseconds(1000);
                sock.close();
            }
            // RFC 8305 fast-fail wake: slot 0 fails fast (refused) -> slot 1 connects in <250ms without waiting 300ms.
            {
                io::tcp_acceptor unused(ctx);
                (void)unused.open(ep.address().family());
                (void)unused.bind(io::endpoint(io::ipv4_address::loopback(), 0));
                auto closed_ep = unused.local_endpoint();
                unused.close();
                std::array<io::endpoint, 2> race_eps{closed_ep, ep};
                io::tcp_socket sock(ctx);
                auto t0 = std::chrono::steady_clock::now();
                auto [ec, got] = co_await net::connect_tcp_candidates(
                    sock, race_eps, cond, platform::TcpSocketOptions{}, prep_failed, t0 + std::chrono::seconds(3));
                auto elapsed = std::chrono::steady_clock::now() - t0;
                ok_fast_fail = (!ec && got == ep && elapsed < std::chrono::milliseconds(250));
                sock.close();
            }
            srv.close();
        };
        // External stop_token cancellation propagates capy::cond::canceled from staggered racer.
        std::stop_source cancel_src;
        cancel_src.request_stop();
        auto cancel_race = [&]() -> capy::task<> {
            std::array<io::endpoint, 2> eps{ep, ep};
            bool prep_failed = false;
            io::tcp_socket sock(ctx);
            platform::TcpSocketOptions opt;
            auto [ec, got] = co_await net::connect_tcp_candidates(
                sock, eps, [](std::error_code const&, io::endpoint const&) { return true; },
                opt, prep_failed, std::chrono::steady_clock::now() + std::chrono::seconds(5));
            ok_cancel = (ec == capy::cond::canceled);
            sock.close();
        };
        auto accept_three = [&]() -> capy::task<> {
            for (int i = 0; i < 3; ++i) {
                auto [ec, peer] = co_await srv.accept();
                if (ec) break;
                peer.close();
            }
        };
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(accept_three());
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(run_client());
        capy::run_async(ctx.get_executor(), cancel_src.get_token(), [] {}, [](std::exception_ptr) noexcept {})(cancel_race());
        (void)ctx.run_for(std::chrono::seconds(3));
        if (ok_auto && ok_hybrid && ok_deadline && ok_cancel && ok_fast_fail) return true;
        std::println("loopback results auto={} hybrid={} deadline={} cancel={} fast_fail={}",
                     ok_auto, ok_hybrid, ok_deadline, ok_cancel, ok_fast_fail);
        return false;
    }

    auto test_egress_reset_and_link_local_scope() -> bool {
        using namespace platform::network;
        auto make_v4_addr = [](std::uint32_t idx, std::array<std::uint8_t, 4> ip, std::uint8_t prefix = 24) {
            Address a{}; a.index = idx; a.family = constants::af_inet; a.prefix = prefix; a.scope = constants::rt_scope_universe;
            std::ranges::copy(ip, a.local.begin());
            return a;
        };
        auto make_v6_addr = [](std::uint32_t idx, std::array<std::uint8_t, 16> ip, std::uint8_t prefix = 64) {
            Address a{}; a.index = idx; a.family = constants::af_inet6; a.prefix = prefix; a.scope = constants::rt_scope_universe;
            a.local = ip;
            return a;
        };
        Snapshot base{};
        base.generation = 1;
        base.default_interface_index = 2;
        base.links = {
            Link{.index = 2, .flags = constants::iff_up | constants::iff_lower_up, .name = "eth0"},
            Link{.index = 3, .flags = constants::iff_up | constants::iff_lower_up, .name = "wlan0"},
        };
        base.addresses = {
            make_v4_addr(2, {192, 168, 1, 10}),
            make_v6_addr(2, {0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0x11, 0x11}, 64),
        };
        EgressResetTracker tracker;
        EgressResetScope def_scope{};
        if (tracker.observe(base, def_scope)) return false; // baseline
        // Neighbor-only update: no reset
        auto neigh = base; neigh.generation = 2; neigh.neighbors.push_back(Neighbor{.index = 2, .family = constants::af_inet});
        if (tracker.observe(neigh, def_scope)) return false;
        // Unrelated docker0 / veth churn: no reset
        auto veth = neigh; veth.generation = 3;
        veth.links.push_back(Link{.index = 9, .flags = constants::iff_up | constants::iff_lower_up, .name = "veth42"});
        veth.addresses.push_back(make_v4_addr(9, {172, 17, 0, 2}, 16));
        if (tracker.observe(veth, def_scope)) return false;
        // IPv6 privacy address suffix rotation inside same /64: no reset
        auto priv = veth; priv.generation = 4;
        priv.addresses.push_back(make_v6_addr(2, {0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4}, 128));
        if (tracker.observe(priv, def_scope)) return false;
        // IPv6 /64 prefix change on default interface: triggers reset
        auto pfx = priv; pfx.generation = 5;
        pfx.addresses.push_back(make_v6_addr(2, {0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1}, 64));
        if (!tracker.observe(pfx, def_scope)) return false;
        // Default interface switch: triggers reset
        auto switched = pfx; switched.generation = 6; switched.default_interface_index = 3;
        if (!tracker.observe(switched, def_scope)) return false;
        // Explicit bind_interface ignores default_interface_index switch
        EgressResetTracker bound_tracker;
        EgressResetScope bound_scope{.bind_interface = "eth0"};
        if (bound_tracker.observe(base, bound_scope)) return false;
        auto sw2 = base; sw2.generation = 2; sw2.default_interface_index = 3;
        if (bound_tracker.observe(sw2, bound_scope)) return false;
        auto eth_ip = sw2; eth_ip.generation = 3; eth_ip.addresses[0] = make_v4_addr(2, {192, 168, 1, 99});
        if (!bound_tracker.observe(eth_ip, bound_scope)) return false;
        // !auto_detect_interface && routing_mark != 0 skips reset
        EgressResetTracker mark_tracker;
        EgressResetScope mark_scope{.auto_detect_interface = false, .routing_mark = 0x100};
        if (mark_tracker.observe(base, mark_scope)) return false;
        if (mark_tracker.observe(switched, mark_scope)) return false;
        // Explicit interface_index and network_namespace ignore unrelated default NIC switches
        EgressResetTracker idx_tracker;
        EgressResetScope idx_scope{.interface_index = 2};
        if (idx_tracker.observe(base, idx_scope)) return false;
        if (idx_tracker.observe(sw2, idx_scope)) return false;
        if (!idx_tracker.observe(eth_ip, idx_scope)) return false;
        EgressResetTracker ns_tracker;
        EgressResetScope ns_scope{.network_namespace = "/var/run/netns/isolated"};
        if (ns_tracker.observe(base, ns_scope)) return false;
        if (ns_tracker.observe(switched, ns_scope)) return false;
        if (egress_scope_changed(base, sw2, bound_scope)) return false;
        if (egress_scope_changed(base, sw2, idx_scope)) return false;
        if (!egress_scope_changed(base, sw2, def_scope)) return false;
        if (!egress_scope_changed(base, eth_ip, idx_scope)) return false;
        EgressResetTracker delta_tracker;
        auto snap1 = std::make_shared<Snapshot const>(base);
        auto snap2 = std::make_shared<Snapshot const>(sw2);
        if (delta_tracker.observe_change(snap1, def_scope)) return false;
        if (delta_tracker.observe_change(snap1, def_scope)) return false;
        auto same = std::make_shared<Snapshot const>(base);
        if (delta_tracker.observe_change(same, def_scope) || delta_tracker.previous_generation(*same)) return false;
        if (delta_tracker.previous_generation(*snap2) != same) return false;
        auto delta = delta_tracker.observe_change(snap2, def_scope);
        if (!delta || delta->first != same || delta->second != snap2) return false;
        // The strict TUN mark mirrors MAIN. A chained UDP detour follows its
        // IPv4 carrier even when the DNS peer and the global default are IPv6.
        config::Config cfg{};
        auto& tun = cfg.inbounds.emplace_back().tun.emplace();
        tun.auto_route = tun.strict_route = true;
        tun.socket_mark = cfg.direct_tcp_options.binding.routing_mark = 0x100;
        tun.inet4_address = "10.0.0.1/24";
        auto& dns = cfg.dns.emplace(); dns.listen.emplace();
        cfg.tcp_proxy_outbounds.resize(3);
        auto& physical = cfg.tcp_proxy_outbounds[0].config;
        physical.host = "192.0.2.3";
        auto& binding = physical.tcp_options.binding;
        binding.routing_mark = 0x100;
        cfg.tcp_proxy_outbounds[1].config.detour_index = 2;
        cfg.tcp_proxy_outbounds[2].config.host = physical.host;
        cfg.tcp_proxy_outbounds[2].config.detour_index = 0;
        for (auto index : {3, 3, 4}) {
            auto& peer = dns.servers.emplace_back().upstream.emplace();
            peer.detour_index = index; peer.ipv6 = true;
        }
        cfg.direct_tcp_options.binding.interface_index = 2;
        base.routes = {{.table=254, .priority=10, .index=2, .family=constants::af_inet, .type=1},
                       {.table=254, .priority=10, .index=3, .family=constants::af_inet, .type=1},
                       {.table=254, .priority=1, .index=3, .family=constants::af_inet6, .type=1}};
        base.default_interface_index = 3;
        auto affected = [&](Snapshot const& next) { return cli::run_detail::changed_strict_dns_detours(cfg, base, next); };
        auto same_path = base;
        std::ranges::reverse(same_path.routes);
        if (!affected(same_path).empty()) return false;
        same_path.routes.back().priority = 5;
        same_path.addresses[1].local[15] ^= 1;
        if (!affected(same_path).empty()) return false;
        same_path.addresses[0].local[3] = 99;
        if (affected(same_path) != std::vector<std::size_t>{3}) return false;
        auto lost = base; lost.routes.erase(lost.routes.begin(), lost.routes.begin() + 2);
        if (affected(lost) != std::vector<std::size_t>{3}) return false;
        auto moved = base; moved.routes.front().priority = 20;
        if (affected(moved) != std::vector<std::size_t>{3}) return false;
        cfg.direct_tcp_options.binding.interface_index = 0;
        if (affected(moved) != std::vector<std::size_t>{3, 4}) return false;
        cfg.direct_network.emplace();
        binding.network_namespace = "isolated";
        if (!affected(moved).empty()) return false;
        binding.network_namespace.clear();
        tun.socket_mark = 0x101;
        if (!affected(moved).empty()) return false;
        tun.socket_mark = 0x100; tun.strict_route = false;
        if (!affected(moved).empty()) return false;
        tun.strict_route = true; dns.servers[0].upstream->tcp = true; dns.servers[1].upstream->tls.emplace();
        if (!affected(moved).empty()) return false;
        // IPv6 link-local scope_id fallback
        io::ipv6_address::bytes_type ll_bytes{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        io::ipv6_address::bytes_type gl_bytes{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        platform::TcpSocketOptions opts{}; opts.binding.interface_index = 7;
        auto ll_ep = net::apply_link_local_scope(io::endpoint(io::ipv6_address(ll_bytes, 0), 443), opts);
        if (ll_ep.address().to_v6().scope_id() != 7) return false;
        auto scoped_ep = net::apply_link_local_scope(io::endpoint(io::ipv6_address(ll_bytes, 3), 443), opts);
        if (scoped_ep.address().to_v6().scope_id() != 3) return false;
        auto gl_ep = net::apply_link_local_scope(io::endpoint(io::ipv6_address(gl_bytes, 0), 443), opts);
        if (gl_ep.address().to_v6().scope_id() != 0) return false;
        return true;
    }
}

auto test_source_prefix_selection() -> bool {
    using namespace platform::network;
    namespace abi = platform::network::constants;
    Snapshot snap{};
    snap.links = {{.index=2, .flags=abi::iff_up | abi::iff_lower_up, .name="eth0"}};
    Address addr{.index=2, .family=abi::af_inet, .prefix=24, .scope=abi::rt_scope_universe};
    addr.local[0]=192; addr.local[1]=168; addr.local[2]=10; addr.local[3]=42;
    snap.addresses={addr};
    snap.routes={{.table=abi::rt_table_main, .index=2, .family=abi::af_inet, .type=abi::rtn_unicast}};
    snap.default_interface_index=2;
    platform::SocketBinding binding{};
    std::array<std::uint8_t,4> prefix{192,168,10,0};
    auto selected=source_in_prefix(snap,binding,prefix,24);
    if (!selected || *selected != std::array<std::uint8_t,4>{192,168,10,42}) return false;
    prefix[2]=11;
    return !source_in_prefix(snap,binding,prefix,24);
}

auto main() -> int {
    if (!test_interface_plan()) {
        std::println("socket-binding deterministic test failed: interface plan");
        return 1;
    }
    if (!test_auto_detect_and_hybrid()) {
        std::println("socket-binding deterministic test failed: auto-detect and hybrid selection");
        return 2;
    }
    if (!test_egress_reset_and_link_local_scope()) {
        std::println("socket-binding deterministic test failed: egress reset and link-local scope");
        return 3;
    }
    if (!test_source_prefix_selection()) {
        std::println("socket-binding deterministic test failed: source prefix selection");
        return 4;
    }
    if (!test_attempt_dispatch()) {
        std::println("socket-binding deterministic test failed: single and parallel dispatch");
        return 7;
    }
    auto const live = std::getenv("NEXUS_SOCKET_BINDING_LIVE");
    if (!live || std::string_view(live) != "1") {
        std::println("socket-binding deterministic tests passed; live host integration skipped (set NEXUS_SOCKET_BINDING_LIVE=1)");
        return 0;
    }
    for (bool uring:{false,true}) {
        if (uring && !io::has_uring) continue;
        for (bool ipv6:{false,true}) if (!run(uring,ipv6)) {
            std::println("socket-binding live integration failed: backend={}, family={}",
                uring ? "io_uring" : "epoll", ipv6 ? "ipv6" : "ipv4");
            return 5;
        }
        if (!test_loopback_connections(uring)) {
            std::println("socket-binding loopback connection failed on {}", uring ? "io_uring" : "epoll");
            return 6;
        }
    }
    std::println("socket-binding live checks completed for IPv4 and IPv6 on {} backend(s)",io::has_uring ? 2 : 1);
}
