// Pass B1 audit unit tests: B-M6 (DnsRouting context helper) + B-M10 (route fallback-delay) + B-H6 (handoff stage rollback).

import std;
import capy;
import corosio;
import dns.local_config;
import relay;
import relay.dns_routing;
import rules;

namespace io = ::corosio;

extern "C" void nexus_test_tcp_handoff_set_fault(unsigned mode, unsigned timeout_ms) noexcept;
extern "C" bool nexus_test_tcp_handoff_late_rearm_observed() noexcept;

namespace {
    auto require(bool cond, std::string_view msg, std::source_location loc = std::source_location::current()) -> void {
        if (!cond) {
            std::cerr << "FAIL line " << loc.line() << ": " << msg << '\n';
            std::exit(1);
        }
    }

    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    auto write_all(io::tcp_socket& sock, std::span<std::uint8_t const> data) -> capy::task<bool> {
        for (std::size_t off = 0; off < data.size(); ) {
            auto [ec, n] = co_await sock.write_some(capy::const_buffer(data.data() + off, data.size() - off));
            if (ec || n == 0) co_return false;
            off += n;
        }
        co_return true;
    }

    auto read_exact(io::tcp_socket& sock, std::span<std::uint8_t> dst) -> capy::task<bool> {
        for (std::size_t off = 0; off < dst.size(); ) {
            auto [ec, n] = co_await sock.read_some(capy::mutable_buffer(dst.data() + off, dst.size() - off));
            if (ec || n == 0) co_return false;
            off += n;
        }
        co_return true;
    }

    auto test_dns_routing_context_helper() -> void {
        relay::DnsRouting routing;
        relay::DnsServer s4{};
        s4.address = {100, 100, 100, 100};
        s4.ipv6 = false;
        s4.port = 53;
        relay::DnsServer s6{};
        s6.address = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53};
        s6.ipv6 = true;
        s6.port = 53;
        routing.servers = {s4, s6};

        dns::LocalConfig local;
        local.search = {"corp.internal", "tail.ts.net"};

        rules::ProgramRule dns_rule;
        dns_rule.action.kind = rules::ProgramActionKind::route;
        dns_rule.action.outbound = 1;
        dns_rule.predicates.rules.push_back(rules::Rule{"dns-search-domain", "corp.internal", {}});
        auto dns_prog = rules::RouteProgram::compile(std::array{dns_rule}, 2);
        require(dns_prog.has_value() && dns_prog->uses_dns_context(), "dns_prog uses_dns_context");

        rules::ProgramRule plain_rule;
        plain_rule.action.kind = rules::ProgramActionKind::route;
        plain_rule.action.outbound = 0;
        plain_rule.predicates.rules.push_back(rules::Rule{"port", "443", {}});
        auto plain_prog = rules::RouteProgram::compile(std::array{plain_rule}, 2);
        require(plain_prog.has_value() && !plain_prog->uses_dns_context(), "plain_prog !uses_dns_context");

        relay::StackDnsContextScratch scratch;
        rules::ProgramInput p_in{};
        routing.populate_program_input(*dns_prog, p_in, scratch, &local);
        require(p_in.dns_server_addresses && p_in.dns_server_addresses->size() == 2 &&
                p_in.dns_search_domains && p_in.dns_search_domains->size() == 2,
                "B-M6 populate_program_input fills servers & search domains");
        require((*p_in.dns_search_domains)[0].domain == "corp.internal", "B-M6 search domain content");

        rules::ProgramInput plain_in{};
        routing.populate_program_input(*plain_prog, plain_in, scratch, &local);
        require(!plain_in.dns_server_addresses && !plain_in.dns_search_domains,
                "B-M6 populate_program_input skips non-DNS programs");

        rules::MatchInput m_in{};
        routing.populate_match_input(*dns_prog, m_in, scratch, &local);
        require(m_in.dns_server_addresses && m_in.dns_server_addresses->size() == 2 &&
                m_in.dns_search_domains && m_in.dns_search_domains->size() == 2,
                "B-M6 populate_match_input fills servers & search domains");
    }

    auto test_dns_context_overflow() -> void {
        relay::DnsRouting routing;
        routing.servers.push_back({.address = {192, 0, 2, 1}, .port = 53, .name = "static", .search_domains = {"one.test"}});
        routing.active_server_addresses.resize(63, {"other", {{192, 0, 2, 2}, 4}});
        routing.active_search_domains.resize(63, {"other", "two.test"});
        auto dynamic = std::make_shared<relay::ActiveDnsContextSnapshot>();
        dynamic->server_addresses.push_back({"late", {{203, 0, 113, 65}, 4}});
        dynamic->search_domains.push_back({"late", "sub.late.test"});
        std::weak_ptr<relay::ActiveDnsContextSnapshot const> retained = dynamic;
        unsigned reads = 0;
        routing.active_dns_context = [&] { ++reads; return dynamic; };
        dns::LocalConfig local;
        local.servers.push_back({.address = {127, 0, 0, 1}});
        local.search.push_back("local.test");

        auto program = rules::RouteProgram::compile_policy(std::vector<rules::ProgramRule>{
            {rules::RuleSet{{{"dns-server-address", "late=203.0.113.65/32"}}}, {rules::ProgramActionKind::route, 1}},
            {rules::RuleSet{{{"dns-search-domain", "late=late.test"}}}, {rules::ProgramActionKind::route, 2}},
        }, 0, 3);
        require(program.has_value(), "compile overflow policy");
        {
            relay::StackDnsContextScratch scratch;
            rules::MatchInput input;
            routing.populate_match_input(*program, input, scratch, &local);
            dynamic.reset();
            require(!retained.expired() && reads == 1, "scratch pins one dynamic snapshot");
            require(input.dns_server_addresses && input.dns_server_addresses->size() == 66 &&
                    input.dns_server_addresses->front().server == "static" &&
                    input.dns_server_addresses->back().address.bytes[0] == 127, "retain configured and local DNS addresses");
            require(input.dns_search_domains && input.dns_search_domains->size() == 66 &&
                    input.dns_search_domains->back().domain == "local.test", "retain local search domains after overflow");
            auto match = program->match_with_rule(input);
            require(match && match->outbound == 1, "65th active DNS address matches");
            input.dns_server_addresses = std::span<rules::DnsServerAddress const>{};
            input.dns_search_domains.reset();
            routing.populate_match_input(*program, input, scratch, &local);
            require(reads == 1 && input.dns_server_addresses && input.dns_server_addresses->empty(),
                    "partial fill keeps known-empty metadata");
            match = program->match_with_rule(input);
            require(match && match->outbound == 2, "65th active DNS search domain matches");
        }
        require(retained.expired(), "dynamic snapshot released with scratch");
        routing.active_dns_context = nullptr;
        routing.active_server_addresses.resize(130, {"other", {{192, 0, 2, 2}, 4}});
        routing.active_search_domains.resize(130, {"other", "two.test"});
        routing.servers[0].search_domains.resize(65, "one.test");
        relay::StackDnsContextScratch scratch;
        rules::ProgramInput input;
        routing.populate_program_input(*program, input, scratch);
        require(input.dns_server_addresses && input.dns_server_addresses->size() == 131 &&
                input.dns_search_domains && input.dns_search_domains->size() == 195, "multiple growth steps preserve all entries");
        relay::DnsRouting small;
        small.servers.push_back({.address = {203, 0, 113, 65}, .port = 53, .name = "late"});
        policy::DnsContext context{};
        scratch.populate(context, small);
        require(context.dns_server_addresses && context.dns_server_addresses->size() == 1 &&
                context.dns_search_domains && context.dns_search_domains->empty(), "small refill drops prior overflow");
        relay::Server server;
        require(server.set_dns_routing(routing).has_value(), "inline capacity does not limit accepted routing metadata");
        routing.active_server_addresses.back().address.size = 3;
        require(!server.set_dns_routing(routing), "invalid DNS address past the inline prefix is rejected");
        routing.active_server_addresses.back().address.size = 4;
        routing.servers[0].search_domains.back().clear();
        require(!server.set_dns_routing(routing), "invalid search domain past the inline prefix is rejected");
    }

    auto test_ordered_tcp_dns_context_and_fallback_delay() -> void {
        // End-to-end B-M6 + B-M10: ordered TCP rules matching active DNS server address & search domain
        // with route-options fallback-delay=25ms, and fallback=block (proving DNS context matched!).
        io::io_context echo_ctx;
        io::tcp_acceptor echo_acc(echo_ctx);
        require(!echo_acc.open(io::family::v4) && !echo_acc.bind({io::ipv4_address::loopback(), 0}) &&
                !echo_acc.listen(16), "echo listen");
        auto const echo_port = echo_acc.local_endpoint().port();
        auto accept_echo = [&]() -> capy::task<> {
            auto [ec, sock] = co_await echo_acc.accept();
            if (!ec) {
                std::array<std::uint8_t, 64> buf{};
                auto [rec, n] = co_await sock.read_some(capy::mutable_buffer(buf.data(), buf.size()));
                if (!rec && n > 0) (void)co_await write_all(sock, std::span(buf).first(n));
                sock.close();
            }
            echo_acc.close();
        };
        capy::run_async(echo_ctx.get_executor())(accept_echo());
        std::thread echo_thread([&] { (void)echo_ctx.run(); });

        relay::Server server;
        relay::DnsRouting dns_routing;
        relay::DnsServer s4{};
        s4.name = "corp-dns";
        s4.address = {100, 100, 100, 100};
        s4.ipv6 = false;
        s4.port = 53;
        s4.search_domains = {"corp.internal"};
        dns_routing.servers = {s4};
        require(server.set_dns_routing(dns_routing).has_value(), "set_dns_routing");

        rules::ProgramRule opt_rule;
        opt_rule.action.kind = rules::ProgramActionKind::route_options;
        opt_rule.action.fallback_delay_ms = 25;
        opt_rule.predicates.rules.push_back(rules::Rule{"dns-server-address", "100.100.100.100/32", {}});
        rules::ProgramRule route_rule;
        route_rule.action.kind = rules::ProgramActionKind::route;
        route_rule.action.outbound = static_cast<std::size_t>(relay::RouteAction::direct);
        route_rule.predicates.rules.push_back(rules::Rule{"dns-search-domain", "corp.internal", {}});
        rules::ProgramRule reject_rule;
        reject_rule.action.kind = rules::ProgramActionKind::reject;
        auto ordered_ok = server.set_ordered_tcp(std::array{opt_rule, route_rule, reject_rule},
            static_cast<std::size_t>(relay::RouteAction::direct), 200, false);
        require(ordered_ok.has_value(), ordered_ok ? "ok" : "set_ordered_tcp: " + ordered_ok.error());

        if (!server.set_proxy_request("module:socks5")) std::abort();
        auto proxy_port = server.start(0, relay::Inbound::request, 1);
        require(proxy_port.has_value() && *proxy_port != 0, "ordered tcp server start");
        std::atomic_bool stop_server{false};
        std::jthread server_thread([&] {
            while (!stop_server.load(std::memory_order_acquire)) server.poll(std::chrono::milliseconds(10));
            server.stop();
        });

        io::io_context cctx;
        bool echoed = false;
        auto client_task = [&]() -> capy::task<> {
            io::tcp_socket s(cctx);
            if (auto [ce] = co_await s.connect({io::ipv4_address::loopback(), *proxy_port}); !ce) {
                std::array<std::uint8_t, 3> g{5, 1, 0};
                std::array<std::uint8_t, 2> gr{};
                std::array<std::uint8_t, 10> req{5, 1, 0, 1, 127, 0, 0, 1,
                    static_cast<std::uint8_t>(echo_port >> 8), static_cast<std::uint8_t>(echo_port & 0xff)};
                std::array<std::uint8_t, 10> rep{};
                constexpr std::string_view msg = "b-m6-b-m10";
                std::string rx(msg.size(), '\0');
                if (co_await write_all(s, g) && co_await read_exact(s, gr) && gr == std::array<std::uint8_t, 2>{5, 0} &&
                    co_await write_all(s, req) && co_await read_exact(s, rep) && rep[0] == 5 && rep[1] == 0 &&
                    co_await write_all(s, as_u8(msg)) &&
                    co_await read_exact(s, {reinterpret_cast<std::uint8_t*>(rx.data()), rx.size()})) {
                    echoed = (rx == msg);
                }
            }
            s.close();
        };
        capy::run_async(cctx.get_executor())(client_task());
        (void)cctx.run();
        stop_server.store(true, std::memory_order_release);
        server_thread.join();
        if (!echoed) {
            auto close_echo = [](io::tcp_acceptor& acc) -> capy::task<> { acc.close(); co_return; };
            capy::run_async(echo_ctx.get_executor())(close_echo(echo_acc));
        }
        echo_thread.join();
        require(echoed, "B-M6 + B-M10 ordered TCP matched DNS context with fallback-delay and echoed");
    }

    auto probe_socks5(std::uint16_t port) -> bool {
        io::io_context cctx;
        bool greeted = false;
        auto probe = [](io::io_context& ctx, std::uint16_t p, bool& ok) -> capy::task<> {
            io::tcp_socket s(ctx);
            if (auto [ce] = co_await s.connect({io::ipv4_address::loopback(), p}); !ce) {
                std::array<std::uint8_t, 3> g{5, 1, 0};
                std::array<std::uint8_t, 2> r{};
                if (co_await write_all(s, g) && co_await read_exact(s, r))
                    ok = (r == std::array<std::uint8_t, 2>{5, 0});
            }
            s.close();
        };
        capy::run_async(cctx.get_executor())(probe(cctx, port, greeted));
        (void)cctx.run();
        return greeted;
    }

    auto test_handoff_aborted_stage_keeps_gen1_alive() -> void {
        // B-H6: Staging gen2 and aborting without publishing must leave gen1 alive & accepting.
        auto admission = std::make_shared<relay::TcpAdmission>();
        relay::Server gen1;
        gen1.enable_single_acceptor_handoff_for_test(true);
        if (!gen1.set_proxy_request("module:socks5")) std::abort();
        auto port1 = gen1.stage_tcp(admission, 1, 0, relay::Inbound::request, 2, false, {});
        require(port1.has_value() && *port1 != 0 && admission->publish(1), "gen1 staged & published");

        {
            relay::Server gen2;
            gen2.enable_single_acceptor_handoff_for_test(true);
            if (!gen2.set_proxy_request("module:socks5")) std::abort();
            auto port2 = gen2.stage_tcp(admission, 2, *port1, relay::Inbound::request, 2, false, {}, &gen1);
            require(port2.has_value() && *port2 == *port1, "gen2 staged");
            // Abort gen2 without calling admission->publish(2).
            gen2.stop();
        }

        bool const greeted = probe_socks5(*port1);
        gen1.stop();
        require(greeted, "B-H6 gen1 still accepts after aborted gen2 staging");
    }

    auto test_handoff_rollback_rearm_and_admission(unsigned fault_mode, unsigned timeout_ms, std::string_view label) -> void {
        auto admission = std::make_shared<relay::TcpAdmission>();
        relay::Server gen1;
        gen1.enable_single_acceptor_handoff_for_test(true);
        if (!gen1.set_proxy_request("module:socks5")) std::abort();
        auto port1 = gen1.stage_tcp(admission, 1, 0, relay::Inbound::request, 2, false, {});
        require(port1.has_value() && *port1 != 0 && admission->publish(1), std::string(label) + ": gen1 staged & published");
        require(probe_socks5(*port1), std::string(label) + ": gen1 initial socks5 probe");

        {
            relay::Server gen2;
            gen2.enable_single_acceptor_handoff_for_test(true);
            if (!gen2.set_proxy_request("module:socks5")) std::abort();
            auto port2 = gen2.stage_tcp(admission, 2, *port1, relay::Inbound::request, 2, false, {}, &gen1);
            require(port2.has_value() && *port2 == *port1, std::string(label) + ": gen2 staged");
            nexus_test_tcp_handoff_set_fault(fault_mode, timeout_ms);
            bool const pub2 = admission->publish(2);
            bool const late_rearm = nexus_test_tcp_handoff_late_rearm_observed();
            nexus_test_tcp_handoff_set_fault(0, 0);
            require(!pub2, std::string(label) + ": publish(2) fails under injected fault");
            if (fault_mode == 2) {
                require(late_rearm,
                        std::string(label) + ": late finish_one deferred rearm path exercised");
            }
            gen2.stop();
        }

        // Gen1 must still accept live connections after rollback & late/pending cancel.
        require(probe_socks5(*port1), std::string(label) + ": gen1 still accepts after failed publish(2)");

        // Subsequent publish(3) must succeed, proving gen1's admission entry was preserved and properly retired.
        relay::Server gen3;
        gen3.enable_single_acceptor_handoff_for_test(true);
        if (!gen3.set_proxy_request("module:socks5")) std::abort();
        auto port3 = gen3.stage_tcp(admission, 3, *port1, relay::Inbound::request, 2, false, {}, &gen1);
        require(port3.has_value() && *port3 == *port1, std::string(label) + ": gen3 staged");
        require(admission->publish(3), std::string(label) + ": publish(3) retires preserved gen1 cleanly");
        gen1.stop();
        require(probe_socks5(*port1), std::string(label) + ": gen3 accepts after gen1 stopped");
        gen3.stop();
    }

    auto test_shared_worker_pool_multi_listener_and_reload() -> void {
        auto pool_res = relay::SharedWorkerPool::create(4);
        require(pool_res.has_value() && *pool_res, "SharedWorkerPool::create(4)");
        auto& pool = **pool_res;
        require(pool.worker_count() == 4 && !pool.running(), "pool starts lazily");

        auto admission = std::make_shared<relay::TcpAdmission>();
        relay::Server s1, s2;
        s1.set_shared_worker_pool(&pool);
        s2.set_shared_worker_pool(&pool);
        if (!s1.set_proxy_request("module:socks5")) std::abort();
        auto p1 = s1.stage_tcp(admission, 1, 0, relay::Inbound::request, 4, false, {});
        require(p1.has_value() && *p1 != 0 && pool.running(), "s1 staged on shared pool and starts pool");
        if (!s2.set_proxy_request("module:socks5")) std::abort();
        auto p2 = s2.start(0, relay::Inbound::request, 4, false, {});
        require(p2.has_value() && *p2 != 0 && *p2 != *p1, "s2 attached to already-running shared pool");
        require(admission->publish(1), "publish gen1 on shared pool");
        require(probe_socks5(*p1), "s1 serves live traffic on shared pool");
        require(probe_socks5(*p2), "s2 serves live traffic on shared pool");

        // Live hot-reload of s1 while s2 stays active on the exact same 4 worker threads.
        relay::Server s1_gen2;
        s1_gen2.set_shared_worker_pool(&pool);
        if (!s1_gen2.set_proxy_request("module:socks5")) std::abort();
        auto p1_g2 = s1_gen2.stage_tcp(admission, 2, *p1, relay::Inbound::request, 4, false, {}, &s1);
        require(p1_g2.has_value() && *p1_g2 == *p1, "s1 gen2 staged on shared pool");
        require(admission->publish(2), "publish gen2 on shared pool");
        s1.begin_drain();
        auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!s1.drained() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        require(s1.drained(), "s1 drained cleanly on shared pool");
        s1.stop();
        require(probe_socks5(*p1), "s1 gen2 serves live traffic after s1 stopped");
        require(probe_socks5(*p2), "s2 unaffected while s1 reloaded and stopped");

        // Also exercise single-acceptor handoff mode on the live shared pool.
        relay::Server handoff;
        handoff.set_shared_worker_pool(&pool);
        handoff.enable_single_acceptor_handoff_for_test(true);
        if (!handoff.set_proxy_request("module:socks5")) std::abort();
        auto ph = handoff.start(0, relay::Inbound::request, 4, false, {});
        require(ph.has_value() && *ph != 0, "pooled single-acceptor handoff listener started");
        require(probe_socks5(*ph), "pooled single-acceptor handoff listener serves live traffic");
        handoff.stop();

        s1_gen2.stop();
        s2.stop();
        pool.stop();
        require(!pool.running(), "pool stopped cleanly");

        // Restart without listeners. Only queued commands and stop can wake a slot.
        pool.ensure_started();
        for (unsigned i = 0; i < pool.worker_count(); ++i) {
            std::thread::id owner;
            pool.exec_on_worker(i, [&] { owner = std::this_thread::get_id(); });
            require(owner != std::this_thread::get_id(), "idle slot executes on worker");
            pool.exec_on_worker(i, [&] {
                require(owner == std::this_thread::get_id(), "idle slot accepts another command");
            });
        }
        pool.stop();
        require(!pool.running(), "idle pool stopped cleanly");
    }
}

auto main() -> int {
    test_dns_routing_context_helper();
    test_dns_context_overflow();
    test_ordered_tcp_dns_context_and_fallback_delay();
    test_handoff_aborted_stage_keeps_gen1_alive();
    test_handoff_rollback_rearm_and_admission(1, 30, "R2B1-H1 pending-cancel timeout rollback");
    test_handoff_rollback_rearm_and_admission(2, 30, "R2B1-H1 late-finish deferred worker rearm");
    test_handoff_rollback_rearm_and_admission(3, 0, "R2B1-H1 adopt-failure rollback + admission");
    test_shared_worker_pool_multi_listener_and_reload();
    std::println("tcp_handoff_audit_unit: ALL PASSED");
    return 0;
}
