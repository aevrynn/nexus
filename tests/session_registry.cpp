import std;
import capy;
import corosio;
import config.listen_types;
import net.datagram_frame;
import net.ordered_datagram;
import net.udp_socket;
import rules;
import relay;
import relay.session_quota;
import containers.inplace_vector;

namespace p = relay;
using namespace std::chrono_literals;
using Owners=std::vector<std::unique_ptr<p::Session>>;

static_assert(!std::is_move_constructible_v<p::Session>);
static_assert(!std::is_copy_constructible_v<p::Session>);

auto attach(p::Server& server,Owners& owners,std::size_t count) -> bool {
    for (std::size_t i=0;i<count;++i) {
        auto lease=server.acquire_session();
        if (!lease) return false;
        auto session=std::make_unique<p::Session>(server.executor_context());
        server.attach_session(*session,std::move(*lease));
        owners.push_back(std::move(session));
    }
    return true;
}

auto consistent(Owners const& owners,std::vector<p::Session*> const& registry) -> bool {
    if (std::ranges::count_if(owners,[](auto const& owner) {return bool(owner);})!=
        static_cast<std::ptrdiff_t>(registry.size())) return false;
    for (std::size_t i=0;i<registry.size();++i) {
        auto* session=registry[i];
        if (session->registry!=&registry || session->registry_index!=i ||
            std::ranges::count_if(owners,[session](auto const& owner) {return owner.get()==session;})!=1) return false;
    }
    return true;
}

auto removals() -> bool {
    {
        p::Server unlimited;
        Owners many;
        if (!attach(unlimited,many,128)) return false;
        many.clear();
        if (!unlimited.set_session_limit(0)) return false;
        if (!attach(unlimited,many,128)) return false;
    }
    p::Server server;
    if (!server.set_session_limit(64)) return false;
    Owners owners;
    if (!attach(server,owners,64) || server.acquire_session()) return false;
    auto* registry=owners.front()->registry;
    if (!consistent(owners,*registry)) return false;
    // An odd stride visits every original slot, mixing tail, middle and first.
    for (std::size_t i=0;i<64;++i) {
        owners[(i*37+13)%64].reset();
        if (!consistent(owners,*registry)) return false;
    }
    if (!registry->empty()) return false;
    std::vector<p::SessionQuota::Lease> recovered;
    for (std::size_t i=0;i<64;++i) {
        auto lease=server.acquire_session(); if (!lease) return false;
        recovered.push_back(std::move(*lease));
    }
    return !server.acquire_session();
}

struct CancelOthers {
    Owners* owners=nullptr;
    std::array<std::size_t,2> victims{};
    std::size_t count=0,calls=0;
    static auto cancel(void* raw) noexcept -> void {
        auto& self=*static_cast<CancelOthers*>(raw); ++self.calls;
        for (std::size_t i=0;i<self.count;++i) (*self.owners)[self.victims[i]].reset();
    }
};

auto reentrant_close(bool stopping) -> bool {
    p::Server server;
    // Keep callback state alive until every Session has been destroyed.
    CancelOthers first,second;
    Owners owners;
    if (!attach(server,owners,8)) return false;
    auto* registry=owners.front()->registry;
    for (auto& session:owners) session->handshake_deadline=std::chrono::steady_clock::now()-1s;
    first={&owners,{1,5},2,0}; second={&owners,{0,0},1,0};
    owners[7]->dns_operation=&first; owners[7]->cancel_dns=&CancelOthers::cancel;
    owners[6]->dns_operation=&second; owners[6]->cancel_dns=&CancelOthers::cancel;
    // The current Session remains alive throughout close(); its callback can
    // synchronously release other tasks/sessions and swap the registry's tail.
    if (stopping) server.stop(); else server.poll(0ms);
    // A previously visited tail may move below the cursor. Repeating close is
    // intentional: keep the production cancellation contract, but bound the
    // total callbacks by the registry size at the beginning of this walk.
    if (!first.calls || !second.calls || first.calls+second.calls>8 || !consistent(owners,*registry)) return false;
    if (!std::ranges::all_of(owners,[](auto const& session) {return !session || session->closed;})) return false;
    owners.clear();
    if (!registry->empty()) return false;
    if (!server.set_proxy_request("module:socks5")) std::abort();
    auto port=server.start(0, p::Inbound::request); if (!port) return false;
    server.stop();
    return true;
}

auto udp_idle_expiry() -> bool {
    p::Server server;
    Owners owners;
    if (!attach(server,owners,3)) return false;
    auto now=std::chrono::steady_clock::now();
    for (auto& owner:owners) { owner->relaying=true; owner->touched=now; }
    owners[0]->relay_idle_timeout_ms=600000;
    owners[1]->relay_idle_timeout_ms=1000;
    server.finish_poll(now+999ms,false);
    if (owners[1]->closed) return false;
    server.finish_poll(now+1s,false);
    if (!owners[1]->closed) return false;
    server.finish_poll(now+300s,false);
    if (!owners[2]->closed || owners[0]->closed) return false;
    server.finish_poll(now+600s,false);
    return owners[0]->closed;
}

auto ordered_udp_timeout() -> bool {
    p::Server server;
    std::array<rules::ProgramRule,2> ruleset{{
        {.predicates={.rules={{"network","udp",{}}}},
         .action={.kind=rules::ProgramActionKind::route_options,.udp_adaptive_timeout=true}},
        {.predicates={.rules={{"port","53",{}}}},
         .action={.kind=rules::ProgramActionKind::route,.outbound=0,.udp_timeout_ms=45000}}
    }};
    if (!server.set_indexed_routes({},0) || !server.set_ordered_tcp(ruleset,0,200,true,true)) return false;
    Owners owners;
    if (!attach(server,owners,1)) return false;
    auto& ctx=server.executor_context();
    auto route=p::ordered_datagram_router(*owners.front(),ctx,net::UdpEndpoint{4,{127,0,0,1},40123});
    auto run=[&]() -> capy::task<bool> {
        std::array<std::uint8_t,1> payload{42};
        net::stream_datagrams::OrderedSniffer sniffer;
        for (auto [port,expected]:{std::pair{53,45000u},std::pair{443,30000u},std::pair{5353,0u}}) {
            net::ProxyAddress target{net::ProxyAddressFamily::ipv4,{127,0,0,1},4,static_cast<std::uint16_t>(port)};
            auto now=std::chrono::steady_clock::now();
            auto deadline=now+5s;
            auto selection=co_await route(target,payload,now,deadline,sniffer);
            if (!selection || selection->idle_timeout_ms!=expected || deadline!=now+5s) co_return false;
        }
        // Resolving a route must not change a shared or failed association.
        co_return owners.front()->relay_idle_timeout_ms==300000;
    };
    bool passed=false;
    capy::run_async(ctx.get_executor(),[&](bool ok){passed=ok;},[](std::exception_ptr) noexcept {})(run());
    ctx.poll();
    return passed;
}

auto fixed_udp_activity(std::optional<std::uint32_t> fixed_ms, std::uint32_t route_ms, std::uint32_t expected) -> bool {
    p::Server server;
    auto& ctx=server.executor_context();
    corosio::udp_socket origin(ctx),client(ctx);
    auto loopback=corosio::endpoint(corosio::ipv4_address::loopback(),0);
    if (origin.open() || origin.bind(loopback) || client.open() || client.bind(loopback)) return false;
    if (!server.set_listen_options(config::ListenOptions{.udp_timeout_ms=15000}) ||
        !server.set_fixed_udp_target("127.0.0.1",origin.local_endpoint().port(),fixed_ms) ||
        !server.set_indexed_routes({},0)) return false;
    if (route_ms) {
        rules::ProgramRule rule{.predicates={.rules={{"network","udp",{}}}},
            .action={.kind=rules::ProgramActionKind::route,.outbound=0,.udp_timeout_ms=route_ms}};
        if (!server.set_ordered_tcp(std::span{&rule,1},0,200,true,true)) return false;
    }
    auto port=server.start(0,p::Inbound::fixed_udp,1);
    if (!port) return false;
    Owners anchor;
    if (!attach(server,anchor,1)) return false;
    auto& registry=*anchor.front()->registry;
    auto exchange=[&]() -> capy::task<bool> {
        auto dest=corosio::endpoint(corosio::ipv4_address::loopback(),*port);
        char byte=42;
        auto [ec,sent]=co_await client.send_to(capy::const_buffer(&byte,1),dest);
        if (ec || sent!=1) co_return false;
        corosio::endpoint sender;
        auto [err,count]=co_await origin.recv_from(capy::mutable_buffer(&byte,1),sender);
        if (err || count!=1 || registry.size()!=2) co_return false;
        auto* flow=registry.back();
        if (flow->relay_idle_timeout_ms!=expected) co_return false;
        auto idle=std::chrono::milliseconds(expected);
        flow->touched=std::chrono::steady_clock::now()-idle;
        auto [send_error,n]=co_await origin.send_to(capy::const_buffer(&byte,1),sender);
        if (send_error || n!=1) co_return false;
        auto [recv_error,m]=co_await client.recv_from(capy::mutable_buffer(&byte,1),sender);
        if (recv_error || m!=1 || registry.size()!=2 || registry.back()!=flow) co_return false;
        auto now=std::chrono::steady_clock::now();
        if (now-flow->touched>=idle) co_return false;
        server.finish_poll(flow->touched+idle-1ms,false);
        if (registry.size()!=2 || registry.back()!=flow || flow->closed) co_return false;
        server.finish_poll(flow->touched+idle,false);
        co_return registry.size()==1 || flow->closed;
    };
    std::optional<bool> result;
    capy::run_async(ctx.get_executor(),[&](bool ok){result=ok;},[&](std::exception_ptr) noexcept {result=false;})(exchange());
    auto until=std::chrono::steady_clock::now()+2s;
    ctx.restart();
    while (!result && std::chrono::steady_clock::now()<until && ctx.run_one_until(until)) {}
    client.close();
    origin.close();
    anchor.clear();
    server.stop();
    return result.value_or(false);
}

auto test_traffic_registry_children_and_ids() -> bool {
    auto parent = std::make_shared<p::TrafficRegistry>(8);
    auto child_a = std::make_shared<p::TrafficRegistry>(8);
    auto child_b = std::make_shared<p::TrafficRegistry>(8);

    // Self-attach and null-attach must be ignored; duplicate attach must be idempotent.
    parent->attach_child(nullptr);
    parent->attach_child(parent);
    parent->attach_child(child_a);
    parent->attach_child(child_a);
    parent->attach_child(child_b);

    auto* p_slot = parent->add({.destination_port = 80, .protocol = p::TrafficProtocol::plugin, .can_close = true, .group_tag = "grp"});
    auto* a_slot = child_a->add({.destination_port = 443, .protocol = p::TrafficProtocol::plugin, .can_close = true, .group_tag = "grp"});
    auto* b_slot = child_b->add({.destination_port = 8443, .protocol = p::TrafficProtocol::plugin, .can_close = false, .group_tag = "other"});
    if (!p_slot || !a_slot || !b_slot) return false;
    p_slot->direct_upload.store(100, std::memory_order_relaxed);
    a_slot->proxy_upload.store(200, std::memory_order_relaxed);
    a_slot->proxy_download.store(300, std::memory_order_relaxed);
    b_slot->direct_download.store(400, std::memory_order_relaxed);

    auto snap = parent->snapshot();
    auto totals = parent->totals_snapshot();
    if (snap.active.size() != 3 || snap.bytes.upload() != 300 || snap.bytes.download() != 700 ||
        snap.bytes.direct_upload != 100 || snap.bytes.proxy_upload != 200 ||
        snap.bytes.direct_download != 400 || snap.bytes.proxy_download != 300 ||
        totals.active_sessions != 3 || totals.bytes.upload() != 300 || totals.bytes.download() != 700 ||
        totals.bytes.direct_upload != 100 || totals.bytes.proxy_upload != 200 ||
        totals.bytes.direct_download != 400 || totals.bytes.proxy_download != 300) return false;

    auto child_id = a_slot->connection.id;
    auto detail = parent->find_connection(child_id);
    if (!detail || detail->id != child_id || detail->destination_port != 443 ||
        detail->bytes.proxy_upload != 200 || detail->bytes.proxy_download != 300 ||
        detail->group_tag != "grp" || !parent->find_connection(p_slot->connection.id) ||
        parent->find_connection(0)) return false;

    // Close by ID propagates to attached children and respects can_close.
    if (parent->request_close(a_slot->connection.id) != p::TrafficCloseRequest::queued) return false;
    if (!a_slot->close_requested.load(std::memory_order_relaxed)) return false;
    if (parent->request_close(b_slot->connection.id) != p::TrafficCloseRequest::unavailable) return false;
    if (parent->request_close(999999999ull) != p::TrafficCloseRequest::missing) return false;

    // Group close propagates to parent + children.
    if (parent->close_group_sessions("grp") != 2) return false;
    if (!p_slot->close_requested.load(std::memory_order_relaxed)) return false;
    p_slot->close_requested.store(false);
    a_slot->close_requested.store(false);
    if (parent->close_group_sessions("") != 0 || p_slot->close_requested || a_slot->close_requested) return false;
    if (parent->close_all_sessions() != 2 || !p_slot->close_requested || !a_slot->close_requested ||
        b_slot->close_requested) return false;

    // Finish child_a session, then detach child_a: its finished bytes must fold into parent cleanly!
    child_a->remove(*a_slot);
    parent->detach_child(child_a.get());
    parent->detach_child(child_a.get()); // idempotent detach
    if (parent->find_connection(child_id) || detail->group_tag != "grp") return false;
    auto snap2 = parent->snapshot();
    auto totals2 = parent->totals_snapshot();
    if (snap2.active.size() != 2 || snap2.bytes.upload() != 300 || snap2.bytes.download() != 700 ||
        totals2.active_sessions != 2 || totals2.bytes.proxy_upload != 200 || totals2.bytes.proxy_download != 300) return false;

    // Batched thread-local traffic ID allocator: 8 threads x 600 adds (>2 blocks each) must produce
    // strictly unique, nonzero, monotonic-per-thread IDs.
    constexpr int kThreads = 8;
    constexpr int kPerThread = 600;
    std::vector<std::vector<std::uint64_t>> thread_ids(kThreads);
    std::barrier gate(kThreads);
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            p::TrafficRegistry local(1);
            thread_ids[t].reserve(kPerThread);
            gate.arrive_and_wait();
            for (int i = 0; i < kPerThread; ++i) {
                auto* s = local.add({.destination_port = 443, .protocol = p::TrafficProtocol::plugin});
                if (!s) return;
                thread_ids[t].push_back(s->connection.id);
                local.remove(*s);
            }
        });
    }
    for (auto& th : threads) th.join();
    std::vector<std::uint64_t> all;
    all.reserve(kThreads * kPerThread);
    for (auto const& vec : thread_ids) {
        if (vec.size() != kPerThread) return false;
        for (std::size_t i = 0; i < vec.size(); ++i) {
            if (vec[i] == 0) return false;
            if (i > 0 && vec[i] <= vec[i - 1]) return false;
            all.push_back(vec[i]);
        }
    }
    std::ranges::sort(all);
    if (std::adjacent_find(all.begin(), all.end()) != all.end()) return false;

    child_b->remove(*b_slot);
    parent->detach_child(child_b.get());
    parent->remove(*p_slot);
    return true;
}

auto test_concurrent_detach_child_snapshot_monotonic() -> bool {
    constexpr int kChildren = 8;
    constexpr int kSessionsPerChild = 500;
    constexpr std::uint64_t kUp = 100, kDown = 200;
    for (int round = 0; round < 20; ++round) {
        auto parent = std::make_shared<p::TrafficRegistry>(4);
        std::vector<std::shared_ptr<p::TrafficRegistry>> children;
        children.reserve(kChildren);
        for (int i = 0; i < kChildren; ++i) {
            auto c = std::make_shared<p::TrafficRegistry>(4);
            parent->attach_child(c);
            children.push_back(std::move(c));
        }

        std::atomic_bool workers_done{false};
        std::atomic_bool mono_ok{true};
        std::barrier start_gate(kChildren + 2);
        std::vector<std::thread> readers;
        for (int r = 0; r < 2; ++r) {
            readers.emplace_back([&] {
                start_gate.arrive_and_wait();
                std::uint64_t prev_up = 0, prev_down = 0;
                while (!workers_done.load(std::memory_order_acquire)) {
                    auto snap = parent->snapshot();
                    auto totals = parent->totals_snapshot();
                    if (snap.bytes.upload() < prev_up || snap.bytes.download() < prev_down ||
                        totals.bytes.upload() < prev_up || totals.bytes.download() < prev_down) {
                        mono_ok.store(false, std::memory_order_relaxed);
                        return;
                    }
                    prev_up = std::min(snap.bytes.upload(), totals.bytes.upload());
                    prev_down = std::min(snap.bytes.download(), totals.bytes.download());
                }
            });
        }
        std::vector<std::thread> workers;
        for (int i = 0; i < kChildren; ++i) {
            workers.emplace_back([&, c = children[i]] {
                start_gate.arrive_and_wait();
                for (int s = 0; s < kSessionsPerChild; ++s) {
                    auto* slot = c->add({.destination_port = 443, .protocol = p::TrafficProtocol::plugin});
                    if (!slot) { mono_ok.store(false, std::memory_order_relaxed); return; }
                    slot->direct_upload.fetch_add(kUp, std::memory_order_relaxed);
                    slot->proxy_download.fetch_add(kDown, std::memory_order_relaxed);
                    c->remove(*slot);
                }
                parent->detach_child(c.get());
            });
        }
        for (auto& w : workers) w.join();
        workers_done.store(true, std::memory_order_release);
        for (auto& rd : readers) rd.join();
        if (!mono_ok.load()) return false;
        auto final_snap = parent->snapshot();
        auto final_totals = parent->totals_snapshot();
        auto const expected_up = static_cast<std::uint64_t>(kChildren) * kSessionsPerChild * kUp;
        auto const expected_down = static_cast<std::uint64_t>(kChildren) * kSessionsPerChild * kDown;
        if (!final_snap.active.empty() || final_snap.bytes.upload() != expected_up ||
            final_snap.bytes.download() != expected_down || final_snap.bytes.direct_upload != expected_up ||
            final_snap.bytes.proxy_download != expected_down || final_totals.active_sessions != 0 ||
            final_totals.bytes.upload() != expected_up || final_totals.bytes.download() != expected_down) return false;
    }
    // Dynamic uncapped chunked growth (> 4096 concurrent slots) + second cycle reuse.
    p::TrafficRegistry uncapped;
    std::vector<p::TrafficRegistry::Slot*> held;
    held.reserve(5000);
    for (int cycle = 0; cycle < 2; ++cycle) {
        for (int i = 0; i < 5000; ++i) {
            auto* s = uncapped.add({.destination_port = 443, .protocol = p::TrafficProtocol::plugin});
            if (!s) return false;
            s->direct_upload.fetch_add(10, std::memory_order_relaxed);
            held.push_back(s);
        }
        if (uncapped.totals_snapshot().active_sessions != 5000) return false;
        for (auto* s : held) uncapped.remove(*s);
        held.clear();
        if (uncapped.totals_snapshot().active_sessions != 0) return false;
    }
    return uncapped.totals_snapshot().bytes.upload() == 100000ULL;
}

auto session_metadata() -> bool {
    p::Server server;
    Owners owners;
    if (!attach(server, owners, 2)) return false;
    auto& parent = *owners.front();
    if (!parent.resources || parent.resources != owners.back()->resources) return false;
    auto& extra = parent.ensure_mutable_extras();
    extra.set_process_paths(p::SessionExtras::ProcessPaths{"/bin/a"});
    rules::MatchInput one;
    parent.fill_match_input(one);
    if (extra.process_paths || one.process_path != "/bin/a" || !one.process_paths ||
        one.process_paths->size() != 1 || one.process_paths->front() != "/bin/a") return false;
    extra.set_process_paths(p::SessionExtras::ProcessPaths{"/bin/b", "/bin/c"});
    p::Session child(server.executor_context());
    p::init_multiplexed_child(child, parent, parent.handshake_deadline);
    child.ensure_mutable_extras().direct_shaping.tcp_prefix_len = 1;
    rules::ProgramInput all;
    child.fill_program_input(all);
    return child.resources == parent.resources && child.extras != parent.extras &&
        child.extras->process_paths == extra.process_paths && child.process_path_view() == "/bin/b" &&
        all.process_paths && all.process_paths->size() == 2 && all.process_paths->back() == "/bin/c";
}

auto main() -> int {
    if (!session_metadata()) return 11;
    if (!udp_idle_expiry()) return 6;
    if (!ordered_udp_timeout()) return 7;
    if (!fixed_udp_activity({},0,15000)) return 8;
    if (!fixed_udp_activity(60000,0,60000)) return 9;
    if (!fixed_udp_activity(60000,420000,420000)) return 10;
    if (!removals()) return 1;
    if (!reentrant_close(false)) return 2;
    if (!reentrant_close(true)) return 3;
    if (!test_traffic_registry_children_and_ids()) return 4;
    if (!test_concurrent_detach_child_snapshot_monotonic()) return 5;
    std::println("session registry: arbitrary removal, quota recovery, reentrant traversal, and TrafficRegistry children/IDs passed");
}
