module relay;
import std;
import capy;
import :probe_wire;
import dns.corosio_query;
import dns.tls_query;
import dns.https_query;
import dns.quic_query;
import relay.dns_backend;
import relay.dns_state;
import relay.tun_tcp_resets;
import platform.network_state;
import platform.socket_options;
import corosio;

namespace relay {
    using namespace std::chrono_literals;

    namespace {
        struct OwnedContextFactory {
            bool use_uring;
            std::optional<io::io_context_options> opts;
            operator io::io_context() const {
                return opts ? io::make_io_context(use_uring, *opts) : io::make_io_context(use_uring);
            }
        };

        // A close may synchronously release other sessions. Reverse indices
        // keep unvisited survivors below remaining despite swap/pop removal.
        // No iterator or Session reference is used after invoking the visitor.
        // Attachment occurs in executor tasks, not during these control walks.
        template<class Visitor>
        auto visit_sessions(std::vector<Session*>& sessions,Visitor&& visitor) -> void {
            auto remaining=sessions.size();
            while (remaining) {
                remaining=std::min(remaining,sessions.size());
                if (!remaining) break;
                auto* session=sessions[--remaining];
                visitor(*session);
            }
        }

        auto run_bounded(io::io_context& ctx, std::chrono::milliseconds wait, bool single_step = false,
                         bool (*should_cancel)(Server const*) noexcept = nullptr, Server const* owner = nullptr) -> void {
            struct Guard {
                io::io_context& ctx; std::stop_source stop{}; bool armed = false, done = false;
                ~Guard() {
                    if (!armed || done) return;
                    stop.request_stop();
                    while (!done) { ctx.restart(); try { if (!ctx.run_one()) break; } catch (...) {} }
                }
            } guard{ctx};
            auto finish = [&]() noexcept { guard.done = true; ctx.stop(); };
            capy::run_async(ctx.get_executor(), guard.stop.get_token(), finish, [finish](std::exception_ptr) noexcept { finish(); })(
                [](std::chrono::milliseconds d) -> capy::task<> { (void)co_await io::delay(d); }(wait));
            guard.armed = true; ctx.restart();
            if (should_cancel && should_cancel(owner)) guard.stop.request_stop();
            if (single_step) (void)ctx.run_one(); else (void)ctx.run();
        }
    }

    auto Server::record_failure(RuntimeFailure value) -> void { std::lock_guard lock(failure_mutex); if (!failure_state) failure_state=value; }
    auto Server::get_failure() const -> std::optional<RuntimeFailure> { std::lock_guard lock(failure_mutex); return failure_state; }
    Server::Server() : owned_context(std::in_place, OwnedContextFactory{io::should_use_uring(), std::nullopt}), context(*owned_context), listener(std::in_place, *owned_context) {}
    Server::Server(WorkerContext) : owned_context(std::in_place, OwnedContextFactory{io::should_use_uring(), io::unsafe_io_options()}), context(*owned_context), worker_context(true), listener(std::in_place, *owned_context) {}
    Server::Server(io::io_context& external_context, WorkerContext) : owned_context(std::nullopt), context(external_context), shared_context(true), worker_context(true), listener(std::in_place, external_context) {}
    Server::Server(RoutingOnly) : owned_context(std::in_place, OwnedContextFactory{io::should_use_uring(), io::unsafe_io_options()}), context(*owned_context) {}
    Server::Server(RoutingOnly, io::io_context& external_context) : owned_context(std::nullopt), context(external_context), shared_context(true) {}
    Server::Server(io::io_context& external_context) : owned_context(std::nullopt), context(external_context), shared_context(true), listener(std::in_place, external_context) {}
    Server::~Server() {
        publish_detour(false); detour_target.reset(); detour_enabled = false;
        if (worker_stopped || (!listener && !running && !outbound_contexts_started && !context_registered)) {
            if (parent_traffic) { if (traffic) parent_traffic->detach_child(traffic.get()); parent_traffic.reset(); }
            return;
        }
        stop();
    }
    auto make_shared_io_context() -> std::expected<std::unique_ptr<io::io_context>, std::error_code> {
        try { return io::make_unique_io_context(io::should_use_uring(), io::unsafe_io_options()); }
        catch (std::system_error const& error) { return std::unexpected(error.code()); }
    }
    auto Server::create() -> std::expected<std::unique_ptr<Server>, std::error_code> { try { return std::make_unique<Server>(); } catch (std::system_error const& e) { return std::unexpected(e.code()); } }
    auto Server::create_routing_only() -> std::expected<std::unique_ptr<Server>, std::error_code> { try { return std::make_unique<Server>(RoutingOnly{}); } catch (std::system_error const& e) { return std::unexpected(e.code()); } }
    auto Server::create_shared(io::io_context& external_context) -> std::expected<std::unique_ptr<Server>, std::error_code> { try { return std::make_unique<Server>(external_context); } catch (std::system_error const& e) { return std::unexpected(e.code()); } }
    auto describe(FailureKind kind) noexcept -> std::string_view {
        switch (kind) {
        case FailureKind::accept: return "accept failed"; case FailureKind::accept_task: return "accept task failed";
        case FailureKind::worker: return "worker failed"; case FailureKind::transparent_udp: return "TPROXY UDP receive failed";
        }
        return "unknown proxy failure";
    }
    auto Server::healthy() const noexcept -> bool { return this->running && !this->failed.load(std::memory_order_relaxed); }
    auto Server::failure() const -> std::optional<RuntimeFailure> { return this->get_failure(); }
    auto Server::queue_outbound_probe(std::shared_ptr<OutboundProbe> probe) -> bool {
        auto& owner=workers.empty() ? *this : *workers.front();
        {
            std::lock_guard lock(owner.probe_mutex);
            if (owner.pending_probes.size()+owner.active_probes.load(std::memory_order_acquire)>=kMaxConcurrentProbes) return false;
            owner.pending_probes.push_back(std::move(probe));
        }
        if (!workers.empty()) owner.context.stop();
        return true;
    }
    auto Server::transfer_pending_probes(Server& target) noexcept -> void {
        if (&target == this) return;
        std::deque<std::shared_ptr<OutboundProbe>> moved;
        { std::lock_guard lock(probe_mutex); moved.swap(pending_probes); }
        for (auto& probe : moved) if (!target.queue_outbound_probe(probe)) probe->result.store(1, std::memory_order_release);
    }

    auto Server::run_probe(std::shared_ptr<OutboundProbe> probe) -> capy::task<> {
        auto started=Clock::now();
        auto lease=acquire_session();
        auto measurement=1u;
        if (lease && probe->plan && started<probe->deadline) {
            Session session(context);
            attach_session(session,std::move(*lease));
            session.handshake_deadline=probe->deadline;
            auto run_probe_op=[&]() -> capy::task<capy::results<>> {
                auto const& plan = *probe->plan;
                if (auto ob = probe->route.default_outbound_fast();
                    plan.mode != OutboundProbeMode::h2_ping && ob && *ob >= 2 && session.tunnel_factories &&
                    *ob - 2 < session.tunnel_factories->size() && (*session.tunnel_factories)[*ob - 2].probe_outbound) {
                    auto const& factories = *session.tunnel_factories;
                    auto const& factory = factories[*ob - 2];
                    auto* lower = factory.detour && *factory.detour < factories.size() ? &factories[*factory.detour] : nullptr;
                    if (auto status = co_await factory.probe_outbound(session, context, *probe, lower); status && *status) {
                        probe->status_code.store(*status, std::memory_order_relaxed);
                        if (plan.accepts(*status)) measurement = probe_detail::elapsed_ms(started) + 2;
                    }
                } else if (!(co_await dial_destination(session, context, probe->route, plan.target, probe->deadline))) {
                    session.handshake_deadline = probe->deadline;
                    auto latency = plan.use_tls ? co_await probe_tls(session, *probe)
                                                : co_await probe_detail::exchange_plain(session, *probe);
                    if (latency) measurement = *latency + 2;
                }
                co_return capy::results<>{};
            };
            // The routed TUN and QUIC executors do not use Server::poll's
            // session expiry. The probe owns its deadline on every executor.
            (void)co_await corosio::timeout(run_probe_op(),probe->deadline);
            session.close();
        }
        probe->result.store(measurement,std::memory_order_release);
    }

    auto Server::start_pending_probe() -> void {
        if (!running || drain_requested.load(std::memory_order_relaxed)) return;
        while (active_probes.load(std::memory_order_relaxed)<kMaxConcurrentProbes) {
            std::shared_ptr<OutboundProbe> probe;
            {
                std::lock_guard lock(probe_mutex);
                if (pending_probes.empty()) break;
                probe=std::move(pending_probes.front());
                pending_probes.pop_front();
                if (probe->stop.stop_requested()) continue;
                // Admission counts pending and active probes under this same lock.
                active_probes.fetch_add(1,std::memory_order_acq_rel);
            }
            try {
                capy::run_async(context.get_executor(),probe->stop.get_token(),[this] {active_probes.fetch_sub(1,std::memory_order_acq_rel);},
                    [this,probe](std::exception_ptr) noexcept {
                        probe->result.store(1,std::memory_order_release);
                        active_probes.fetch_sub(1,std::memory_order_acq_rel);
                    })(run_probe(probe));
            } catch (...) {
                probe->result.store(1,std::memory_order_release);
                active_probes.fetch_sub(1,std::memory_order_acq_rel);
            }
        }
    }

    auto Server::close_listener() noexcept -> void {
        if (listener) listener->close();
        if (listener_readiness) listener_readiness->close();
        staged_listener.close(); unix_listener_cleanup=nullptr;
    }
    auto Server::retire_acceptor() noexcept -> void { accepting = false; close_listener(); }

    auto Server::begin_drain() noexcept -> void {
        if (drain_requested.exchange(true,std::memory_order_acq_rel)) return;
        publish_detour(false);
        retained_listeners.clear();
        if (!workers.empty()) {
            for (auto& worker : workers) worker->context.stop();
            return;
        }
        { std::lock_guard lk(handoff_mutex); }
        if (plugin_tasks) stop_plugin_tasks(*plugin_tasks);
        accepting=false;
        if (admission) admission->detach(this);
        close_listener();
#ifdef NEXUS_ENABLE_XHTTP_VLESS
        drain_xhttp3();
#endif
#ifdef NEXUS_ENABLE_NAIVE
        drain_modern_h3();
#endif
        drain_fixed_udp();
#ifdef NEXUS_TPROXY_UDP
        stop_transparent_udp();
#endif
        {
            std::lock_guard lock(probe_mutex);
            while (!pending_probes.empty()) {
                pending_probes.front()->result.store(1,std::memory_order_release);
                pending_probes.pop_front();
            }
        }
    }

    auto Server::drained() const noexcept -> bool {
        if (workers.empty()) return drain_complete.load(std::memory_order_acquire) && pending_handoffs.load(std::memory_order_acquire) == 0;
        return std::ranges::all_of(workers,[](auto const& worker) {return worker->drained();});
    }
    auto Server::set_memory_shed(std::shared_ptr<std::atomic_bool const> flag) noexcept -> void {
        memory_shed=std::move(flag); for (auto& w : workers) w->set_memory_shed(memory_shed);
    }
    auto Server::request_memory_reclaim(std::uint8_t level) noexcept -> void {
        if (!level) return;
        std::uint8_t cur=memory_reclaim_requested.load(std::memory_order_relaxed);
        while (cur<level && !memory_reclaim_requested.compare_exchange_weak(cur,level,std::memory_order_release)) {}
        for (auto& w : workers) w->request_memory_reclaim(level);
    }
    auto Server::request_network_change(std::shared_ptr<platform::network::Snapshot const> previous,
        std::shared_ptr<platform::network::Snapshot const> current) noexcept -> void {
        if (!current) return;
        if (!workers.empty()) {
            for (auto& w : workers) w->request_network_change(previous, current);
            return;
        }
        std::lock_guard lock(network_change_mutex);
        // A manual reset (no previous snapshot) dominates later selective updates until consumed.
        if (!pending_net_curr || !previous) pending_net_prev = std::move(previous);
        pending_net_curr = std::move(current);
    }
    auto Server::set_shadowsocks_dynamic_users(std::shared_ptr<ShadowsocksUserDirectory> users) noexcept -> void {
        ss_dynamic_users=std::move(users); for (auto& w : workers) w->set_shadowsocks_dynamic_users(ss_dynamic_users);
    }

    auto Server::apply_memory_reclaim(std::uint8_t level, platform::network::Snapshot const* prev,
        platform::network::Snapshot const* curr) noexcept -> void {
        if (level>=1) {
            session_resources.direct_buffers.clear();
            session_resources.splice_pipe_pool.clear();
            if (curr != nullptr) {
                dns::detail::RoutedQueries::reset(context);
                dns::reset_tls_queries(context); dns::reset_https_queries(context); dns::reset_quic_queries(context);
            }
            else { dns::reap_idle_tls_queries(context,Clock::time_point::max()); dns::reap_idle_https_queries(context,Clock::time_point::max()); }
            if (!curr && plugin_tasks) reap_plugin_streams(*plugin_tasks, Clock::time_point::max());
            reap_outbound_contexts(prev,curr);
        }
        if (level>=2) {
            if (curr != nullptr) { clear_dns_caches(); if (dns_coordinator) dns_coordinator->reset_network(); if (dns) dns->reset_network(); }
            else if (dns && dns->message_cache) dns->message_cache->clear_entries();
            if (reverse_cache) (void)reverse_cache->clear();
        }
        if (level>=1) platform::reclaim_thread_buffers();
    }

    auto Server::prepare_poll() -> std::chrono::milliseconds {
        if (!workers.empty()) return std::chrono::milliseconds::max();
        if (dns) dns->sync_wire_clear();
        if (auto rl = memory_reclaim_requested.exchange(0, std::memory_order_acq_rel)) apply_memory_reclaim(rl);
        std::shared_ptr<platform::network::Snapshot const> net_prev, net_curr;
        {
            std::lock_guard lock(network_change_mutex);
            net_prev = std::exchange(pending_net_prev, {});
            net_curr = std::exchange(pending_net_curr, {});
        }
        if (net_curr) {
            apply_memory_reclaim(2, net_prev.get(), net_curr.get());
            if (plugin_tasks) change_plugin_network(*plugin_tasks);
        }
        start_pending_probe();
        auto cap = std::chrono::milliseconds::max();
        if (session_resources.splice_pipe_pool.has_idle() || session_resources.direct_buffers.has_idle() || idle_reclaim_pending)
            cap = std::min(cap, std::chrono::milliseconds(100));
#ifdef NEXUS_TPROXY_UDP
        if (transparent_udp) {
            poll_transparent_udp();
            cap = 5ms;
        }
#endif
        return cap;
    }

    auto Server::finish_poll(Clock::time_point now, bool maintain_dns) -> void {
        if (!workers.empty()) return;
        poll_fixed_udp(now);
        if (drain_requested.load(std::memory_order_relaxed)) {
            dns::reap_idle_tls_queries(context, Clock::time_point::max());
            dns::reap_idle_https_queries(context, Clock::time_point::max());
            session_resources.direct_buffers.clear();
            session_resources.splice_pipe_pool.clear();
        } else {
            if (maintain_dns) dns_tls_maintenance.poll(context, now);
            if (plugin_tasks) reap_plugin_streams(*plugin_tasks, now);
            session_resources.direct_buffers.reap(now);
            session_resources.splice_pipe_pool.reap(now);
        }
        bool any_recent = false;
        visit_sessions(sessions, [now, &any_recent](Session& session) {
            auto const idle = now - session.touched;
            if (idle < 250ms) any_recent = true;
            auto const half_close_idle = session.half_closed &&
                now - std::max(session.touched, session.half_close_started) >= session.half_close_timeout;
            auto const expired = session.http_draining ? now - session.http_drain_started >= 5s :
                                 session.relaying ? (half_close_idle || idle >= std::chrono::milliseconds(session.relay_idle_timeout_ms)) :
                                 now >= session.handshake_deadline;
            if (!session.done && !session.closed && ((!session.transport_owner && (expired || now >= session.lifetime_deadline)) ||
                session.traffic.close_requested())) {
                if (expired && !session.relaying && !session.transport_owner) {
                    if (session.tcp_failure == TcpResetReason::connect) session.tcp_failure = TcpResetReason::connect_timeout;
                    else if (session.tcp_failure == TcpResetReason::resolve) session.tcp_failure = TcpResetReason::resolve_timeout;
                } else session.tcp_failure = TcpResetReason::canceled;
                session.close();
            }
        });
        if (sessions.size() != last_session_count) { last_session_count = sessions.size(); any_recent = true; }
        if (any_recent) { last_session_activity = now; idle_reclaim_pending = true; }
        else if (idle_reclaim_pending && !session_resources.direct_buffers.has_idle() && !session_resources.splice_pipe_pool.has_idle() && now - last_session_activity >= 250ms) {
            idle_reclaim_pending = false; platform::reclaim_thread_buffers();
        }
        if (drain_requested.load(std::memory_order_relaxed) && (!plugin_tasks || plugin_tasks_drained(*plugin_tasks)) &&
            sessions.empty() && active_probes.load(std::memory_order_acquire)==0 &&
            pending_handoffs.load(std::memory_order_acquire)==0 && !(inbound_type == Inbound::fixed_udp && accept_task_active)
#ifdef NEXUS_ENABLE_NAIVE
            && modern_h3_drained()
#endif
#ifdef NEXUS_ENABLE_XHTTP_VLESS
            && xhttp3_drained()
#endif
        ) drain_complete.store(true, std::memory_order_release);
    }

    auto Server::poll(std::chrono::milliseconds maximum_wait) -> void {
        auto& state = *this;
        if (!state.workers.empty()) {
            auto const wait = std::clamp(maximum_wait, 0ms, 100ms);
            auto stop_wait = [](Server const* s) noexcept { return s->stopping.load(std::memory_order_acquire) || s->failed.load(std::memory_order_acquire); };
            if (wait > 0ms && !stop_wait(&state)) run_bounded(state.context, wait, false, stop_wait, &state);
            return;
        }
        auto const wait = std::clamp(std::min(maximum_wait, state.prepare_poll()), 0ms, 250ms);
        bool const idle = state.sessions.empty() && !state.accept_task_active && state.active_probes.load(std::memory_order_acquire) == 0 &&
                          state.pending_handoffs.load(std::memory_order_acquire) == 0 &&
                          (!state.running || state.drain_requested.load(std::memory_order_acquire));
        if (wait <= 0ms || idle) { state.context.restart(); (void)state.context.poll(); }
        else run_bounded(state.context, wait);
        state.finish_poll(Clock::now(), true);
    }

    auto Server::process_traffic_closes() -> void {
        if (!traffic) return;
        visit_sessions(sessions,[](Session& session) {
            if (!session.done && !session.closed && session.traffic.close_requested()) {
                session.tcp_failure = TcpResetReason::canceled;
                session.close();
            }
        });
    }

    auto Server::stop() noexcept -> void {
        auto& state = *this;
        publish_detour(false); detour_target.reset(); detour_enabled = false; retained_listeners.clear();
        if (!state.workers.empty()) {
            if (state.pooled_workers) { state.stop_pooled_workers(); return; }
            if (state.handoff_active && !state.threads.empty()) {
                state.workers[0]->worker_stop_requested.store(true, std::memory_order_release);
                state.workers[0]->context.stop();
                if (state.threads[0].joinable()) state.threads[0].join();
            }
            state.stopping.store(true, std::memory_order_release);
            for (auto& worker : state.workers) worker->context.stop();
            for (auto& thread : state.threads) if (thread.joinable()) thread.join();
            auto const launched = state.threads.size(); state.threads.clear();
            for (std::size_t i = launched; i < state.workers.size(); ++i) state.workers[i]->stop();
            state.workers.clear(); state.handoff_active = false; state.running = false; state.admission.reset();
            return;
        }
        if (state.plugin_tasks) stop_plugin_tasks(*state.plugin_tasks);
        state.running = false; state.accepting = false;
        { std::lock_guard lk(state.handoff_mutex); state.handoff_closed.store(true, std::memory_order_release); }
        if (auto cb = std::exchange(state.retire_done, nullptr)) cb(false, kInvalidSocket);
        if (state.admission) state.admission->detach(&state);
        {
            std::lock_guard lock(state.probe_mutex);
            while (!state.pending_probes.empty()) {
                state.pending_probes.front()->result.store(1,std::memory_order_release);
                state.pending_probes.pop_front();
            }
        }
        state.close_listener();
#ifdef NEXUS_ENABLE_XHTTP_VLESS
        state.stop_xhttp3();
#endif
#ifdef NEXUS_ENABLE_NAIVE
        state.stop_modern_h3();
#endif
        state.stop_fixed_udp();
#ifdef NEXUS_TPROXY_UDP
        state.stop_transparent_udp();
#endif
        bool was_registered = std::exchange(state.context_registered, false);
        std::size_t remaining_servers = was_registered ? unregister_context_server(state.context, &state) : 1;
        bool full_io_shutdown = !state.shared_context || (was_registered && remaining_servers == 0);
        if (full_io_shutdown) {
            dns::detail::RoutedQueries::reset(state.context);
            dns::stop_tls_queries(state.context);
            dns::stop_https_queries(state.context);
            dns::stop_quic_queries(state.context);
        }
        auto const deadline = Clock::now() + 2s;
        if (state.dns) state.dns->stop_message_refresh();
        visit_sessions(state.sessions,[](Session& session) { session.close(); });
        state.stop_outbound_contexts(deadline);
        if (state.dns && state.dns->coordinator) state.dns->coordinator->stop();
#ifdef NEXUS_DNS_RESPONSE
        if (state.dns && state.dns->response_coordinator) state.dns->response_coordinator->stop();
#endif
        auto owners_quiesced = [&] {
            bool dns_ok = !state.dns || ((!state.dns->coordinator || state.dns->coordinator->drained())
#ifdef NEXUS_DNS_RESPONSE
                && (!state.dns->response_coordinator || state.dns->response_coordinator->drained())
#endif
            );
            bool h3_ok = true;
#ifdef NEXUS_ENABLE_NAIVE
            h3_ok = h3_ok && state.modern_h3_drained();
#endif
#ifdef NEXUS_ENABLE_XHTTP_VLESS
            h3_ok = h3_ok && state.xhttp3_drained();
#endif
            return (!state.plugin_tasks || plugin_tasks_drained(*state.plugin_tasks)) &&
                   !state.accept_task_active && state.active_probes.load(std::memory_order_acquire)==0 &&
                   state.pending_handoffs.load(std::memory_order_acquire)==0 && dns_ok && state.outbound_contexts_quiesced() && h3_ok;
        };
        auto const require_empty_sessions = !full_io_shutdown || state.worker_context;
        auto self_drained = [&] { return owners_quiesced() && (!require_empty_sessions || state.sessions.empty()); };
        bool drain_failed = false, context_quiesced = !full_io_shutdown;
        try {
            if (full_io_shutdown) {
                while (Clock::now() < deadline) {
                    state.context.restart(); auto const ran = state.context.run_one_until(deadline);
                    if (Clock::now() >= deadline) break;
                    if (self_drained()) { state.context.restart(); if (Clock::now() >= deadline) break; if (!state.context.poll_one() && state.context.stopped()) { context_quiesced = true; break; } }
                    if (!ran && state.context.stopped()) run_bounded(state.context, 1ms, true);
                }
            } else {
                while (!self_drained() && Clock::now() < deadline) {
                    state.context.restart();
                    if (!state.context.poll_one()) {
                        auto const now = Clock::now(); if (now >= deadline) break;
                        state.context.restart(); (void)state.context.run_one_until(std::min(now + 10ms, deadline));
                    }
                }
            }
        } catch (...) { drain_failed = true; }
        if (drain_failed || !self_drained() || !context_quiesced) std::abort();
        state.session_resources.direct_buffers.clear(); state.session_resources.splice_pipe_pool.clear();
        state.fixed_udp_inbound.reset(); state.cached_route_snapshot.reset(); state.cached_route_version = 0;
        if (state.dns) state.dns->message_cache.reset();
        state.admission.reset(); state.finish_outbound_contexts();
#ifdef NEXUS_TPROXY_UDP
        state.transparent_udp.reset();
#endif
        if (state.dns && state.dns->coordinator) {
            if (!state.dns->coordinator->drained()) std::terminate();
            state.dns->coordinator.reset(); state.dns->views.reset();
#ifdef NEXUS_DNS_RESPONSE
            if (state.dns->response_coordinator && !state.dns->response_coordinator->drained()) std::terminate();
            state.dns->response_coordinator.reset();
#endif
            state.dns->local_views.reset();
        }
        if (state.parent_traffic) { if (state.traffic) state.parent_traffic->detach_child(state.traffic.get()); state.parent_traffic.reset(); }
        if (state.worker_context) state.worker_stopped = true;
    }

    auto Server::run_worker_thread(Server* ptr) -> void {
        try {
            while (!stopping.load(std::memory_order_relaxed) && !ptr->worker_stop_requested.load(std::memory_order_acquire)) {
                if (drain_requested.load(std::memory_order_acquire)) ptr->begin_drain();
                auto const wait = ptr->drain_requested.load(std::memory_order_relaxed) ? 20ms : (ptr->sessions.empty() ? 200ms : 100ms);
                ptr->poll(wait);
                if (!ptr->running) {
                    record_failure(ptr->get_failure().value_or(RuntimeFailure{FailureKind::worker, {}}));
                    failed = true; stopping = true; context.stop();
                }
            }
            ptr->stop();
        } catch (...) {
            try { record_failure({FailureKind::worker, {}}); } catch (...) {}
            failed = true; stopping = true; context.stop(); ptr->stop();
        }
    }
}
