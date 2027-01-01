module relay;
import std;
import relay.session_quota;
import functional;
import capy;
import corosio;
import platform.socket_options;
import :tcp_listener_helpers;

namespace relay {
    using namespace tcp_listener_detail;
    using namespace std::chrono_literals;

    namespace {
        struct HandoffPendingGuard {
            std::atomic<std::size_t>* counter = nullptr;
            HandoffPendingGuard() noexcept = default;
            explicit HandoffPendingGuard(std::atomic<std::size_t>& c) noexcept : counter(&c) {
                counter->fetch_add(1, std::memory_order_acq_rel);
            }
            HandoffPendingGuard(HandoffPendingGuard const&) = delete;
            auto operator=(HandoffPendingGuard const&) -> HandoffPendingGuard& = delete;
            HandoffPendingGuard(HandoffPendingGuard&& other) noexcept
                : counter(std::exchange(other.counter, nullptr)) {}
            auto operator=(HandoffPendingGuard&& other) noexcept -> HandoffPendingGuard& {
                if (this != &other) { release(); counter = std::exchange(other.counter, nullptr); }
                return *this;
            }
            ~HandoffPendingGuard() { release(); }
            auto release() noexcept -> void {
                if (auto* c = std::exchange(counter, nullptr)) c->fetch_sub(1, std::memory_order_acq_rel);
            }
        };

        struct HandoffTestFault {
            std::atomic<unsigned> mode{0}; // 0=off, 1=timeout+pending_cancel, 2=timeout+late_finish_rearm, 3=fail_adopt_once
            std::atomic<unsigned> timeout_ms{0};
            std::atomic<bool> late_rearm_observed{false};
            std::mutex mu;
            std::condition_variable cv;
            bool late_finish_done = false;
        };

        auto handoff_test_fault() noexcept -> HandoffTestFault& {
            static HandoffTestFault state;
            return state;
        }
    }

    extern "C" void nexus_test_tcp_handoff_set_fault(unsigned mode, unsigned timeout_ms) noexcept {
        auto& f = handoff_test_fault();
        { std::lock_guard lk(f.mu); f.late_finish_done = false; }
        f.late_rearm_observed.store(false, std::memory_order_release);
        f.timeout_ms.store(timeout_ms, std::memory_order_release);
        f.mode.store(mode, std::memory_order_release);
    }

    extern "C" bool nexus_test_tcp_handoff_late_rearm_observed() noexcept {
        return handoff_test_fault().late_rearm_observed.load(std::memory_order_acquire);
    }

    auto Server::begin_quiesce_for_publish(
        functional::move_only_function<void(bool, NativeSocketHandle) noexcept> on_done) noexcept -> void {
        accepting = false;
        staged_listener.close();
        if (!listener || !listener->is_open()) {
            if (on_done) on_done(true, kInvalidSocket);
            return;
        }
        auto const test_mode = handoff_test_fault().mode.load(std::memory_order_acquire);
        bool const async_cancel = platform::socket_requires_cancel_before_release() || test_mode == 1 || test_mode == 2;
        if (async_cancel && accept_task_active) {
            retire_for_publish = true;
            retire_done = std::move(on_done);
            if (test_mode != 1 && test_mode != 2) listener->cancel();
            return;
        }
        bool ok = dissociate_native_socket(listener->native_handle());
        NativeSocketHandle released = kInvalidSocket;
        if (ok) {
            auto [ec, fd] = listener->release();
            if (!ec && is_valid_native_socket(fd)) released = fd;
            else ok = false;
        }
        if (on_done) on_done(ok, released);
    }

    auto Server::finish_retire_for_publish() noexcept -> void {
        retire_for_publish = false;
        staged_listener.close();
        bool ok = true;
        NativeSocketHandle released = kInvalidSocket;
        if (listener && listener->is_open()) {
            ok = dissociate_native_socket(listener->native_handle());
            if (ok) {
                auto [ec, fd] = listener->release();
                if (!ec && is_valid_native_socket(fd)) released = fd;
                else ok = false;
            }
        }
        if (auto cb = std::exchange(retire_done, nullptr)) cb(ok, released);
        else close_native_socket(released);
    }

    auto Server::adopt_staged_listener() noexcept -> bool {
        if (handoff_test_fault().mode.load(std::memory_order_acquire) == 3) {
            handoff_test_fault().mode.store(0, std::memory_order_release);
            return false;
        }
        if (listener && listener->is_open()) return true;
        if (!staged_listener.valid()) return running;
        if (!accepting || !listener) return false;
        auto fd = staged_listener.release();
        if (auto error = listener->assign(fd)) {
            staged_listener = RetainedListener(fd);
            return false;
        }
        return true;
    }

    auto Server::revert_adopted_listener() noexcept -> void {
        if (!listener || !listener->is_open()) return;
        (void)dissociate_native_socket(listener->native_handle());
        auto [ec, fd] = listener->release();
        if (!ec && is_valid_native_socket(fd)) staged_listener = RetainedListener(fd);
    }

    auto Server::rearm_after_failed_publish(NativeSocketHandle raw_fd) noexcept -> void {
        AdoptedNativeSocket owned(raw_fd);
        retire_for_publish = false;
        retire_done = nullptr;
        if (!running || !listener) return;
        if (admission && admission->generation.load(std::memory_order_acquire) != listener_generation) return;
        if (!listener->is_open() && owned.valid()) {
            if (auto ec = listener->assign(owned.handle_ref())) return;
            (void)owned.release();
        }
        if (!listener->is_open()) return;
        bool const was_accepting = accepting;
        accepting = true;
        if (accept_task_active) {
            if (!was_accepting) accept_rearmed = true;
            if (handoff_test_fault().mode.load(std::memory_order_acquire) == 1) {
                handoff_test_fault().mode.store(0, std::memory_order_release);
                listener->cancel();
            }
            return;
        }
        accept_rearmed = false;
        try { launch_accept_loop(); } catch (...) { accepting = false; }
    }

    auto TcpAdmission::attach(std::uint64_t gen, Server* srv, bool threaded) -> void {
        std::lock_guard lock(mutex);
        std::erase_if(entries, [srv](Entry const& e) { return e.server == srv; });
        entries.push_back({gen, srv, threaded});
    }
    auto TcpAdmission::detach(Server* srv) noexcept -> void {
        std::lock_guard lock(mutex);
        std::erase_if(entries, [srv](Entry const& e) { return e.server == srv; });
    }
    auto TcpAdmission::publish(std::uint64_t next, functional::function_ref<void() noexcept> prepare) -> bool {
        std::vector<Entry> retire, adopt;
        {
            std::lock_guard lock(mutex);
            if (next <= generation.load(std::memory_order_relaxed)) return false;
            for (auto const& e : entries) {
                if (e.generation < next) retire.push_back(e);
                else if (e.generation == next) adopt.push_back(e);
            }
        }

        struct QuiesceState {
            static auto post_worker(Server* dst, functional::move_only_function<void() noexcept> fn) noexcept -> bool {
                if (!dst) return false;
                std::unique_lock lk(dst->handoff_mutex);
                if (dst->handoff_closed.load(std::memory_order_acquire)) return false;
                HandoffPendingGuard guard(dst->pending_handoffs);
                try {
                    capy::post_work(dst->context.get_executor(),
                        [f = std::move(fn), g = std::move(guard)]() mutable noexcept {
                            (void)g;
                            f();
                        });
                    return true;
                } catch (...) { return false; }
            }
            std::mutex m; std::condition_variable cv;
            std::size_t pending = 0; bool all_ok = true; bool canceled = false; bool rollback_dispatched = false;
            std::vector<std::pair<Server*, AdoptedNativeSocket>> released;
            auto finish_one(Server* srv, bool ok, Server::NativeSocketHandle fd, bool dec) noexcept -> void {
                AdoptedNativeSocket owned(fd);
                bool rearm_late = false;
                {
                    std::lock_guard lk(m);
                    if (!ok) all_ok = false;
                    if (rollback_dispatched) {
                        rearm_late = true;
                    } else if (owned.valid()) {
                        try { released.emplace_back(srv, std::move(owned)); } catch (...) { all_ok = false; }
                    }
                    if (dec && pending && --pending == 0) cv.notify_one();
                }
                if (rearm_late && srv) {
                    auto& f = handoff_test_fault();
                    f.late_rearm_observed.store(true, std::memory_order_release);
                    try {
                        auto shared_fd = std::make_shared<AdoptedNativeSocket>(std::move(owned));
                        (void)post_worker(srv, [srv, shared_fd]() noexcept {
                            srv->rearm_after_failed_publish(shared_fd->release());
                        });
                    } catch (...) {}
                    { std::lock_guard flk(f.mu); f.late_finish_done = true; }
                    f.cv.notify_all();
                }
            }
        };
        auto qstate = std::make_shared<QuiesceState>();
        qstate->released.reserve(retire.size());
        auto const test_mode = handoff_test_fault().mode.load(std::memory_order_acquire);
        auto const test_to = handoff_test_fault().timeout_ms.load(std::memory_order_acquire);
        auto const quiesce_wait = test_to ? std::chrono::milliseconds(test_to) : 500ms;

        std::vector<Entry> retire_threaded;
        for (auto const& e : retire) {
            if (e.threaded) { retire_threaded.push_back(e); continue; }
            auto local_done = std::make_shared<bool>(false);
            e.server->begin_quiesce_for_publish([qstate, local_done, srv = e.server](bool ok, Server::NativeSocketHandle fd) noexcept {
                qstate->finish_one(srv, ok, fd, false);
                *local_done = true;
            });
            if (platform::socket_requires_cancel_before_release() || test_mode == 1 || test_mode == 2) {
                auto const deadline = Clock::now() + quiesce_wait;
                while ((!*local_done || e.server->accept_task_active) && Clock::now() < deadline) {
                    e.server->context.restart();
                    if (!e.server->context.poll_one()) {
                        auto const now = Clock::now(); if (now >= deadline) break;
                        e.server->context.restart(); (void)e.server->context.run_one_until(std::min(now + 10ms, deadline));
                    }
                }
                if (!*local_done || e.server->accept_task_active) {
                    if (!*local_done) {
                        e.server->retire_done = nullptr;
                        e.server->retire_for_publish = false;
                    }
                    std::lock_guard lk(qstate->m); qstate->all_ok = false;
                }
            }
        }
        if (!retire_threaded.empty()) {
            { std::lock_guard lk(qstate->m); qstate->pending = retire_threaded.size(); }
            for (auto const& e : retire_threaded) {
                if (!QuiesceState::post_worker(e.server, [srv = e.server, qstate]() noexcept {
                        {
                            std::lock_guard lk(qstate->m);
                            if (qstate->canceled) {
                                if (qstate->pending && --qstate->pending == 0) qstate->cv.notify_one();
                                return;
                            }
                        }
                        srv->begin_quiesce_for_publish([srv, qstate](bool ok, Server::NativeSocketHandle fd) noexcept {
                            qstate->finish_one(srv, ok, fd, true);
                        });
                    })) {
                    qstate->finish_one(e.server, true, Server::kInvalidSocket, true);
                }
            }
            std::unique_lock lk(qstate->m);
            if (!qstate->cv.wait_for(lk, quiesce_wait, [&] { return qstate->pending == 0; })) {
                qstate->canceled = true; qstate->all_ok = false;
            }
        }

        bool phase_ok = false;
        { std::lock_guard lk(qstate->m); phase_ok = qstate->all_ok; }

        // Adopt replacement listeners BEFORE committing generation so any Windows IOCP
        // assign() failure leaves the prior generation intact and rejects publish().
        std::vector<Entry> adopted;
        if (phase_ok) {
            for (auto const& e : adopt) {
                bool ok = false;
                if (!e.threaded) {
                    ok = e.server->adopt_staged_listener();
                } else {
                    struct AdoptSync { std::mutex m; std::condition_variable cv; bool done = false, ok = false; };
                    auto st = std::make_shared<AdoptSync>();
                    if (QuiesceState::post_worker(e.server, [srv = e.server, st]() noexcept {
                            bool const res = srv->adopt_staged_listener();
                            std::lock_guard lk(st->m); st->ok = res; st->done = true; st->cv.notify_one();
                        })) {
                        std::unique_lock lk(st->m);
                        ok = st->cv.wait_for(lk, 500ms, [&] { return st->done; }) && st->ok;
                    }
                }
                if (!ok) { phase_ok = false; break; }
                adopted.push_back(e);
            }
        }

        if (phase_ok) {
            std::lock_guard lock(mutex);
            if (next > generation.load(std::memory_order_relaxed)) {
                prepare();
                std::erase_if(entries, [next](Entry const& e) { return e.generation < next; });
                generation.store(next, std::memory_order_release);
                return true;
            }
        }

        // Rollback: release any adopted replacement listeners and re-arm retired acceptors.
        // Retired entries remained attached in `entries` during quiescence until commit.
        for (auto const& e : adopted) {
            if (!e.threaded) { e.server->revert_adopted_listener(); continue; }
            struct Sync { std::mutex m; std::condition_variable cv; bool done = false; };
            auto st = std::make_shared<Sync>();
            if (QuiesceState::post_worker(e.server, [srv = e.server, st]() noexcept {
                    srv->revert_adopted_listener();
                    std::lock_guard lk(st->m); st->done = true; st->cv.notify_one();
                })) {
                std::unique_lock lk(st->m);
                st->cv.wait_for(lk, 500ms, [&] { return st->done; });
            }
        }
        std::vector<std::pair<Server*, AdoptedNativeSocket>> to_restore;
        {
            std::lock_guard lk(qstate->m);
            qstate->canceled = true;
            qstate->rollback_dispatched = true;
            to_restore.swap(qstate->released);
        }
        if (handoff_test_fault().mode.load(std::memory_order_acquire) == 2) {
            handoff_test_fault().mode.store(0, std::memory_order_release);
            for (auto const& e : retire) {
                if (!e.threaded) continue;
                (void)QuiesceState::post_worker(e.server, [srv = e.server]() noexcept {
                    if (srv->listener && srv->listener->is_open()) srv->listener->cancel();
                });
            }
            auto& f = handoff_test_fault();
            std::unique_lock flk(f.mu);
            f.cv.wait_for(flk, 500ms, [&] { return f.late_finish_done; });
        }
        for (auto const& e : retire) {
            AdoptedNativeSocket fd;
            for (auto& [srv, sock] : to_restore) {
                if (srv == e.server && sock.valid()) { fd = std::move(sock); break; }
            }
            if (!e.threaded) { e.server->rearm_after_failed_publish(fd.release()); continue; }
            struct Sync { std::mutex m; std::condition_variable cv; bool done = false; };
            auto st = std::make_shared<Sync>();
            auto shared_fd = std::make_shared<AdoptedNativeSocket>(std::move(fd));
            if (QuiesceState::post_worker(e.server, [srv = e.server, shared_fd, st]() noexcept {
                    srv->rearm_after_failed_publish(shared_fd->release());
                    std::lock_guard lk(st->m); st->done = true; st->cv.notify_one();
                })) {
                std::unique_lock lk(st->m);
                st->cv.wait_for(lk, 500ms, [&] { return st->done; });
            }
        }
        return false;
    }

    auto Server::use_single_acceptor_handoff(unsigned count) const noexcept -> bool {
        return count > 1 && (platform::socket_requires_cancel_before_release() || force_single_acceptor_handoff);
    }

    auto Server::worker_session_counts_for_test() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> counts;
        counts.reserve(workers.size());
        for (auto const& w : workers) counts.push_back(w->dispatched_sessions.load(std::memory_order_relaxed));
        return counts;
    }

    auto Server::start_handoff_worker(io::endpoint bound_ep, Inbound inbound,
        std::shared_ptr<TcpAdmission> gate, std::uint64_t generation) -> std::expected<void, std::error_code> {
        if (running || (listener && listener->is_open()) || !sessions.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
        if (auto active = activate_context(); !active) return std::unexpected(active.error());
        admission = std::move(gate);
        listener_generation = generation;
        if (admission) admission->attach(listener_generation, this, true);
        inbound_type = inbound;
        bound_listener = bound_ep;
        running = true;
        accepting = false;
        sessions.reserve(64);
        return {};
    }

    auto Server::accept_handed_off(NativeSocketHandle& fd, SessionQuota::Lease&& lease) -> void {
        if (!running || shedding_memory() || handoff_closed.load(std::memory_order_acquire) ||
            drain_requested.load(std::memory_order_acquire) ||
            (admission && admission->generation.load(std::memory_order_acquire) != listener_generation))
            return;
        io::tcp_socket sock(context);
        if (auto err = sock.assign(fd); err) return;
        fd = kInvalidSocket;
        dispatch_accepted(std::move(sock), std::move(lease));
    }

    auto Server::route_accepted(io::tcp_socket&& accepted) -> void {
        if (shedding_memory()) return;
        if (handoff_targets.size() <= 1) {
            dispatch_accepted(std::move(accepted));
            return;
        }
        auto const idx = handoff_rr++ % handoff_targets.size();
        if (idx == 0) {
            dispatch_accepted(std::move(accepted));
            return;
        }
        auto* target = handoff_targets[idx];
        if (!target || target->shedding_memory() ||
            target->handoff_closed.load(std::memory_order_acquire) ||
            target->drain_requested.load(std::memory_order_acquire))
            return;
        auto lease = quota.try_acquire();
        if (!lease) return;
        if (!dissociate_native_socket(accepted.native_handle())) {
            dispatch_accepted(std::move(accepted), std::move(lease));
            return;
        }
        auto [rel_err, raw_fd] = accepted.release();
        if (rel_err || !is_valid_native_socket(raw_fd)) return;
        AdoptedNativeSocket owned(raw_fd);
        std::unique_lock lk(target->handoff_mutex);
        if (target->handoff_closed.load(std::memory_order_acquire) ||
            target->drain_requested.load(std::memory_order_acquire))
            return;
        HandoffPendingGuard guard(target->pending_handoffs);
        try {
            capy::post_work(target->context.get_executor(),
                [dst = target, sock = std::move(owned), l = std::move(*lease), g = std::move(guard)]() mutable noexcept {
                    (void)g;
                    try {
                        if (dst) dst->accept_handed_off(sock.handle_ref(), std::move(l));
                    } catch (...) {
                    }
                });
        } catch (...) {
        }
    }
}
