module relay.tuic_host;
import std;
import relay;
import relay.principal_limits;
import relay.stream_relay;
import tuic.wire;
import tuic.application;
import tuic.transport_options;
import tuic.stream;
import tuic.server;
import tls.ech_server;
import tls.server_credential;
import quic.cid_registry;
import platform.socket_fast_io;
import platform.socket_options;
import platform.udp_batch;
import platform.worker_affinity;
import socks5;
import capy;
import corosio;

namespace relay {
    using namespace tuic_detail;

    TuicHost::Worker::Worker(Server& parent, std::size_t idx, std::size_t count, tls::ServerCredential const* cred,
           std::shared_ptr<tls::AtomicServerCredential> atomic_cred,
           std::vector<tuic::UserCredential> const& users, tuic::ClientTransportOptions opts,
           std::shared_ptr<tls::EchServerKeys const> ech_keys
#ifdef NEXUS_QUIC_RESUMPTION
           , std::shared_ptr<TuicHooks::Listener::TicketStore> shared_tickets
#endif
           )
        : hooks{routing, nullptr, nullptr, users},
          listener(routing.executor_context(), cred, std::move(atomic_cred), users, opts, hooks, std::move(ech_keys)
#ifdef NEXUS_QUIC_RESUMPTION
                   , std::move(shared_tickets)
#endif
                   ) {
        routing.inherit_routing(parent, idx, count);
        wake->attach(routing.executor_context());
        hooks.listener = &listener; hooks.wake_ev = &wake->event(); listener.set_wake(&wake->event());
        routing.set_traffic_close_wake(this, [](void* ctx) noexcept { static_cast<Worker*>(ctx)->post_wake(); });
    }

    auto TuicHost::Worker::post_wake() noexcept -> void { (void)wake->notify(); }

    auto TuicHost::Worker::try_queue_probe(std::shared_ptr<OutboundProbe> const& probe) -> bool {
        return wake->with_lock_and_notify([&] {
            if (exited.load(std::memory_order_acquire) || !routing.queue_outbound_probe(probe)) return false;
            probe_pending.store(true, std::memory_order_release);
            return true;
        });
    }

    auto TuicHost::Worker::close_wake() noexcept -> void { wake->close(); }

    auto TuicHost::Worker::begin_stop() noexcept -> void {
        hooks.stopping = true; hooks.close_all_udp(); hooks.clear_pending(); stop_tasks.request_stop(); listener.stop();
    }

    TuicHost::Worker::~Worker() {
        routing.set_traffic_close_wake(nullptr, nullptr);
        close_wake(); begin_stop(); listener.set_wake(nullptr); hooks.wake_ev = nullptr; routing.stop(); listener.maintain();
    }

    auto TuicHost::handle_stream(Worker& w, quic::SessionHandle h, tuic::StreamHandle s, tuic::TargetAddress target) -> capy::task<> {
        struct Done { Worker& w; quic::SessionHandle h; ~Done() noexcept { w.hooks.finish_task(h); w.wake->event().set(); w.listener.notify(); } } done{w, h};
        auto* app = w.listener.app(h); if (!app || app->stopping()) co_return;
        tuic::TcpStream<typename TuicHooks::Listener::App, TuicHooks::Listener> ch(*app, w.listener, s);
        auto lease = w.routing.acquire_session(); if (!lease) co_return;
        Session session(w.routing.executor_context()); w.routing.attach_session(session, std::move(*lease));
        if (auto peer = w.listener.initial_peer(h)) session.datagram_source = udp_peer(*peer);
        std::stop_callback stop_on_host(w.stop_tasks.get_token(), [&]() noexcept { session.close(); });
        std::stop_callback stop_on_sess(w.hooks.session_stops[h.slot].get_token(), [&]() noexcept { session.close(); });
        if (auto user = app->auth_user(); user && *user < w.hooks.users.size() &&
            !session.admit_principal(w.hooks.users[*user].name, PrincipalResource::stream)) { session.close(); co_return; }
        auto req = to_socks5_request(target);
        if (req.status != socks5::Status::accepted) { session.close(); co_return; }
        session.begin_traffic(TrafficProtocol::tuic, req.port);
        auto const& policy = session.route_snapshot ? session.route_snapshot->matcher : w.routing.routing_policy();
        if (auto code = co_await dial_destination(session, w.routing.executor_context(), policy, req, session.handshake_deadline);
            code || session.closed) { session.close(); co_return; }
        std::stop_callback cancel_channel(session.stop.get_token(), [&]() noexcept { ch.cancel(); });
        session.relaying = true; session.touched = Clock::now();
        (void)co_await capy::when_all(stream_relay::direction(session, stream_relay::upload(session, ch)),
                                      stream_relay::direction(session, stream_relay::download(session, ch)));
        session.close();
    }

    auto TuicHost::forward_downlink(Worker& w, TuicHooks::UdpEntry& entry, net::UdpEndpoint const& peer,
        std::span<std::uint8_t const> payload, Clock::time_point now) noexcept -> bool {
        try {
            if (!entry.sources.accepts(peer)) return false;
            auto* app = w.listener.app(entry.session); if (!app || app->stopping()) return false;
            auto credit = entry.reserve(false, payload.size(), now); if (!credit) return false;
            tuic::TargetAddress src{peer.family == 4 ? tuic::AddressType::ipv4 : tuic::AddressType::ipv6, {}, peer.address, peer.port};
            if (entry.over_stream) credit->submit();
            if (app->send_udp(entry.assoc_id, src, payload, entry.over_stream)) {
                credit->complete(payload.size()); entry.touched = now; entry.traffic.count(false, payload.size(), false);
                return true;
            }
        } catch (...) {}
        return false;
    }

    auto TuicHost::udp_writer(Worker& w, std::shared_ptr<TuicHooks::UdpEntry> entry) -> capy::task<> {
        struct Done {
            Worker& w; std::shared_ptr<TuicHooks::UdpEntry> entry;
            ~Done() noexcept {
                if (auto it = w.hooks.udp_sockets.find(entry->key());
                    it != w.hooks.udp_sockets.end() && it->second == entry && !entry->closed) w.hooks.udp_sockets.erase(it);
                entry->close(); w.hooks.finish_task(entry->session); w.wake->event().set(); w.listener.notify();
            }
        } done{w, entry};
        while (!entry->closed && !w.hooks.stopping) {
            if (entry->tx_queue.empty()) {
                entry->tx_wake.clear();
                if (entry->tx_queue.empty() && !entry->closed && !w.hooks.stopping) (void)co_await entry->tx_wake.wait();
                continue;
            }
            auto item = std::move(entry->tx_queue.front()); entry->tx_queue.pop_front();
            auto* sock = entry->sockets[item.fam] ? &*entry->sockets[item.fam] : nullptr;
            if (!sock || entry->closed || w.hooks.stopping) continue;
            auto const now = Clock::now();
            auto drop_uninitialized = [&]() noexcept {
                if (entry->sent_any || !entry->tx_queue.empty()) return false;
                if (auto it = w.hooks.udp_sockets.find(entry->key()); it != w.hooks.udp_sockets.end() && it->second == entry)
                    w.hooks.udp_sockets.erase(it);
                entry->close();
                return true;
            };
            auto credit = entry->reserve(true, item.payload.size(), now);
            if (!credit) { if (drop_uninitialized()) break; continue; }
            auto auth = entry->sources.begin(item.dst);
            if (!auth) { if (drop_uninitialized()) break; continue; }
            auto [ec, sent] = co_await sock->send_to(
                capy::const_buffer(item.payload.data(), item.payload.size()),
                udp_to_corosio(item.dst));
            bool const ok = !ec && sent == item.payload.size();
            (void)entry->sources.finish(*auth, ok);
            if (ok) {
                entry->sent_any = true;
                credit->complete(item.payload.size()); entry->touched = Clock::now();
                entry->over_stream = item.over_stream; entry->traffic.count(true, item.payload.size(), false);
            }
            entry->auth_wake.set();
            if (!ok && drop_uninitialized()) break;
        }
    }

    auto TuicHost::udp_reader(Worker& w, std::shared_ptr<TuicHooks::UdpEntry> entry, std::size_t fam) -> capy::task<> {
        struct Done {
            Worker& w; std::shared_ptr<TuicHooks::UdpEntry> entry;
            ~Done() noexcept {
                if (auto it = w.hooks.udp_sockets.find(entry->key());
                    it != w.hooks.udp_sockets.end() && it->second == entry && !entry->closed) w.hooks.udp_sockets.erase(it);
                entry->close(); w.hooks.finish_task(entry->session); w.wake->event().set(); w.listener.notify();
            }
        } done{w, entry};
        auto& sock = *entry->sockets[fam];
        if (platform::has_nonblock_udp_sendto()) {
            auto drain = [&]() -> bool {
                if (!w.udp_rx_slab) { w.udp_rx_slab.reset(new (std::nothrow) std::uint8_t[kTuicUdpBatch * 65535]); if (!w.udp_rx_slab) return false; }
                std::array<platform::UdpRecvSlot, kTuicUdpBatch> slots{};
                for (std::size_t i = 0; i < kTuicUdpBatch; ++i) { slots[i].data = w.udp_rx_slab.get() + i * 65535; slots[i].capacity = 65535; }
                bool sent_any = false;
                for (int round = 0; round < 4 && !entry->closed && !w.hooks.stopping; ++round) {
                    int const fd = static_cast<int>(sock.native_handle()); if (fd < 0) return false;
                    auto got = platform::recv_udp_batch(fd, slots);
                    if (!got) {
                        auto const e = got.error();
                        if (e == std::errc::connection_refused || e == std::errc::connection_reset || e == std::errc::network_reset || e == std::errc::message_size) continue;
                        return false;
                    }
                    if (*got == 0) break;
                    auto const now = Clock::now(); auto* app = w.listener.app(entry->session); if (!app || app->stopping()) return false;
                    for (std::size_t i = 0; i < *got && !entry->closed && !w.hooks.stopping; ++i) {
                        if (slots[i].truncated) continue;
                        if (auto peer = platform::decode_sockaddr_peer(&slots[i].peer, static_cast<std::size_t>(slots[i].peer_len));
                            peer && forward_downlink(w, *entry, from_socket_peer(*peer), {slots[i].data, slots[i].received}, now)) sent_any = true;
                    }
                    if (*got < kTuicUdpBatch) break;
                }
                if (sent_any) w.listener.notify();
                return true;
            };
            while (!entry->closed && !w.hooks.stopping) {
                if (!drain() || entry->closed || w.hooks.stopping) break;
                auto [ec] = co_await sock.wait(corosio::wait_type::read);
                if (entry->closed || w.hooks.stopping) break;
                if (ec && ec != std::errc::connection_refused && ec != std::errc::connection_reset) break;
            }
        } else {
            std::unique_ptr<std::uint8_t[]> buf(new (std::nothrow) std::uint8_t[65535]); if (!buf) co_return;
            while (!entry->closed && !w.hooks.stopping) {
                corosio::endpoint src_ep; auto [ec, n] = co_await sock.recv_from(capy::mutable_buffer(buf.get(), 65535), src_ep);
                if (entry->closed || w.hooks.stopping) break;
                if (ec) { if (ec == std::errc::connection_refused || ec == std::errc::connection_reset || ec == std::errc::message_size) continue; break; }
                auto const peer = udp_peer(src_ep);
                while (!entry->closed && !w.hooks.stopping && entry->sources.classify(peer) == net::UdpReplyAuthorization::pending) {
                    entry->auth_wake.clear();
                    if (entry->sources.classify(peer) != net::UdpReplyAuthorization::pending) break;
                    (void)co_await entry->auth_wake.wait();
                }
                if (entry->closed || w.hooks.stopping) break;
                if (forward_downlink(w, *entry, peer, {buf.get(), n}, Clock::now())) w.listener.notify();
            }
        }
    }

    auto TuicHost::launch_pending(Worker& w) noexcept -> void {
        auto ex = w.routing.executor_context().get_executor();
        while (!w.hooks.pending_streams.empty()) {
            auto st = std::move(w.hooks.pending_streams.front()); w.hooks.pending_streams.pop_front();
            auto* app = w.listener.app(st.session);
            if (!app || app->stopping() || w.hooks.stopping) { if (app) app->release_stream(st.stream); w.hooks.finish_task(st.session); continue; }
            try { capy::run_async(ex, [] {}, [](std::exception_ptr) noexcept {})(handle_stream(w, st.session, st.stream, std::move(st.target))); }
            catch (...) { if (auto* a = w.listener.app(st.session)) a->release_stream(st.stream); w.hooks.finish_task(st.session); }
        }
        auto erase_udp_entry = [&](std::shared_ptr<TuicHooks::UdpEntry> const& entry) noexcept {
            if (auto it = w.hooks.udp_sockets.find(entry->key()); it != w.hooks.udp_sockets.end() && it->second == entry)
                w.hooks.udp_sockets.erase(it);
        };
        while (!w.hooks.pending_udp_readers.empty()) {
            auto r = std::move(w.hooks.pending_udp_readers.front()); w.hooks.pending_udp_readers.pop_front();
            auto entry = std::move(r.entry);
            if (!entry || entry->closed || w.hooks.stopping || !entry->sockets[r.fam]) {
                if (entry) { erase_udp_entry(entry); entry->close(); w.hooks.finish_task(entry->session); }
                continue;
            }
            try { capy::run_async(ex, [] {}, [](std::exception_ptr) noexcept {})(udp_reader(w, entry, r.fam)); }
            catch (...) { erase_udp_entry(entry); entry->close(); w.hooks.finish_task(entry->session); }
        }
        while (!w.hooks.pending_udp_writers.empty()) {
            auto entry = std::move(w.hooks.pending_udp_writers.front()); w.hooks.pending_udp_writers.pop_front();
            if (!entry || entry->closed || w.hooks.stopping) {
                if (entry) { erase_udp_entry(entry); entry->close(); w.hooks.finish_task(entry->session); }
                continue;
            }
            try { capy::run_async(ex, [] {}, [](std::exception_ptr) noexcept {})(udp_writer(w, entry)); }
            catch (...) { erase_udp_entry(entry); entry->close(); w.hooks.finish_task(entry->session); }
        }
    }

    auto TuicHost::maintain_worker(Worker& w) -> capy::task<> {
        auto next_housekeeping = Clock::now();
        bool reclaim_pending = false;
        auto last_tasks = next_housekeeping;
        while (!stop_flag_.load(std::memory_order_acquire) && !failed_flag_.load(std::memory_order_acquire) &&
               (!w.listener_launched || !w.listener_done)) {
            w.wake->event().clear();
            if (stop_flag_.load(std::memory_order_acquire) || failed_flag_.load(std::memory_order_acquire) ||
                (w.listener_launched && w.listener_done)) break;
            if (w.probe_pending.exchange(false, std::memory_order_acq_rel)) w.routing.start_pending_probe();
            w.routing.process_traffic_closes();
            launch_pending(w);
            auto const now = Clock::now();
            bool const has_tasks = w.hooks.total_active_tasks > 0 || !w.hooks.udp_sockets.empty();
            bool const active = w.listener.sessions() > 0 || has_tasks;
            if (has_tasks) { reclaim_pending = true; last_tasks = now; }
            if (active && next_housekeeping > now + std::chrono::milliseconds(50))
                next_housekeeping = now + std::chrono::milliseconds(50);
            if (now >= next_housekeeping) {
                w.routing.start_pending_probe(); w.routing.maintain_dns_transports();
                w.routing.process_traffic_closes(); w.hooks.expire_udp(now);
                if (!has_tasks && reclaim_pending && now - last_tasks >= std::chrono::milliseconds(500)) {
                    reclaim_pending = false;
                    platform::reclaim_allocator_memory(true);
                }
                next_housekeeping = now + ((active || reclaim_pending) ? std::chrono::milliseconds(50) : std::chrono::milliseconds(2000));
            }
            w.listener.maintain();
            if (w.listener.failed()) { failed_flag_.store(true, std::memory_order_release); break; }
            if (w.wake->event().is_set() || !w.hooks.pending_empty() || w.probe_pending.load(std::memory_order_acquire)) continue;
            (void)co_await corosio::timeout(w.wake->event().wait(), next_housekeeping);
        }
        w.close_wake();
        w.begin_stop();
        while (!w.listener.driver_drained() || (w.listener_launched && !w.listener_done) || w.hooks.total_active_tasks > 0) {
            w.wake->event().clear(); w.listener.maintain();
            if (w.listener.driver_drained() && (!w.listener_launched || w.listener_done) && w.hooks.total_active_tasks == 0) break;
            (void)co_await corosio::timeout(w.wake->event().wait(), Clock::now() + std::chrono::milliseconds(10));
        }
        w.listener.maintain();
    }

    auto TuicHost::pump_worker(Worker& w) noexcept -> void {
        auto& ctx = w.routing.executor_context(); bool maint_done = false;
        try {
            ctx.restart();
            if (!stop_flag_.load(std::memory_order_acquire)) {
                capy::run_async(ctx.get_executor(),
                    [this, &w](capy::results<> res) noexcept {
                        auto [ec] = res;
                        if ((ec && !stop_flag_.load(std::memory_order_acquire)) || w.listener.failed())
                            failed_flag_.store(true, std::memory_order_release);
                        w.listener_done = true; w.wake->event().set();
                    },
                    [this, &w](std::exception_ptr) noexcept {
                        failed_flag_.store(true, std::memory_order_release);
                        w.listener_done = true; w.wake->event().set();
                    })(w.listener.run());
                w.listener_launched = true;
            }
            capy::run_async(ctx.get_executor(),
                [&maint_done, &ctx]() noexcept { maint_done = true; ctx.stop(); },
                [this, &maint_done, &ctx, &w](std::exception_ptr) noexcept {
                    failed_flag_.store(true, std::memory_order_release);
                    w.begin_stop(); maint_done = true; ctx.stop();
                })(maintain_worker(w));
            if (!maint_done) (void)ctx.run();
        } catch (...) { failed_flag_.store(true, std::memory_order_release); }
        w.close_wake(); w.begin_stop();
        if (!w.listener.driver_drained() || (w.listener_launched && !w.listener_done) || w.hooks.total_active_tasks > 0) {
            try { ctx.restart(); while (!w.listener.driver_drained() || (w.listener_launched && !w.listener_done) || w.hooks.total_active_tasks > 0) { (void)ctx.run_for(std::chrono::milliseconds(10)); w.listener.maintain(); } }
            catch (...) { failed_flag_.store(true, std::memory_order_release); }
        }
        if (w.listener.failed()) failed_flag_.store(true, std::memory_order_release);
        w.listener.set_wake(nullptr); w.hooks.wake_ev = nullptr; w.routing.stop();
        try { w.listener.maintain(); } catch (...) { failed_flag_.store(true, std::memory_order_release); }
        w.exited.store(true, std::memory_order_release);
    }

    TuicHost::TuicHost(Server& routing_source, tls::ServerCredential const& credential, std::vector<tuic::UserCredential> users,
                       tuic::ClientTransportOptions options, std::shared_ptr<tls::EchServerKeys const> ech_keys)
        : parent_(routing_source), credential_(&credential), ech_keys_(std::move(ech_keys)),
          users_(std::move(users)), options_(options) {}
    TuicHost::TuicHost(Server& routing_source, std::shared_ptr<tls::AtomicServerCredential> atomic_credential, std::vector<tuic::UserCredential> users,
                       tuic::ClientTransportOptions options, std::shared_ptr<tls::EchServerKeys const> ech_keys)
        : parent_(routing_source), atomic_credential_(std::move(atomic_credential)), ech_keys_(std::move(ech_keys)),
          users_(std::move(users)), options_(options) {}
    TuicHost::~TuicHost() { stop(); }

    auto TuicHost::start(corosio::endpoint listen_ep, unsigned count) -> std::expected<std::uint16_t, std::string> {
        if (!workers_.empty() || !count) return std::unexpected("invalid TUIC worker start");
        if (count > 256) return std::unexpected("TUIC worker count exceeds 256 CID steering limit");
        auto prepared = parent_.prepare_routing(count, true);
        if (!prepared) return std::unexpected(prepared.error().message());
        stop_flag_.store(false, std::memory_order_release); failed_flag_.store(false, std::memory_order_release);
        std::uint16_t bound = listen_ep.port();
        try {
#ifdef NEXUS_QUIC_RESUMPTION
            shared_tickets_ = std::make_shared<TuicHooks::Listener::TicketStore>();
#endif
            for (unsigned i = 0; i < count; ++i) {
                auto w = std::make_unique<Worker>(parent_, i, count, credential_, atomic_credential_, users_, options_, ech_keys_
#ifdef NEXUS_QUIC_RESUMPTION
                    , shared_tickets_
#endif
                );
                auto activated = w->routing.activate_context();
                if (!activated) { w.reset(); stop(); return std::unexpected(activated.error().message()); }
                auto res = w->listener.prepare(corosio::endpoint(listen_ep, bound), count > 1, i, count);
                if (!res) {
                    auto msg = (count > 1 && res.error() == std::errc::operation_not_supported)
                        ? std::string("TUIC multi-worker requires Linux SO_ATTACH_REUSEPORT_CBPF connection ID steering")
                        : res.error().message();
                    w.reset(); stop(); return std::unexpected(std::move(msg));
                }
                bound = res->port(); workers_.push_back(std::move(w));
            }
            for (auto& w : workers_) w->listener.start();
            for (std::size_t i = 0; i < workers_.size(); ++i) {
                threads_.emplace_back([this, ptr = workers_[i].get(), i, n = workers_.size()] {
                    platform::apply_worker_affinity(i, n);
                    pump_worker(*ptr);
                });
            }
        } catch (std::exception const& e) { stop(); return std::unexpected(e.what()); }
        catch (...) { stop(); return std::unexpected("TUIC worker startup failed"); }
        return bound;
    }

    auto TuicHost::healthy() const noexcept -> bool { return !failed_flag_.load(std::memory_order_acquire); }
    auto TuicHost::queue_outbound_probe(std::shared_ptr<OutboundProbe> probe) -> bool {
        std::lock_guard lock(probe_mu_);
        if (workers_.empty() || stop_flag_.load(std::memory_order_acquire) ||
            failed_flag_.load(std::memory_order_acquire)) return false;
        for (auto& wp : workers_) {
            if (wp->try_queue_probe(probe)) return true;
        }
        return false;
    }
    auto TuicHost::stop() noexcept -> void {
        stop_flag_.store(true, std::memory_order_release);
        {
            std::lock_guard lock(probe_mu_);
            for (auto& w : workers_) w->post_wake();
        }
        for (auto& t : threads_) if (t.joinable()) t.join();
        for (std::size_t i = threads_.size(); i < workers_.size(); ++i) pump_worker(*workers_[i]);
        {
            std::lock_guard lock(probe_mu_);
            threads_.clear(); workers_.clear();
#ifdef NEXUS_QUIC_RESUMPTION
            shared_tickets_.reset();
#endif
        }
        parent_.stop();
    }
}
