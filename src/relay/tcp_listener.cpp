module relay;
import std;
import config.listen_types;
import relay.session_quota;
import relay.plugin;
import capy;
import functional;
import relay.dns_backend;
import relay.dns_state;
import relay.listener_options;
import platform.socket_options;
import platform.worker_affinity;
import corosio;
import :tcp_listener_helpers;

namespace relay {
    using namespace tcp_listener_detail;
    using namespace std::chrono_literals;

    auto Server::RetainedListener::close() noexcept -> void { close_native_socket(std::exchange(fd, kInvalidSocket)); }

    auto Server::set_listen_options(config::ListenOptions options) -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing listen options");
        if (!options.valid()) return std::unexpected("invalid listen options");
        listen_options = std::move(options);
        return {};
    }

    auto Server::ensure_detour_handle() -> std::shared_ptr<DetourHandle> {
        if (!self_detour) {
            self_detour = std::make_shared<DetourHandle>();
            std::lock_guard lk(self_detour->mu);
            self_detour->server = this; self_detour->io = &context;
            self_detour->ep = bound_listener; self_detour->active = running && !drain_requested.load(std::memory_order_acquire);
        }
        return self_detour;
    }
    auto Server::publish_detour(bool active) noexcept -> void {
        if (!self_detour) return;
        std::lock_guard lk(self_detour->mu);
        self_detour->active = active; self_detour->ep = active ? bound_listener : io::endpoint{};
        self_detour->server = active ? this : nullptr; if (active) self_detour->io = &context;
    }
    auto Server::set_detour_target(Server* target) noexcept -> void {
        if (target && target != this) {
            // Walk detour chain to prevent multi-hop cycles.
            Server const* cur = target;
            for (std::size_t hops = 0; cur && hops < 64; ++hops) {
                if (cur == this) { detour_target.reset(); detour_enabled = false; return; }
                auto h = cur->detour_target.lock();
                if (!h) { cur = nullptr; break; }
                std::lock_guard lk(h->mu);
                cur = h->server;
            }
            if (cur) { detour_target.reset(); detour_enabled = false; return; }
            try { detour_target = target->ensure_detour_handle(); detour_enabled = true; }
            catch (...) { detour_target.reset(); detour_enabled = false; }
        } else { detour_target.reset(); detour_enabled = false; }
    }
    auto Server::dispatch_accepted(io::tcp_socket&& accepted, std::optional<SessionQuota::Lease> pre_lease) -> void {
        if (shedding_memory()) return;
        if (detour_enabled) {
            if (auto handle = detour_target.lock()) {
                std::unique_lock lk(handle->mu);
                if (!handle->active || !handle->server) return;
                if (handle->io == &context) {
                    auto* srv = handle->server; lk.unlock();
                    pre_lease.reset();
                    srv->dispatch_accepted(std::move(accepted));
                    return;
                }
                auto ep = handle->ep; lk.unlock();
                if (!ep.port()) return;
                auto lease = pre_lease ? std::move(pre_lease) : quota.try_acquire();
                if (!lease) return;
                auto session = std::make_unique<Session>(context); session->client = std::move(accepted);
                attach_session(*session, std::move(*lease));
                auto run = [](std::unique_ptr<Session> s, io::endpoint t) -> capy::task<> {
                    s->relaying = true;
                    co_await relay_detour_stream(s->client, s->target, t, s->closed, s->touched, [p = s.get()]() noexcept { p->close(); });
                    s->close();
                };
                capy::run_async(context.get_executor(), session->stop.get_token(), [] {}, session_error(*session))(run(std::move(session), ep));
            }
            return;
        }
        auto lease = pre_lease ? std::move(pre_lease) : quota.try_acquire();
        if (!lease) return;
        dispatched_sessions.fetch_add(1, std::memory_order_relaxed);
        tune_accepted_tcp_low_latency(accepted.native_handle());
        if (inbound_type == Inbound::plugin && inbound_plugin && inbound_plugin->local_accept) {
            if (plugin_tasks && !principal_policy())
                accept_plugin_local(*plugin_tasks, std::move(accepted), std::move(*lease));
            return;
        }
        auto session = std::make_unique<Session>(context); session->client = std::move(accepted);
        attach_session(*session, std::move(*lease));
        auto launch = [&]() -> capy::task<> { return serve_session(std::move(session)); };
        bool custom_inbound = false;
#ifdef NEXUS_ENABLE_SNELL
        custom_inbound |= inbound_type == Inbound::snell;
#endif
#ifdef NEXUS_ENABLE_ANYTLS
        custom_inbound |= inbound_type == Inbound::anytls;
#endif
#ifdef NEXUS_ENABLE_SHADOWTLS
        custom_inbound |= inbound_type == Inbound::shadowtls;
#endif
#ifdef NEXUS_ENABLE_TROJAN
        custom_inbound |= inbound_type == Inbound::trojan;
#endif
#ifdef NEXUS_ENABLE_VLESS
        custom_inbound |= inbound_type == Inbound::vless;
#endif
#ifdef NEXUS_ENABLE_SS2022
        custom_inbound |= inbound_type == Inbound::shadowsocks;
#endif
#ifdef NEXUS_ENABLE_NAIVE
        custom_inbound |= inbound_type == Inbound::naive || (inbound_type == Inbound::http && http_modern_tcp_enabled);
#endif
        if (custom_inbound) { capy::run_async(context.get_executor(), [] {}, session_error(*session))(launch()); return; }
        capy::run_async(context.get_executor(), session->stop.get_token(), [] {}, session_error(*session))(launch());
    }

    auto Server::accept_loop() -> capy::task<> {
        if (admission) {
            while (accepting) {
                auto published = admission->generation.load(std::memory_order_acquire);
                if (published > listener_generation) { accepting = false; break; }
                if (published == listener_generation) break;
                auto [delay_error] = co_await io::delay(1ms);
                if (delay_error) {
                    if (accepting) { record_failure({FailureKind::accept, delay_error}); running = false; publish_detour(false); }
                    accepting = false;
                    break;
                }
            }
            if (accepting && !adopt_staged_listener()) {
                record_failure({FailureKind::accept, std::make_error_code(std::errc::invalid_argument)});
                running = false; publish_detour(false); accepting = false;
            }
        }
        while (accepting) {
            if (admission && admission->generation.load(std::memory_order_acquire) != listener_generation) break;
            accept_rearmed = false;
            auto [error, accepted] = co_await listener->accept();
            if (!error && accepting) {
                if (!admission || admission->generation.load(std::memory_order_acquire) == listener_generation) route_accepted(std::move(accepted));
                continue;
            }
            if (std::exchange(accept_rearmed, false) && accepting) continue;
            if (!accepting) break;
            if (transient_accept_error(error)) {
                auto [delay_error] = co_await io::delay(10ms);
                if (delay_error && accepting) record_failure({FailureKind::accept, delay_error});
                if (delay_error || !accepting) break;
                continue;
            }
            if (error) { if (running) record_failure({FailureKind::accept, error}); break; }
        }
        staged_listener.close();
        if (retire_for_publish) { finish_retire_for_publish(); co_return; }
        if (accepting) {
            running = false; publish_detour(false); if (listener) listener->close();
            if (admission) admission->detach(this);
        } else if (!running || drain_requested.load(std::memory_order_acquire) ||
                   (admission && admission->generation.load(std::memory_order_acquire) > listener_generation)) {
            if (admission) admission->detach(this);
        }
        accepting = false;
    }

    auto Server::launch_accept_loop() -> void {
        accepting = true; accept_task_active = true;
        try {
            capy::run_async(this->context.get_executor(), [state=this]() noexcept {
                state->accept_task_active = false;
                if (std::exchange(state->accept_rearmed, false) && state->running && state->accepting &&
                    state->listener && state->listener->is_open() &&
                    (!state->admission || state->admission->generation.load(std::memory_order_acquire) == state->listener_generation)) {
                    try { state->launch_accept_loop(); } catch (...) { state->accepting = false; }
                }
            },
                [state=this](std::exception_ptr) noexcept {
                try { state->record_failure({FailureKind::accept_task,{}}); } catch (...) {}
                state->running=false; state->publish_detour(false); state->accepting=false; state->accept_task_active=false; state->accept_rearmed=false;
                state->close_listener();
                if (state->admission) state->admission->detach(state);
                if (auto cb = std::exchange(state->retire_done, nullptr)) cb(false, kInvalidSocket);
            })(this->accept_loop());
        } catch (...) {
            accepting=false; accept_task_active=false; throw;
        }
    }

    auto Server::enable_transparent_udp() noexcept -> bool {
#ifdef NEXUS_TPROXY_UDP
        if (running) return false;
        transparent_datagrams=true;
        return true;
#else
        return false;
#endif
    }

    auto Server::start_one(io::endpoint endpoint,Inbound inbound,bool reuse,NativeSocketHandle shared_fd,bool threaded)
        -> std::expected<std::uint16_t,std::error_code> {
        if(!listener)return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#ifdef NEXUS_ENABLE_SNELL
        if(inbound==Inbound::snell && !(borrowed_snell_inbound ? *borrowed_snell_inbound : snell_inbound)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#else
        if(inbound==Inbound::snell) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#endif
#ifdef NEXUS_ENABLE_ANYTLS
        if (inbound==Inbound::anytls && !(borrowed_anytls_inbound ? *borrowed_anytls_inbound : anytls_inbound)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#else
        if (inbound==Inbound::anytls) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#endif
#ifdef NEXUS_ENABLE_SHADOWTLS
        if (inbound==Inbound::shadowtls && !(borrowed_shadowtls_inbound ? *borrowed_shadowtls_inbound : shadowtls_inbound)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#else
        if (inbound==Inbound::shadowtls) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#endif
#ifdef NEXUS_ENABLE_TROJAN
        if (inbound==Inbound::trojan && !(borrowed_trojan_inbound ? *borrowed_trojan_inbound : trojan_inbound)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#else
        if (inbound==Inbound::trojan) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#endif
        if (this->running || (this->listener && this->listener->is_open()) || !this->sessions.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
#ifdef NEXUS_ENABLE_VLESS
        if (inbound==Inbound::vless && !(borrowed_vless_inbound ? *borrowed_vless_inbound : vless_inbound)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#else
        if (inbound==Inbound::vless) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#endif
#ifdef NEXUS_ENABLE_SS2022
        if (inbound==Inbound::shadowsocks && !(borrowed_shadowsocks_inbound ? *borrowed_shadowsocks_inbound : shadowsocks_inbound)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#else
        if (inbound==Inbound::shadowsocks) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#endif
#ifdef NEXUS_ENABLE_NAIVE
        if (inbound==Inbound::naive && naive_tcp_enabled && !(borrowed_naive_inbound ? *borrowed_naive_inbound : naive_inbound)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (inbound==Inbound::http && http_modern_tcp_enabled && !(borrowed_http_modern_inbound ? *borrowed_http_modern_inbound : http_modern_inbound)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#else
        if (inbound==Inbound::naive) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#endif
        if (inbound==Inbound::plugin && !inbound_plugin) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (inbound==Inbound::fixed_tcp) {
            if (!fixed_tcp_target && fixed_unix_target.empty()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            if (fixed_tcp_target && fixed_tcp_target->port==endpoint.port()) {
                auto const& target=*fixed_tcp_target;
                auto bytes=std::span(target.address).first(target.address_length);
                auto same_address = endpoint.is_v6()
                    ? (target.address_type == 4 && (endpoint.address().is_unspecified()
                        ? (std::ranges::all_of(bytes.first(15), [](auto b) { return b == 0; }) && bytes[15] == 1)
                        : std::ranges::equal(bytes, endpoint.address().to_v6().to_bytes())))
                    : (target.address_type == 1 && (endpoint.address().is_unspecified()
                        ? (bytes[0] == 127)
                        : std::ranges::equal(bytes, endpoint.address().to_v4().to_bytes())));
                if (same_address) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            }
        }
        if (credentials) {
            auto username=std::span(credentials->username).first(credentials->username_size);
            if ((inbound!=Inbound::socks5 && inbound!=Inbound::mixed && inbound!=Inbound::http) ||
                (inbound!=Inbound::socks5 && std::ranges::find(username,':')!=username.end()))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        }
        struct Startup {
            Server& owner; bool done=false;
            ~Startup() {
                if (done) return;
                owner.staged_listener.close();
                if (owner.admission) owner.admission->detach(&owner);
                if (owner.shared_context) { owner.stop(); return; }
                owner.running=false; owner.publish_detour(false);
#ifdef NEXUS_TPROXY_UDP
                owner.stop_transparent_udp();
#endif
                owner.stop_outbound_contexts();
                try { owner.context.restart(); (void)owner.context.run(); } catch (...) {}
                owner.finish_outbound_contexts();
#ifdef NEXUS_TPROXY_UDP
                owner.transparent_udp.reset();
#endif
            }
        } startup{*this};
        if(auto active=activate_context();!active)return std::unexpected(active.error());
        if (!is_valid_native_socket(shared_fd)) {
            if (auto error=open_and_bind_tcp_listener(*listener,endpoint,listen_options,inbound==Inbound::tproxy,
                    reuse,bool(admission),tun_redirect_dual_stack,redirect_socket_mark)) { listener->close(); return std::unexpected(error); }
            endpoint=listener->local_endpoint();
        }
        if (admission) {
            // Keep fd staged until generation is published so reload cutover and rollback stay atomic.
            RetainedListener socket;
            if (is_valid_native_socket(shared_fd)) {
                auto dup=duplicate_native_socket(shared_fd);
                if (!dup) return std::unexpected(dup.error());
                socket.fd=*dup;
            } else {
                if (!dissociate_native_socket(listener->native_handle()))
                    return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
                auto [error,fd]=listener->release();
                if (error) return std::unexpected(error);
                socket.fd=fd;
                if (auto err=listen_native_socket(fd)) return std::unexpected(err);
            }
            staged_listener=std::move(socket); admission->attach(listener_generation,this,threaded);
        } else if (auto error=listener->listen(platform::default_listen_backlog())) { listener->close(); return std::unexpected(error); }
        this->inbound_type = inbound; bound_listener = endpoint;
        auto const bound_port = bound_listener.port();
#ifdef NEXUS_TPROXY_UDP
        if (inbound==Inbound::tproxy && transparent_datagrams) {
            if (auto error=start_transparent_udp(bound_listener,reuse)) { listener->close(); return std::unexpected(error); }
        }
#endif
        this->running = true; publish_detour(true);
        sessions.reserve(64);
        try {
            launch_accept_loop();
        } catch (...) {
            this->running=false; publish_detour(false); accepting=false; accept_task_active=false; close_listener(); throw;
        }
        startup.done=true;
        return bound_port;
    }

    auto Server::start_tun_redirect(bool ipv4,bool ipv6,bool dns) -> std::expected<std::uint16_t,std::error_code> {
        listener.emplace(context);
        tun_redirect_dual_stack=ipv4 && ipv6;
        redirect_tcp_dns=dns;
        redirect_socket_mark=direct_tcp_options.binding.routing_mark;
        return start(0,Inbound::redirect,1,ipv6,std::array<std::uint8_t,16>{});
    }

    auto Server::start(std::uint16_t port,Inbound inbound,unsigned count,bool ipv6,
        std::optional<std::array<std::uint8_t,16>> address) -> std::expected<std::uint16_t,std::error_code> {
        if (address && !ipv6 && std::ranges::any_of(std::span(*address).subspan(4),[](auto byte){return byte!=0;}))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        return start_listeners(listener_endpoint(port,ipv6,address),inbound,count,nullptr);
    }

    auto Server::stage_tcp(std::shared_ptr<TcpAdmission> gate,std::uint64_t generation,
        std::uint16_t port,Inbound inbound,unsigned count,bool ipv6,
        std::optional<std::array<std::uint8_t,16>> address,Server const* previous)
        -> std::expected<std::uint16_t,std::error_code> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
        if (!gate || generation<=gate->generation.load(std::memory_order_acquire) ||
            (address && !ipv6 && std::ranges::any_of(std::span(*address).subspan(4),[](auto byte){return byte!=0;})))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#ifdef NEXUS_TPROXY_UDP
        if (transparent_datagrams) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#endif
        auto endpoint=listener_endpoint(port,ipv6,address);
        auto const expected_listeners=use_single_acceptor_handoff(count) ? 1u : count;
        if (previous && (previous==this || previous->admission!=gate || !previous->healthy() ||
            previous->bound_listener!=endpoint || previous->listen_options!=listen_options ||
            previous->retained_listeners.size()!=expected_listeners ||
            std::ranges::any_of(previous->retained_listeners,[](auto const& r) { return !r.valid(); }) ||
            ((previous->inbound_type==Inbound::tproxy)!=(inbound==Inbound::tproxy))))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        admission=std::move(gate);
        listener_generation=generation;
        struct Rollback {
            Server& server;
            bool committed=false;
            ~Rollback() {if (!committed) server.stop();}
        } rollback{*this};
        auto staged=start_listeners(endpoint,inbound,count,previous);
        rollback.committed=staged.has_value();
        return staged;
    }

    auto Server::start_listeners(io::endpoint endpoint,Inbound inbound,unsigned count,Server const* previous)
        -> std::expected<std::uint16_t,std::error_code> {
        auto& state=*this;
        if (state.running || (state.listener && state.listener->is_open()) || !state.sessions.empty() || !state.workers.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
#ifdef NEXUS_ENABLE_VLESS
        if (inbound==Inbound::vless && vless_xhttp_inbound && count!=1)
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#endif
        bool xhttp_listener=false;
#ifdef NEXUS_ENABLE_XHTTP_VLESS
        xhttp_listener=inbound==Inbound::vless && vless_xhttp_inbound;
#endif
        bool want_h3_only=false, want_dual_h3=false;
#ifdef NEXUS_ENABLE_NAIVE
        want_h3_only=(inbound==Inbound::naive && naive_h3_enabled && !naive_tcp_enabled) ||
                     (inbound==Inbound::http && http_modern_h3_enabled && !http_modern_tcp_enabled);
        want_dual_h3=(inbound==Inbound::naive && naive_h3_enabled && naive_tcp_enabled) ||
                     (inbound==Inbound::http && http_modern_h3_enabled && http_modern_tcp_enabled);
        if ((want_h3_only || want_dual_h3) && count!=1) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
#endif
        if (!count || (shared_context && count!=1) ||
            (endpoint.address().is_v6() && !xhttp_listener && inbound!=Inbound::socks5 && inbound!=Inbound::mixed && inbound!=Inbound::http && inbound!=Inbound::naive && inbound!=Inbound::plugin && inbound!=Inbound::fixed_tcp && inbound!=Inbound::fixed_udp && inbound!=Inbound::shadowsocks && inbound!=Inbound::trojan && inbound!=Inbound::anytls && inbound!=Inbound::snell && inbound!=Inbound::shadowtls && inbound!=Inbound::redirect && inbound!=Inbound::tproxy))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        drain_requested.store(false,std::memory_order_relaxed); drain_complete.store(false,std::memory_order_relaxed);
        if(auto prepared=prepare_routing(count);!prepared)return std::unexpected(prepared.error());
        if (inbound==Inbound::fixed_udp) {
            if (count!=1) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            return start_fixed_udp(endpoint);
        }
#ifdef NEXUS_ENABLE_XHTTP_VLESS
        if (xhttp_listener && xhttp3_inbound) return start_xhttp3(endpoint);
#endif
#ifdef NEXUS_ENABLE_NAIVE
        if (want_h3_only) { auto h3_port=start_modern_h3(endpoint); if (h3_port) inbound_type=inbound; return h3_port; }
#endif
        auto const single_acceptor=use_single_acceptor_handoff(count);
        auto start_worker=[&](Server& worker, bool reuse, NativeSocketHandle shared_fd, bool threaded) -> std::expected<std::uint16_t,std::error_code> {
            worker.admission=admission; worker.listener_generation=listener_generation;
            auto result=worker.start_one(endpoint,inbound,reuse,shared_fd,threaded);
            if (result && admission) {
                auto dup=duplicate_native_socket(worker.staged_listener.fd);
                if (!dup) return std::unexpected(dup.error());
                RetainedListener retained(*dup);
                retained_listeners.push_back(std::move(retained));
            }
            return result;
        };
        if (count==1) {
            auto shared_fd=(previous && !previous->retained_listeners.empty()) ? previous->retained_listeners[0].fd : kInvalidSocket;
            auto tcp_port=start_worker(*this,false,shared_fd,false);
#ifdef NEXUS_ENABLE_NAIVE
            if (tcp_port && want_dual_h3) {
                if (auto h3_port=start_modern_h3(io::endpoint(endpoint.address(),*tcp_port)); !h3_port) { stop(); return std::unexpected(h3_port.error()); }
            }
#endif
            return tcp_port;
        }
        if (state.shared_pool && state.shared_pool->worker_count() == count)
            return start_pooled_listeners(endpoint, inbound, count, previous, single_acceptor);
        state.stopping=false; state.failed=false; state.handoff_active=false;
        auto bound=endpoint.port();
        try {
            retained_listeners.reserve(single_acceptor ? 1u : count);
            for (unsigned i=0;i<count;++i) {
                auto worker=std::unique_ptr<Server>(new Server(WorkerContext{}));
                worker->session_resources.splice_max_idle_pipes=state.session_resources.worker_splice_limit(count);
                worker->inherit_routing(state,i,count);
                if (single_acceptor && i>0) {
                    if (auto result=worker->start_handoff_worker(endpoint,inbound,admission,listener_generation); !result) {
                        state.workers.clear(); retained_listeners.clear(); return std::unexpected(result.error());
                    }
                    state.workers.push_back(std::move(worker));
                    continue;
                }
                auto shared_fd=(previous && i<previous->retained_listeners.size()) ? previous->retained_listeners[i].fd : kInvalidSocket;
                auto result=start_worker(*worker,!single_acceptor,shared_fd,true);
                if (!result) { state.workers.clear(); retained_listeners.clear(); return std::unexpected(result.error()); }
                bound=*result; endpoint=io::endpoint(endpoint.address(),bound);
                state.workers.push_back(std::move(worker));
            }
            if (single_acceptor) {
                state.workers[0]->handoff_targets.reserve(state.workers.size());
                for (auto const& w : state.workers) state.workers[0]->handoff_targets.push_back(w.get());
                state.handoff_active=true;
            }
            state.bound_listener=endpoint; state.inbound_type=inbound; state.running=true; state.publish_detour(true);
            for (std::size_t i = 0; i < state.workers.size(); ++i) {
                state.threads.emplace_back([&state, ptr = state.workers[i].get(), i, n = state.workers.size()] {
                    platform::apply_worker_affinity(i, n);
                    state.run_worker_thread(ptr);
                });
            }
        } catch (std::system_error const& error) { stop(); return std::unexpected(error.code()); }
        catch (...) { stop(); throw; }
        return bound;
    }
}
