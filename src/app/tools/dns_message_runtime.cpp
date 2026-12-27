module cli.dns_message_runtime;
import std;
import functional;
import logging;
import logging.cli;
import config;
import cli.dns_transports;
import cli.outbounds;
import relay;
import dns.local_config;
import dns.corosio_query;
import dns.corosio_resolver;
import cli.dns_fakeip_backend;
import dns.message_program;
import dns.reverse;
import dns.message_cache;
import dns.message_tcp_listener;
import dns.message_udp_listener;
import dns.tls_query;
import dns.https_query;
import dns.quic_query;
import corosio;
import state.fakeip;
import rulefile;
import state.dns_cache;
import cli.dns_cache_unified;
import cli.dns_live_query;
import cli.vpn_dns_bridge;

namespace cli {
#ifdef NEXUS_ENABLE_FAKEIP
    auto unified_fakeip(config::DnsFakeIp const&, std::optional<dns::FakeIpIpv6Range>, logging::Runtime const* = nullptr)
        -> std::expected<std::shared_ptr<dns::FakeIpShared>, std::string>;
#endif
    namespace {
        std::atomic<std::uintptr_t> g_next_dns_hook_owner{1};

        auto listen_endpoint(config::DnsListen const& listen) -> corosio::endpoint {
            if (listen.ipv6) return {corosio::ipv6_address(listen.address), listen.port};
            corosio::ipv4_address::bytes_type bytes{};
            std::copy_n(listen.address.begin(), bytes.size(), bytes.begin());
            return {corosio::ipv4_address(bytes), listen.port};
        }
    }

    DnsMessageRuntime::Program::Program(config::DnsRouting const& config, dns::MessageRuleSource source)
        : routing(config),
          cache([&] {
              auto cap = config.cache_capacity.value_or(dns::MessageCache::default_capacity);
              auto bytes = config.cache_max_bytes
                  ? (*config.cache_max_bytes == 0 ? std::numeric_limits<std::size_t>::max() : *config.cache_max_bytes)
                  : (cap > std::numeric_limits<std::size_t>::max() / 512u ? std::numeric_limits<std::size_t>::max()
                      : std::max<std::size_t>(cap * 512u, dns::MessageCache::default_byte_capacity));
              return std::make_shared<dns::MessageCache>(std::chrono::seconds(config.optimistic_cache_seconds), cap,
                  std::max<std::size_t>(bytes, static_cast<std::size_t>(config.unified_cache_bytes)));
          }()),
          rules(std::move(source)) {}

    auto DnsMessageRuntime::Program::build_dns_ctx() const -> std::shared_ptr<dns::MessageActiveDnsContext const> {
        auto ctx = collect_active_dns_context(routing, config_generation);
        if (ctx.server_addresses.empty() && ctx.search_domains.empty()) return {};
        auto o = std::make_shared<dns::MessageActiveDnsContext>();
        o->owned_strings = std::move(ctx.owned_strings);
        o->server_addresses = std::move(ctx.server_addresses);
        o->search_domains = std::move(ctx.search_domains);
        return o;
    }

    auto DnsMessageRuntime::Program::refresh_dns_ctx() noexcept -> void {
        try {
            std::lock_guard lk(dns_ctx_mu);
            auto const ep = endpoint_dns_metadata_epoch();
            published_dns_ctx.store(build_dns_ctx(), std::memory_order_release);
            published_dns_epoch.store(ep, std::memory_order_release);
        } catch (...) {}
    }

#ifdef NEXUS_ENABLE_FAKEIP
    auto DnsMessageRuntime::Program::initialize_fakeip(config::DnsFakeIp const& spec, logging::Runtime const* logs) -> std::expected<void, std::string> {
        std::optional<dns::FakeIpIpv6Range> ipv6;
        if (spec.ipv6) ipv6.emplace(spec.ipv6->first, spec.ipv6->second);
        auto owner = unified_fakeip(spec, ipv6, logs);
        if (!owner) return std::unexpected(std::move(owner.error()));
        fakeip = std::move(*owner);
        return {};
    }

    auto DnsMessageRuntime::Program::configure_fakeip(config::DnsFakeIp const& spec, Program const* previous, logging::Runtime const* logs) -> std::expected<void, std::string> {
        if (previous) {
            if (!previous->routing.fakeip) return std::unexpected("adding FakeIP requires restart");
            auto const& active = *previous->routing.fakeip;
            if (active.first != spec.first || active.last != spec.last || active.ipv6 != spec.ipv6 ||
                active.ttl_seconds != spec.ttl_seconds || active.state_directory != spec.state_directory ||
                active.per_mapping != spec.per_mapping)
                return std::unexpected("changing the FakeIP pool or history requires restart");
            fakeip = previous->fakeip;
        } else if (auto initialized = initialize_fakeip(spec, logs); !initialized) return initialized;
        publisher.emplace(*fakeip, spec.first, spec.ttl_seconds, 0, spec.ipv6.has_value());
        upstreams[spec.upstream].fakeip = &*publisher;
        return {};
    }
#endif

    auto DnsMessageRuntime::ActiveServer::drive() noexcept -> void {
        auto& io = executor();
        auto ex = io.get_executor();
        ex.on_work_started();
        std::unique_lock lock(worker_mutex);
        auto next_maintenance = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        auto next_flush = std::chrono::steady_clock::now() + std::chrono::milliseconds(
            program ? program->routing.cache_flush_interval_ms : 60000u);
        while (!stopping) {
            worker_changed.wait(lock, [this] { return stopping || (admitted && !paused); });
            if (stopping) break;
            io.restart();
            polling = true;
            lock.unlock();
            try {
                ScopedVpnDnsExecutorContext exec_scope(&io);
                (void)io.run_one_until(next_maintenance);
                auto now = std::chrono::steady_clock::now();
                if (auto rl = reclaim_requested.exchange(0, std::memory_order_acq_rel)) {
                    dns::reap_idle_tls_queries(io, std::chrono::steady_clock::time_point::max());
                    dns::reap_idle_https_queries(io, std::chrono::steady_clock::time_point::max());
                    if (rl >= 2 && program && program->cache) program->cache->clear_entries();
                }
                drain_live_queries(io);
                if (now >= next_maintenance) { dns_tls_maintenance.poll(io, now); next_maintenance = now + std::chrono::seconds(1); }
                if (now >= next_flush) {
                    save_checkpoint();
                    next_flush = now + std::chrono::milliseconds(program ? program->routing.cache_flush_interval_ms : 60000u);
                }
                healthy.store(tcp->healthy() && (!udp || udp->healthy()), std::memory_order_release);
                if (draining) {
                    if (udp && udp->drained()) udp.reset();
                    drained.store(!udp && tcp->drained(), std::memory_order_release);
                }
            } catch (...) { healthy.store(false, std::memory_order_release); lock.lock(); break; }
            lock.lock(); polling = false; worker_changed.notify_all();
        }
        polling = false; worker_changed.notify_all(); ex.on_work_finished();
    }

    auto DnsMessageRuntime::ActiveServer::synchronize(functional::function_ref<void()> action) -> void {
        std::unique_lock lock(worker_mutex);
        paused = true;
        if (polling) { executor().stop(); worker_changed.wait(lock, [this] { return !polling; }); }
        action();
        paused = false; worker_changed.notify_all();
    }

    auto DnsMessageRuntime::ActiveServer::snapshot() const -> dns::MessageRuleSnapshot {
        auto prog = program;
        auto snap = prog->rules ? prog->rules() : dns::MessageRuleSnapshot{};
        if (!snap.rules) snap.rules = {prog, &prog->routing.rules};
        if (snap.transports) {
            if (!resolver_view || resolver_view->program != prog || resolver_view->transports != snap.transports)
                resolver_view = std::make_shared<ResolverView>(prog, snap.transports);
            snap.resolver = {resolver_view, &resolver_view->state};
        } else {
            resolver_view.reset();
            snap.resolver = {prog, &prog->resolver};
        }
        if (prog->unified_cache) {
            auto view = snap.view.value_or(0); prog->observed_view = view;
            if (!std::exchange(prog->restored, true)) {
                auto restored = prog->unified_cache->restore(*prog->cache, view);
                if (!restored) logs.emit(logging::Level::warn, logging::Domain::dns, 120, {}, "DNS message cache restore failed: {}", restored.error());
            }
        }
        if (snap.rules && policy::dns_context_requirements(*snap.rules).dns_context) {
            ScopedVpnDnsExecutorContext exec_scope(routes ? &routes->executor_context() : (context ? &*context : nullptr));
            auto const ep = endpoint_dns_metadata_epoch();
            if (ep == 0 || ep != prog->published_dns_epoch.load(std::memory_order_acquire))
                prog->refresh_dns_ctx();
            snap.dns_context = prog->published_dns_ctx.load(std::memory_order_acquire);
        }
        return snap;
    }

    auto DnsMessageRuntime::ActiveServer::start() -> std::expected<void, std::string> {
        auto address = listen_endpoint(*program->routing.listen);
        auto source = [this] { return snapshot(); };
        if (program->proxy_routes) {
            if (!routes) return std::unexpected("DNS listener has no routing executor");
            if (auto p = routes->prepare_routing(1); !p) return std::unexpected(p.error().message());
            if (auto a = routes->activate_context(); !a) return std::unexpected(a.error().message());
        } else {
            corosio::emplace_io_context(context, corosio::should_use_uring());
        }
        auto& io = routes ? routes->executor_context() : *context;
        auto timeout = std::chrono::seconds(10);
        std::span<config::DnsRule const> rules; std::span<dns::MessageUpstream const> upstreams;
        tcp = std::make_unique<dns::MessageTcpListener>(io, rules, upstreams, 0, 256, timeout, 128, nullptr, false, nullptr, nullptr, source);
        udp = std::make_unique<dns::MessageUdpListener>(io, rules, upstreams, 0, 256, timeout, nullptr, false, nullptr, nullptr, source);
        if (auto error = tcp->start(address, &admitted)) { stop(); return std::unexpected("DNS TCP listen: " + error.message()); }
        if (auto error = udp->start(address, &admitted)) { stop(); return std::unexpected("DNS UDP listen: " + error.message()); }
        try { worker = std::thread([this] { drive(); }); }
        catch (std::system_error const& error) { stop(); return std::unexpected("DNS executor: " + error.code().message()); }
        register_live_hooks();
        return {};
    }

    auto DnsMessageRuntime::ActiveServer::admit() noexcept -> void {
        std::lock_guard lock(worker_mutex);
        if (!std::exchange(admitted, true)) worker_changed.notify_all();
    }

    auto DnsMessageRuntime::ActiveServer::replace_program(std::shared_ptr<Program> candidate) noexcept -> void {
        synchronize([&] {
            if (program && candidate && program->cache != candidate->cache) {
                if (program->unified_cache) save_checkpoint();
                program->cache->stop_refreshes();
            }
            resolver_view.reset();
            program = std::move(candidate);
        });
    }

    auto DnsMessageRuntime::ActiveServer::save_checkpoint() noexcept -> void {
        if (!program || !program->observed_view) return;
        try {
            auto log_err = [this](std::string const& e) {
                logs.emit(logging::Level::warn, logging::Domain::dns, 121, {}, "DNS message cache checkpoint failed: {}", e);
            };
            if (program->unified_cache) {
                if (auto p = program->unified_cache->prepare_save(*program->cache, *program->observed_view))
                    checkpointer.submit([pr = program, item = std::move(*p), log_err] { if (auto s = pr->unified_cache->commit_save(item); !s) log_err(s.error()); });
            }
        } catch (std::bad_alloc const&) {
            logs.emit(logging::Level::error, logging::Domain::dns, 121, {}, "DNS message cache checkpoint: out of memory");
        }
    }

    auto DnsMessageRuntime::ActiveServer::checkpoint() noexcept -> void {
        synchronize([this] { save_checkpoint(); });
        checkpointer.flush();
#ifdef NEXUS_ENABLE_FAKEIP
        if (program && program->fakeip) program->fakeip->flush_store();
#endif
    }

    auto DnsMessageRuntime::ActiveServer::begin_drain() noexcept -> void {
        if (tcp) synchronize([this] { draining = true; tcp->begin_drain(); if (udp) udp->begin_drain(); });
    }

    auto DnsMessageRuntime::ActiveServer::reclaim_memory(bool hard) noexcept -> void {
        std::uint8_t want = hard ? 2 : 1, cur = reclaim_requested.load(std::memory_order_relaxed);
        while (cur < want && !reclaim_requested.compare_exchange_weak(cur, want, std::memory_order_release)) {}
        std::lock_guard lock(worker_mutex);
        if (polling) executor().stop();
    }

    auto DnsMessageRuntime::ActiveServer::drain_live_queries(corosio::io_context& io) -> void {
        std::deque<PendingLiveQuery> batch;
        { std::lock_guard qlk(live_query_mu); batch.swap(live_queries); }
        for (auto& q : batch) {
            auto snap = snapshot();
            if (!program || !snap.resolver) { q.finish(std::unexpected("dns-unavailable")); continue; }
            std::size_t fb = snap.resolver->fallback; bool forced = false;
            if (!q.server.empty()) {
                auto it = std::ranges::find(program->routing.servers, q.server, &config::DnsServer::name);
                if (it == program->routing.servers.end()) { q.finish(std::unexpected("unknown-server")); continue; }
                fb = static_cast<std::size_t>(it - program->routing.servers.begin()); forced = true;
            }
            auto active_ctx = collect_active_dns_context(program->routing, program->config_generation);
            live_dns_detail::dispatch_runtime_live_query(io, std::move(snap), fb, forced,
                std::move(q.name), q.qtype, q.timeout_ms, std::move(q.finish), std::move(active_ctx));
        }
    }

    auto DnsMessageRuntime::ActiveServer::clear_live_cache(bool network_reset) noexcept -> void {
        auto run_clear = [this, network_reset]() noexcept {
            try {
                if (tcp || udp) {
                    auto& io = executor();
                    if (network_reset) {
                        dns::detail::RoutedQueries::reset(io);
                        dns::reset_tls_queries(io); dns::reset_https_queries(io); dns::reset_quic_queries(io);
                    }
                    else { dns::reap_idle_tls_queries(io, std::chrono::steady_clock::time_point::max()); dns::reap_idle_https_queries(io, std::chrono::steady_clock::time_point::max()); }
                }
                if (program && program->cache) { if (network_reset) program->cache->cancel_and_clear(); else program->cache->clear(); }
                if (program && program->unified_cache)
                    if (auto r = program->unified_cache->refresh_epoch(); !r)
                        logs.emit(logging::Level::warn, logging::Domain::dns, 121, {}, "DNS message cache epoch refresh failed: {}", r.error());
            } catch (...) {}
        };
        if (worker.joinable() && std::this_thread::get_id() != worker.get_id()) synchronize(run_clear); else run_clear();
        if (network_reset) reset_dhcp_dns_caches();
    }
    auto DnsMessageRuntime::ActiveServer::reset_network() noexcept -> void { clear_live_cache(true); }

    auto DnsMessageRuntime::ActiveServer::register_live_hooks() -> void {
        live_hook_gate = std::make_shared<LiveDnsHookGate>();
        LiveDnsHooks h{.owner = this, .gate = live_hook_gate, .clear_cache = [this] { clear_live_cache(); }};
#ifdef NEXUS_ENABLE_FAKEIP
        h.flush_fakeip = [this] { return (program && program->fakeip) ? std::optional(program->fakeip->flush_unpinned()) : std::nullopt; };
#endif
        h.submit_query = [this](std::uint64_t, std::string name, std::uint16_t qtype, std::string server,
            std::uint32_t timeout_ms, LiveDnsCompletion finish) -> bool {
            if (!tcp) return false;
            { std::lock_guard qlk(live_query_mu); live_queries.push_back({std::move(name), qtype, std::move(server), timeout_ms, std::move(finish)}); }
            std::lock_guard wlk(worker_mutex); if (polling) executor().stop(); return true;
        };
        LiveDnsQueryHub::instance().register_hooks(std::move(h));
    }

    auto DnsMessageRuntime::ActiveServer::stop() noexcept -> void {
        LiveDnsQueryHub::instance().unregister_hooks(this);
        if (live_hook_gate) { live_hook_gate->deactivate_and_drain(); live_hook_gate.reset(); }
        if (worker.joinable()) {
            { std::lock_guard lock(worker_mutex); stopping = true; if (polling) executor().stop(); worker_changed.notify_all(); }
            worker.join();
        }
        { std::lock_guard qlk(live_query_mu); live_queries.clear(); }
        if (program && (tcp || udp)) program->cache->stop_refreshes();
        if (tcp) tcp->stop(); if (udp) udp->stop();
        checkpointer.stop();
        if (routes) routes->stop();
        else if (tcp || udp) {
            dns::stop_tls_queries(*context); dns::stop_https_queries(*context); dns::stop_quic_queries(*context);
            context->restart(); (void)context->run();
        }
#ifdef NEXUS_ENABLE_FAKEIP
        if (program && program->fakeip && (tcp || udp)) program->fakeip->flush_store();
#endif
        tcp.reset(); udp.reset(); routes.reset(); context.reset(); resolver_view.reset(); program.reset();
        stopping = false; draining = false; drained.store(false, std::memory_order_relaxed); healthy.store(true, std::memory_order_relaxed);
    }

    DnsMessageRuntime::DnsMessageRuntime(logging::Runtime const& logs)
        : logs_(&logs), hook_owner_(reinterpret_cast<void const*>(g_next_dns_hook_owner.fetch_add(1, std::memory_order_relaxed))) {
        dns::resume_system_local_snapshots();
        relay::set_dns_exchange_failure_hook(hook_owner_, [&logs](std::string_view qname, std::uint16_t qtype, std::size_t server, dns::detail::ResolveError error) {
            logs.emit(logging::Level::warn, logging::Domain::dns, 122, {}, "DNS exchange failed: server=#{} qname={} qtype={} error={}", server, logs.private_text(qname), qtype, dns::describe_resolve_error(error));
        });
    }

    DnsMessageRuntime::~DnsMessageRuntime() { stop(); }

    auto DnsMessageRuntime::shared_outbounds_handle() const noexcept -> relay::SharedOutboundsHandle {
        auto const* r = current_routes();
        return r ? r->shared_outbounds_handle() : relay::SharedOutboundsHandle{};
    }

    auto DnsMessageRuntime::prepare(config::Config const& config, std::span<DnsProtection const> protection,
        dns::MessageRuleSource source, DnsMessageRuntime const* previous, std::shared_ptr<dns::ReverseCache> reverse,
        relay::SharedOutboundsHandle shared_outbounds, std::uint64_t config_generation) -> std::expected<void, std::string> {
        if (!config.dns || !config.dns->listen) return {};
        auto const& routing = *config.dns;
#ifndef NEXUS_ENABLE_FAKEIP
        if (routing.fakeip) return std::unexpected("FakeIP requires the dns-fakeip build feature");
#endif
        if (current_program() || routing.servers.empty() || routing.final >= routing.servers.size() ||
            protection.size() != routing.servers.size()) return std::unexpected("invalid DNS message configuration");
        auto program = std::make_shared<Program>(routing, std::move(source));
        program->proxy_routes = uses_proxy_dns(config.dns);
        program->endpoint_bindings = collect_endpoint_dns_bindings(config);
        program->config_generation = config_generation;
        ensure_vpn_dns_bridge_registered(); ensure_tailscale_dns_metadata_hook();
        program->dns_ctx_sub = subscribe_endpoint_dns_metadata([w = std::weak_ptr<Program>(program)]() noexcept {
            if (auto p = w.lock()) p->published_dns_epoch.store(std::numeric_limits<std::uint64_t>::max(), std::memory_order_release);
        });
        auto const* prev_prog = previous ? previous->current_program().get() : nullptr;
        if (previous && previous->has_listeners() && prev_prog &&
            listen_endpoint(*prev_prog->routing.listen) == listen_endpoint(*routing.listen)) {
            if (program->proxy_routes != prev_prog->proxy_routes)
                return std::unexpected("changing the listener's DNS transport owner requires restart");
            auto equivalent = [](config::DnsServer const& a, config::DnsServer const& b) {
                if (a.upstream && b.upstream && a.upstream->detour_group && b.upstream->detour_group) {
                    auto same_group = a; same_group.upstream->detour_index = b.upstream->detour_index; return same_group == b;
                }
                return a == b;
            };
            auto const* prev_routes = previous->current_routes();
            bool const outbounds_changed = shared_outbounds && prev_routes &&
                prev_routes->shared_outbounds_handle().get() != shared_outbounds.get();
            if (program->proxy_routes && (program->endpoint_bindings != prev_prog->endpoint_bindings ||
                program->config_generation != prev_prog->config_generation || outbounds_changed ||
                !std::ranges::equal(routing.servers, prev_prog->routing.servers, equivalent) ||
                routing.edns != prev_prog->routing.edns || routing.strategy != prev_prog->routing.strategy ||
                routing.disable_cache != prev_prog->routing.disable_cache ||
                routing.optimistic_cache_seconds != prev_prog->routing.optimistic_cache_seconds ||
                routing.cache_capacity != prev_prog->routing.cache_capacity || routing.cache_max_bytes != prev_prog->routing.cache_max_bytes))
                return std::unexpected("changing upstreams of a layered DNS listener requires restart");
        } else if (program->proxy_routes) {
            auto created = relay::Server::create();
            if (!created) return std::unexpected(created.error().message());
            auto outbounds = shared_outbounds
                ? configure_outbounds(**created, config, protection, std::move(shared_outbounds), config_generation)
                : configure_outbounds(**created, config, protection, config_generation);
            if (!outbounds) return std::unexpected("cannot prepare DNS listener outbounds: " + outbounds.error());
            staged_routes_ = std::move(*created);
        }
        program->upstreams.reserve(routing.servers.size());
        for (auto const& entry : routing.servers) {
            dns::MessageUpstream upstream{};
            if (entry.kind != config::DnsServerKind::standard) { upstream.port = 53; upstream.endpoint = listen_endpoint({{127, 0, 0, 1}, false, 53}); }
            else if (!entry.upstream) upstream.local = &program->local;
            else {
                auto const& v = *entry.upstream;
                upstream.tcp = v.tcp; upstream.host = v.host; upstream.port = v.port; upstream.resolver = v.resolver;
                if (v.host.empty()) upstream.endpoint = listen_endpoint({v.address, v.ipv6, v.port});
            }
            upstream.protection = protection[program->upstreams.size()];
            program->upstreams.push_back(std::move(upstream));
        }
#ifdef NEXUS_ENABLE_FAKEIP
        if (routing.fakeip) { if (auto configured = program->configure_fakeip(*routing.fakeip, prev_prog, logs_); !configured) return configured; }
#endif
        if (!routing.unified_cache_root.empty()) {
            try { program->unified_cache.emplace(routing, program->upstreams); }
            catch (std::runtime_error const& error) { return std::unexpected(error.what()); }
        }
        program->reverse_cache = std::move(reverse);
        std::vector<std::string> server_names;
        server_names.reserve(routing.servers.size());
        for (auto const& s : routing.servers) server_names.push_back(s.name);
        dns::ExchangeFailureObserver failure_log = [logs = logs_, names = std::move(server_names)](
            std::string_view qname, std::uint16_t qtype, std::optional<std::size_t> server, dns::detail::ResolveError error) {
            std::string_view sname = (server && *server < names.size()) ? std::string_view(names[*server]) : std::string_view("unknown");
            logs->emit(logging::Level::warn, logging::Domain::dns, 122, {},
                "DNS exchange failed: server={} qname={} qtype={} error={}",
                sname, logs->private_text(qname), qtype, dns::describe_resolve_error(error));
        };
        program->resolver = {program->upstreams, routing.final, program->cache.get(), routing.disable_cache, program->reverse_cache.get(), std::move(failure_log)};
        staged_program_ = std::move(program);
        return {};
    }

#ifdef NEXUS_ENABLE_FAKEIP
    auto DnsMessageRuntime::fakeip() const -> std::shared_ptr<dns::FakeIpShared> { auto const& p = current_program(); return p ? p->fakeip : nullptr; }
#endif

    auto DnsMessageRuntime::start(bool admit) -> std::expected<void, std::string> {
        if (active_) return std::unexpected("DNS listeners already started");
        if (!staged_program_) return {};
        auto srv = std::make_unique<ActiveServer>(*logs_, std::move(staged_program_), std::move(staged_routes_), admit);
        if (auto res = srv->start(); !res) { stop(); return res; }
        active_ = std::move(srv);
        return {};
    }

    auto DnsMessageRuntime::admit() noexcept -> void { if (active_) active_->admit(); }
    auto DnsMessageRuntime::same_binding(DnsMessageRuntime const& other) const noexcept -> bool {
        auto const& p = current_program();
        auto const& op = other.current_program();
        return has_listeners() && p && op && listen_endpoint(*p->routing.listen) == listen_endpoint(*op->routing.listen) &&
            (!p->proxy_routes || (op->proxy_routes && p->endpoint_bindings == op->endpoint_bindings &&
             p->config_generation == op->config_generation &&
             (!other.current_routes() || shared_outbounds_handle().get() == other.shared_outbounds_handle().get())));
    }
    auto DnsMessageRuntime::replace_program(DnsMessageRuntime& candidate) noexcept -> void {
        if (active_) active_->replace_program(std::move(candidate.staged_program_));
        else staged_program_ = std::move(candidate.staged_program_);
    }
    auto DnsMessageRuntime::swap(DnsMessageRuntime& other) noexcept -> void {
        std::swap(logs_, other.logs_);
        std::swap(hook_owner_, other.hook_owner_);
        staged_program_.swap(other.staged_program_);
        staged_routes_.swap(other.staged_routes_);
        active_.swap(other.active_);
    }
    auto DnsMessageRuntime::has_listeners() const noexcept -> bool { return active_ && active_->tcp != nullptr; }
    auto DnsMessageRuntime::healthy() const noexcept -> bool { return !active_ || active_->healthy.load(std::memory_order_acquire); }
    auto DnsMessageRuntime::begin_drain() noexcept -> void { if (active_) active_->begin_drain(); }
    auto DnsMessageRuntime::drained() noexcept -> bool { return !active_ || !active_->tcp || active_->drained.load(std::memory_order_acquire); }
    auto DnsMessageRuntime::checkpoint() noexcept -> void {
        if (active_) active_->checkpoint();
#ifdef NEXUS_ENABLE_FAKEIP
        else if (staged_program_ && staged_program_->fakeip) staged_program_->fakeip->flush_store();
#endif
    }
    auto DnsMessageRuntime::clear_live_cache() noexcept -> void {
        if (active_) { active_->clear_live_cache(false); return; }
        try {
            if (staged_program_ && staged_program_->cache) staged_program_->cache->clear();
            if (staged_program_ && staged_program_->unified_cache)
                if (auto r = staged_program_->unified_cache->refresh_epoch(); !r)
                    logs_->emit(logging::Level::warn, logging::Domain::dns, 121, {}, "DNS message cache epoch refresh failed: {}", r.error());
        } catch (...) {}
    }
    auto DnsMessageRuntime::reset_network() noexcept -> void {
        if (active_) { active_->reset_network(); return; }
        if (staged_program_ && staged_program_->cache) staged_program_->cache->cancel_and_clear();
        clear_live_cache(); reset_dhcp_dns_caches();
    }
    auto DnsMessageRuntime::active_dns_context() const -> ActiveDnsContextSnapshot {
        auto p = current_program();
        return p ? collect_active_dns_context(p->routing, p->config_generation) : ActiveDnsContextSnapshot{};
    }
    auto DnsMessageRuntime::reclaim_memory(bool hard) noexcept -> void { if (active_) active_->reclaim_memory(hard); }
    auto DnsMessageRuntime::stop() noexcept -> void {
        relay::clear_dns_exchange_failure_hook(hook_owner_);
        if (active_) { active_->stop(); active_.reset(); }
        if (staged_routes_) { staged_routes_->stop(); staged_routes_.reset(); }
        staged_program_.reset();
    }
}
