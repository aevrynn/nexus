export module net.udp_runtime.inbounds;
import std;
import containers.flat_hash_set;
import platform.socket_options;
import config;
import dns.tls_query;
import dns.https_query;
import dns.quic_query;
import relay;
import relay.plugin;
import relay.keyed_listener;
import relay.principal_limits;
import rules;
export import net.udp_runtime.inbound_setup;

export namespace relay::udp_runtime {
    // Setup selects the cache and query owner at compile time. It must retain
    // all borrowed objects until stop_end(), after listeners and tasks drain.
    template<class Setup>
    class BasicUdpInbounds {
        using Lookup=typename Setup::Lookup;
        using Traffic=net::udp_flow::detail::UdpTrafficTarget;
        using State=net::udp_flow::detail::UdpListenerState;
        using Listener=net::udp_flow::detail::BasicUdpListener<Lookup>;
        static auto valid_listen_endpoint(udp_io::endpoint const& ep) noexcept -> bool {
            return ep.port() != 0 &&
                (ep.address().is_v4() || (ep.address().is_v6() && ep.address().to_v6().scope_id() == 0));
        }
        struct Group {
            State* state;
            std::vector<udp_io::endpoint> endpoints;
            std::vector<rules::RouteProgram> policies;
            std::vector<Traffic> traffic_listeners;
            std::vector<std::optional<net::udp_flow::detail::UdpIdentityRoute>> identities;
        };
        struct DynamicBase {
            plugin::ListenerBinding binding;
            plugin::Handle directory;
            std::size_t key_len = 0;
            udp_io::endpoint listen{};
            rules::RouteProgram policy;
            Traffic traffic{};
            std::shared_ptr<relay::ListenerUserDirectory> users;
        };
        struct DynamicActive {
            std::shared_ptr<relay::ListenerAccount> entry;
            std::unique_ptr<Group> group;
            std::unique_ptr<Listener> listener;
        };
        struct DynamicRevision {
            std::uint64_t admission = 0;
            std::uint64_t credentials = 0;
        };
        struct Generation {
            std::unique_ptr<udp_io::io_context> owned_context;
            platform::SocketBinding binding;
            std::optional<net::udp_flow::detail::UdpListenerIngress> owned_ingress;
            net::udp_flow::detail::UdpListenerIngress* ingress=nullptr;
            std::uint64_t generation=0; bool reuse_port=false;
            net::udp_flow::detail::UdpListenerRegistry registry;
            std::deque<Group> groups;
            Setup setup;
            std::shared_ptr<net::udp_flow::detail::UdpOrderedRouting const> ordered;
            std::vector<std::unique_ptr<Listener>> listeners;
            std::vector<DynamicBase> dynamic_bases;
            std::atomic_bool dynamic_stopped{false};
            std::vector<DynamicActive> dynamic_active;
            std::vector<DynamicRevision> dynamic_revisions;
            std::vector<std::pair<std::unique_ptr<Listener>,std::unique_ptr<Group>>> retired_dynamic;
            std::optional<detail::UdpDnsConfig> started_dns_config;
            dns::TlsQueryMaintenance dns_tls_maintenance;
        };
        static auto make_owned_generation() -> std::unique_ptr<Generation> {
            auto g = std::make_unique<Generation>();
            g->owned_context.reset(new udp_io::io_context(udp_io::make_io_context(udp_io::should_use_uring())));
            return g;
        }
        std::unique_ptr<Generation> gen_;
        udp_io::io_context& context_;

        using Route = net::udp_flow::detail::UdpIdentityRoute;

        // A listener can have multiple bindings, but all of them share the
        // credential's packet state and the executor that serializes it.
        static auto attach(Group& group, udp_io::endpoint listen, rules::RouteProgram const& policy,
            Traffic traffic, std::optional<Route> identity) -> void {
            group.endpoints.push_back(listen);
            group.policies.push_back(policy);
            group.traffic_listeners.push_back(traffic);
            group.identities.push_back(std::move(identity));
        }

        static auto reap_retired(Generation& generation) noexcept -> void {
            auto& retired = generation.retired_dynamic;
            for (std::size_t i = retired.size(); i-- > 0;) {
                auto& item = retired[i];
                if (!item.first->drained()) continue;
                // Release listener borrows before the dispatcher, directory
                // and policies. Ingress retains the module's replay owner.
                item.first.reset();
                generation.registry.release(*item.second->state);
                if (i + 1 != retired.size()) item = std::move(retired.back());
                retired.pop_back();
            }
        }

        auto sync_dynamic_users() -> bool {
            auto& g = *gen_;
            if (!g.started_dns_config || g.dynamic_bases.empty()) return true;
            reap_retired(g);
            if (g.dynamic_revisions.size() != g.dynamic_bases.size())
                g.dynamic_revisions.assign(g.dynamic_bases.size(), DynamicRevision{});
            bool changed = g.dynamic_stopped.load(std::memory_order_acquire);
            for (std::size_t i = 0; i < g.dynamic_bases.size(); ++i)
                if (g.dynamic_revisions[i].admission != g.dynamic_bases[i].users->revision()) { changed = true; break; }
            // Per-flow quota and close requests are checked by the live
            // listener. Idle control polls need only inspect directory epochs.
            if (!changed) return g.retired_dynamic.empty();
            g.retired_dynamic.reserve(g.retired_dynamic.size() + g.dynamic_active.size());
            bool restart = false;
            for (std::size_t i = g.dynamic_active.size(); i-- > 0;) {
                auto& item = g.dynamic_active[i];
                bool eligible = item.entry->admits();
                if (eligible && item.listener->running()) continue;
                restart |= eligible;
                item.listener->stop();
                g.retired_dynamic.emplace_back(std::move(item.listener), std::move(item.group));
                if (i + 1 != g.dynamic_active.size()) item = std::move(g.dynamic_active.back());
                g.dynamic_active.pop_back();
            }
            // All listeners in this generation are serialized on this worker.
            g.dynamic_stopped.store(false, std::memory_order_release);
            reap_retired(g);
            if (g.ingress->generation() > g.generation) {
                for (std::size_t i = 0; i < g.dynamic_bases.size(); ++i)
                    g.dynamic_revisions[i].admission = g.dynamic_bases[i].users->revision();
                return g.retired_dynamic.empty();
            }
            if (restart) for (auto& revision : g.dynamic_revisions) revision.admission = 0;
            containers::FlatHashSet<void const*> active;
            bool synced = true;
            for (std::size_t i = 0; i < g.dynamic_bases.size(); ++i) {
                auto const& base = g.dynamic_bases[i];
                auto revision = base.users->revision();
                auto& published = g.dynamic_revisions[i];
                if (revision == published.admission) continue;
                auto snapshot = base.users->credentials(base.key_len);
                if (snapshot->revision != published.credentials) {
                    if (!plugin::publish_users(*base.directory, snapshot->users)) {
                        synced = false;
                        continue;
                    }
                    published.credentials = snapshot->revision;
                }
                active.clear();
                active.reserve(g.dynamic_active.size());
                for (auto const& a : g.dynamic_active)
                    if (std::ranges::contains(a.group->endpoints, base.listen)) active.insert(a.entry.get());
                bool complete = true;
                for (auto const& entry : *snapshot->accounts) {
                    if (entry->key_len != base.key_len || !entry->admits() || active.contains(entry.get())) continue;
                    auto owner = g.ingress->replay(base.binding, entry->key_span());
                    auto* state = g.registry.acquire(base.policy, g.binding, {std::move(owner), g.generation});
                    if (!state) { complete = false; continue; }
                    if (state->attached() || state->static_group()) {
                        if (std::ranges::any_of(g.retired_dynamic, [state](auto const& r) {
                            return r.second->state == state;
                        })) complete = false;
                        continue;
                    }
                    auto group = std::make_unique<Group>();
                    group->state = state;
                    for (auto const& candidate : g.dynamic_bases) {
                        if (candidate.users != base.users || candidate.key_len != entry->key_len ||
                            candidate.binding.api != base.binding.api || candidate.binding.method != base.binding.method)
                            continue;
                        auto const* principals = candidate.traffic.owner ? candidate.traffic.owner->principal_policy() : nullptr;
                        attach(*group, candidate.listen, candidate.policy, candidate.traffic,
                            Route{candidate.directory, entry->token, entry->username,
                                principals ? principals->find(entry->username) : nullptr, entry});
                    }
                    auto unused = udp_io::endpoint(udp_io::ipv4_address::loopback(), 0);
                    auto listener = std::make_unique<Listener>(context_, *state, unused, 0, std::chrono::milliseconds(5),
                        g.started_dns_config->options, g.started_dns_config->routing, &g.setup.cache(), g.setup.reader(),
                        g.setup.extra(), g.ordered, g.ingress, g.generation);
                    listener->set_stop_ordered(false);
                    listener->notify_on_stop(g.dynamic_stopped);
                    listener->set_reuse_port(g.reuse_port);
                    // Own the listener before starting work. A partially started
                    // listener still requires cancellation and a complete drain.
                    g.dynamic_active.push_back({entry, std::move(group), std::move(listener)});
                    auto& current = g.dynamic_active.back();
                    auto& bindings = *current.group;
                    if (current.listener->start(bindings.endpoints, bindings.policies, bindings.traffic_listeners,
                            bindings.identities)) {
                        current.listener->stop();
                        if (current.listener->drained()) {
                            current.listener.reset();
                            g.registry.release(*state);
                        } else {
                            g.retired_dynamic.emplace_back(std::move(current.listener), std::move(current.group));
                        }
                        g.dynamic_active.pop_back();
                        complete = false;
                        continue;
                    }
                    active.insert(entry.get());
                }
                if (complete) published.admission = revision;
                else synced = false;
            }
            return synced && g.retired_dynamic.empty();
        }
        auto run_timed(std::chrono::milliseconds wait) -> void {
            context_.restart();
            if (wait <= std::chrono::milliseconds::zero()) { (void)context_.poll(); return; }
            std::stop_source cancel;
            bool armed = true, done = false;
            struct DrainGuard {
                udp_io::io_context& ctx;
                std::stop_source& cancel;
                bool& armed;
                bool& done;
                ~DrainGuard() {
                    armed = false;
                    if (!done) {
                        cancel.request_stop();
                        ctx.restart();
                        while (!done) { if (!ctx.poll()) (void)ctx.run_one(); }
                    }
                }
            } drain{context_, cancel, armed, done};
            auto timer = [](udp_io::io_context& ctx, std::chrono::milliseconds d, bool const& armed_ref) -> udp_capy::task<> {
                (void)co_await udp_io::delay(d);
                if (armed_ref) ctx.stop();
            };
            udp_capy::run_async(context_.get_executor(), cancel.get_token(),
                [&]() noexcept { done = true; },
                [&](std::exception_ptr) noexcept { done = true; })(timer(context_, wait, armed));
            (void)context_.run();
        }
    public:
        BasicUdpInbounds() : gen_(make_owned_generation()), context_(*gen_->owned_context) {}
        // The borrowed context and its owners must outlive stop() and this
        // object; poll() and stop() must not race another context runner.
        explicit BasicUdpInbounds(udp_io::io_context& context) : gen_(std::make_unique<Generation>()), context_(context) {}
        BasicUdpInbounds(BasicUdpInbounds const&)=delete;
        auto operator=(BasicUdpInbounds const&) -> BasicUdpInbounds& = delete;
        ~BasicUdpInbounds() {
            if (!gen_) return;
            if (!stop()) {
                // Retain undrained listeners and their dependencies instead of destroying an
                // undrained BasicUdpListener and triggering std::terminate().
                try {
                    static std::mutex mu;
                    static auto* retained = new std::vector<std::unique_ptr<Generation>>();
                    std::lock_guard lock(mu);
                    retained->push_back(std::move(gen_));
                } catch (...) { (void)gen_.release(); }
            }
        }
        [[nodiscard]] auto setup() noexcept -> Setup& { return gen_->setup; }
        auto set_ingress(net::udp_flow::detail::UdpListenerIngress& owner,std::uint64_t generation) noexcept -> void {
            gen_->ingress=&owner; gen_->generation=generation;
        }
        auto set_reuse_port(bool value) noexcept -> void { gen_->reuse_port=value; }
        [[nodiscard]] auto dynamic_stopped() const noexcept -> bool {
            return gen_->dynamic_stopped.load(std::memory_order_acquire);
        }
        auto poll_dynamic_users() -> bool { return sync_dynamic_users(); }
        // The callbacks and their transferred work must remain valid until
        // stop() has drained the listeners and the external sender owner.
        [[nodiscard]] auto set_ordered(net::udp_flow::detail::UdpOrderedRouting routing) -> bool {
            if (gen_->setup.active() || !routing.program || routing.sniff_timeout <= std::chrono::milliseconds::zero() ||
                !routing.allows || !routing.send || !routing.stop || !routing.drained || !routing.finish) return false;
            gen_->ordered=std::make_shared<net::udp_flow::detail::UdpOrderedRouting>(std::move(routing)); return true;
        }
        [[nodiscard]] auto set_socket_binding(platform::SocketBinding binding) noexcept -> bool {
            if (!gen_->groups.empty() || gen_->setup.active() || !binding.valid()) return false;
            gen_->binding=std::move(binding); return true;
        }
        [[nodiscard]] auto add(plugin::ListenerBinding const& binding, std::span<std::uint8_t const> primary,
            std::span<KeyedUser const> users, udp_io::endpoint listen, rules::RouteProgram const& policy,
            Traffic traffic, std::shared_ptr<ListenerUserDirectory> dynamic)
            -> std::expected<void, std::string> {
            auto& g = *gen_;
            if (g.setup.active() || !valid_listen_endpoint(listen))
                return std::unexpected("invalid UDP listener state");
            auto prepared = binding.prepare(primary, users, true);
            if (!prepared) return std::unexpected(std::move(prepared.error()));
            auto& directory = *prepared;
            auto width = binding.listener->key_bytes(directory->configuration);
            if (!width) dynamic.reset();
            if (!g.ingress) {
                g.owned_ingress.emplace();
                g.ingress = &*g.owned_ingress;
            }
            auto add_owner = [&](std::span<std::uint8_t const> key, std::optional<Route> route,
                                 plugin::Profile const* profile = nullptr) -> bool {
                auto owner = g.ingress->replay(binding, key, profile);
                auto* state = g.registry.acquire(policy, g.binding, {std::move(owner), g.generation});
                if (!state) return false;
                if (!state->static_group()) {
                    auto& added = g.groups.emplace_back();
                    added.state = state;
                    state->set_static_group(g.groups.size() - 1);
                }
                attach(g.groups[*state->static_group()], listen, policy, traffic, std::move(route));
                return true;
            };
            if (users.empty()) {
                // A dynamic-only listener retains the receiving socket even
                // while no user is enabled. Never try the directory key itself.
                std::optional<Route> route;
                if (dynamic) route.emplace(Route{directory, 0, {}, nullptr, {}, true});
                if (!add_owner(primary, std::move(route), directory.get()))
                    return std::unexpected("cannot create UDP listener state");
            } else {
                auto const* principals = traffic.owner ? traffic.owner->principal_policy() : nullptr;
                for (std::size_t i = 0; i < users.size(); ++i) {
                    auto const& user = users[i];
                    Route route{directory, plugin::ListenerBinding::static_token(i), std::string(user.name),
                        principals ? principals->find(user.name) : nullptr};
                    if (!add_owner(user.key, std::move(route)))
                        return std::unexpected("cannot create UDP user state");
                }
            }
            if (dynamic) g.dynamic_bases.push_back({binding, std::move(directory), width,
                listen, policy, traffic, std::move(dynamic)});
            return {};
        }
        [[nodiscard]] auto start(DnsRouting const& routing) -> std::error_code {
            auto& g = *gen_;
            if (g.setup.active() || !g.listeners.empty() || !g.dynamic_active.empty() || !g.retired_dynamic.empty() || !drained())
                return std::make_error_code(std::errc::operation_in_progress);
            auto config=detail::udp_dns_config(routing);
            if (!config) return config.error();
            auto unused=udp_io::endpoint(udp_io::ipv4_address::loopback(),0);
            try {
                if (g.owned_context) {
                    dns::resume_tls_queries(context_); dns::resume_https_queries(context_); dns::resume_quic_queries(context_);
                }
                if (auto error=g.setup.start(context_,routing)) { (void)stop(); return error; }
                for (auto const& group:g.groups) {
                    g.listeners.push_back(std::make_unique<Listener>(context_,*group.state,unused,0,
                        std::chrono::milliseconds(5),config->options,config->routing,&g.setup.cache(),g.setup.reader(),g.setup.extra(),g.ordered,g.ingress,g.generation));
                    g.listeners.back()->set_reuse_port(g.reuse_port);
                    if (auto error=g.listeners.back()->start(group.endpoints,group.policies,group.traffic_listeners,group.identities)) {
                        (void)stop(); return error;
                    }
                }
                g.started_dns_config.emplace(detail::UdpDnsConfig{config->routing, config->options});
                if (!sync_dynamic_users()) {
                    (void)stop();
                    return std::make_error_code(std::errc::resource_unavailable_try_again);
                }
            } catch (...) { (void)stop(); throw; }
            return {};
        }
        auto poll(std::chrono::milliseconds wait) -> void {
            auto& g = *gen_;
            if (g.listeners.empty() && g.dynamic_active.empty() && g.dynamic_bases.empty()) return;
            run_timed(wait); (void)sync_dynamic_users(); g.dns_tls_maintenance.poll(context_);
        }
        [[nodiscard]] auto healthy() const noexcept -> bool {
            return std::ranges::all_of(gen_->listeners,[](auto const& listener) { return listener->running(); });
        }
        [[nodiscard]] auto idle() const noexcept -> bool {
            return std::ranges::all_of(gen_->listeners,[](auto const& listener) {return listener->idle();}) &&
                std::ranges::all_of(gen_->dynamic_active,[](auto const& item) {return item.listener->idle();});
        }
        [[nodiscard]] auto empty() const noexcept -> bool { return gen_->groups.empty() && gen_->dynamic_bases.empty(); }
        [[nodiscard]] auto drained() const noexcept -> bool {
            if (!gen_) return true;
            auto const& g = *gen_;
            bool ordered_drained = true;
            if (g.ordered) { try { ordered_drained = g.ordered->drained(); } catch (...) { ordered_drained = false; } }
            return g.setup.drained() && ordered_drained &&
                std::ranges::all_of(g.listeners,[](auto const& l){return l->drained();}) &&
                std::ranges::all_of(g.dynamic_active,[](auto const& a){return a.listener->drained();}) &&
                std::ranges::all_of(g.retired_dynamic,[](auto const& r){return r.first->drained();});
        }
        [[nodiscard]] auto stop(std::size_t max_consecutive_errors = 64, std::size_t max_zero_progress = 400) noexcept -> bool {
            if (!gen_) return true;
            auto& g = *gen_;
            g.started_dns_config.reset(); g.dynamic_revisions.clear();
            for (auto& listener:g.listeners) listener->stop();
            for (auto& item:g.dynamic_active) item.listener->stop();
            for (auto& item:g.retired_dynamic) item.first->stop();
            if (g.ordered) { try { g.ordered->stop(); } catch (...) {} }
            g.setup.stop_begin();
            if (g.owned_context) {
                dns::stop_tls_queries(context_); dns::stop_https_queries(context_); dns::stop_quic_queries(context_);
            }
            auto const deadline = std::chrono::steady_clock::now() +
                std::chrono::milliseconds(5) * std::max<std::size_t>(1, max_zero_progress);
            if (!drained()) {
                (void)drain_udp_stop_context(context_, bool(g.owned_context), [&]() noexcept { return drained(); },
                    max_consecutive_errors, max_zero_progress, deadline);
            }
            for (std::size_t i = g.dynamic_active.size(); i-- > 0;) {
                auto& item = g.dynamic_active[i];
                if (!item.listener->drained()) continue;
                item.listener.reset();
                g.registry.release(*item.group->state);
                if (i + 1 != g.dynamic_active.size()) item = std::move(g.dynamic_active.back());
                g.dynamic_active.pop_back();
            }
            reap_retired(g);
            std::erase_if(g.listeners, [](auto const& l) noexcept { return l->drained(); });
            if (g.listeners.empty() && g.dynamic_active.empty() && g.retired_dynamic.empty() && drained()) {
                g.setup.stop_end();
                if (g.owned_context) {
                    auto quiesced = [&]() noexcept -> bool {
                        try { context_.restart(); return !context_.poll_one() && context_.stopped(); }
                        catch (...) { return false; }
                    };
                    return drain_udp_stop_context(context_, true, quiesced, max_consecutive_errors, max_zero_progress, deadline);
                }
                return true;
            }
            return false;
        }
    };
    using UdpInbounds=BasicUdpInbounds<DefaultCacheSetup>;
}
