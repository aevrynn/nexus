export module ss_udp.inbounds;
import std;
import containers.flat_hash_set;
import platform.socket_options;
import config;
import dns.tls_query;
import dns.https_query;
import dns.quic_query;
import relay;
import rules;
import shadowsocks.key;
export import ss_udp.listener;

export namespace relay::detail {
    struct UdpDnsConfig {
        shadowsocks::detail::UdpDnsRouting routing;
        shadowsocks::detail::UdpResolveOptions options;
    };
    // The listener validates the copied routing before opening any socket.
    inline auto udp_dns_config(DnsRouting const& source) -> std::expected<UdpDnsConfig,std::error_code> {
        UdpDnsConfig result;
        using dns::detail::AddressStrategy;
        switch (source.strategy) {
        case DnsStrategy::automatic:
        case DnsStrategy::prefer_ipv4: result.options.strategy=AddressStrategy::prefer_ipv4; break;
        case DnsStrategy::prefer_ipv6: result.options.strategy=AddressStrategy::prefer_ipv6; break;
        case DnsStrategy::ipv4_only: result.options.strategy=AddressStrategy::ipv4_only; break;
        case DnsStrategy::ipv6_only: result.options.strategy=AddressStrategy::ipv6_only; break;
        default: return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        }
        result.options.disable_cache=source.disable_cache; result.options.edns=source.edns;
        result.routing.fallback=source.final;
        result.routing.servers.reserve(source.servers.size());
        for (auto const& server:source.servers) {
            shadowsocks::detail::udp_io::endpoint endpoint;
            if (server.ipv6) endpoint={shadowsocks::detail::udp_io::ipv6_address(server.address),server.port};
            else {
                shadowsocks::detail::udp_io::ipv4_address::bytes_type bytes{};
                std::copy_n(server.address.begin(),4,bytes.begin());
                endpoint={shadowsocks::detail::udp_io::ipv4_address(bytes),server.port};
            }
            // System resolution ignores transport settings in the TCP path too.
            result.routing.servers.push_back({endpoint,server.port!=0 && server.tcp,server.host,server.resolver,server.protection});
        }
        result.routing.rules.reserve(source.rules.size());
        for (auto const& rule:source.rules) result.routing.rules.push_back(rule);
        return result;
    }
}

export namespace relay::udp_runtime {
    namespace udp_io=shadowsocks::detail::udp_io;
    namespace udp_capy=shadowsocks::detail::udp_capy;
    auto udp_dns_config(config::Config const& config) -> relay::DnsRouting {
        relay::DnsRouting result;
        if (config.dns) {
            auto const& dns=*config.dns; result.final=dns.final; result.disable_cache=dns.disable_cache; result.edns=dns.edns;
            result.optimistic_cache_seconds=dns.optimistic_cache_seconds;
            switch (dns.strategy) {
            case config::DnsStrategy::automatic: break;
            case config::DnsStrategy::prefer_ipv4: result.strategy=relay::DnsStrategy::prefer_ipv4; break;
            case config::DnsStrategy::prefer_ipv6: result.strategy=relay::DnsStrategy::prefer_ipv6; break;
            case config::DnsStrategy::ipv4_only: result.strategy=relay::DnsStrategy::ipv4_only; break;
            case config::DnsStrategy::ipv6_only: result.strategy=relay::DnsStrategy::ipv6_only; break;
            }
            for (auto const& server:dns.servers) {
                relay::DnsServer entry;
                if (server.upstream) { auto const& up=*server.upstream;
                    entry={up.address,up.ipv6,up.port,up.tcp,up.host,up.resolver}; }
                result.servers.push_back(std::move(entry));
            }
            result.rules.reserve(dns.rules.size());
            for (auto const& rule:dns.rules) result.rules.push_back(rule);
        } else result.servers.push_back({});
        return result;
    }

    // A fresh cache for each start prevents DNS views crossing reloads.
    class DefaultCacheSetup {
        std::optional<dns::AddressCache> cache_;
    public:
        using Lookup=shadowsocks::detail::UdpDefaultLookup;
        [[nodiscard]] auto active() const noexcept -> bool { return cache_.has_value(); }
        [[nodiscard]] auto start(udp_io::io_context&,DnsRouting const&) -> std::error_code {
            cache_.emplace(256); return {};
        }
        [[nodiscard]] auto cache() noexcept -> Lookup::Cache& { return *cache_; }
        [[nodiscard]] auto reader() noexcept -> Lookup::Reader* { return nullptr; }
        [[nodiscard]] auto extra() noexcept -> Lookup::Extra { return {}; }
        auto stop_begin() noexcept -> void {}
        [[nodiscard]] auto drained() const noexcept -> bool {return true;}
        auto stop_end() noexcept -> void { cache_.reset(); }
    };

    [[nodiscard]] inline auto make_udp_listen_endpoint(std::uint16_t port, bool ipv6,
        std::optional<std::array<std::uint8_t, 16>> const& address) -> std::expected<udp_io::endpoint, std::string> {
        if (!port) return std::unexpected("invalid UDP listener port");
        if (!address)
            return ipv6 ? udp_io::endpoint(udp_io::ipv6_address::loopback(), port)
                        : udp_io::endpoint(udp_io::ipv4_address::loopback(), port);
        if (ipv6) return udp_io::endpoint(udp_io::ipv6_address(*address), port);
        if (std::ranges::any_of(std::span(*address).subspan(4), [](auto byte) { return byte != 0; }))
            return std::unexpected("invalid IPv4 UDP listener address");
        udp_io::ipv4_address::bytes_type bytes{};
        std::copy_n(address->begin(), bytes.size(), bytes.begin());
        return udp_io::endpoint(udp_io::ipv4_address(bytes), port);
    }

    // Drain a context until all_drained() holds, retrying recoverable scheduler
    // exceptions (e.g., Windows IOCP system_error or borrowed-context handler
    // throws) while bounding both consecutive errors and non-throwing zero-progress stalls.
    template<class Context, class Pred>
    inline auto drain_udp_stop_context(Context& context, bool owned, Pred&& all_drained,
        std::size_t max_consecutive_errors = 64, std::size_t max_zero_progress = 64,
        std::optional<std::chrono::steady_clock::time_point> deadline_override = {}) noexcept -> bool {
        using Clock = std::chrono::steady_clock;
        constexpr auto kStep = std::chrono::milliseconds(5);
        auto const deadline = deadline_override.value_or(
            Clock::now() + kStep * std::max<std::size_t>(1, max_zero_progress));
        std::size_t consecutive_errors = 0, zero_progress = 0;
        auto backoff = [&]() noexcept {
            if (++consecutive_errors >= max_consecutive_errors) return false;
            std::this_thread::yield(); return true;
        };
        while (!all_drained()) {
            if (Clock::now() >= deadline) return false;
            if (owned) {
                try {
                    context.restart();
                    auto const now = Clock::now();
                    if (now >= deadline) return all_drained();
                    auto const rem = std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
                    if (context.run_for(std::min(kStep, rem))) { consecutive_errors = 0; zero_progress = 0; }
                    else if (!all_drained() && (++zero_progress >= max_zero_progress || Clock::now() >= deadline)) return false;
                } catch (...) { if (!backoff()) return false; }
            } else {
                std::size_t polled = 0; bool threw = false;
                try { context.restart(); } catch (...) { if (!backoff()) return false; continue; }
                auto const poll_until = std::min(deadline, Clock::now() + kStep);
                while (!all_drained() && polled < 64 && Clock::now() < poll_until) {
                    try {
                        if (!context.poll_one()) break;
                        ++polled; consecutive_errors = 0; zero_progress = 0;
                    } catch (...) {
                        threw = true;
                        if (++consecutive_errors >= max_consecutive_errors) return false;
                        try { context.restart(); } catch (...) {}
                    }
                }
                if (!all_drained() && polled == 0) {
                    if (threw) { std::this_thread::yield(); continue; }
                    try {
                        auto const wait_until = std::min(deadline, Clock::now() + kStep);
                        if (wait_until <= Clock::now()) return all_drained();
                        if (context.run_one_until(wait_until)) { consecutive_errors = 0; zero_progress = 0; }
                        else if (!all_drained() && (++zero_progress >= max_zero_progress || Clock::now() >= deadline)) return false;
                    } catch (...) { if (!backoff()) return false; }
                }
            }
        }
        return true;
    }

    // Setup selects the cache and query owner at compile time. It must retain
    // all borrowed objects until stop_end(), after listeners and tasks drain.
    template<class Setup>
    class BasicUdpInbounds {
        using Lookup=typename Setup::Lookup;
        using State=shadowsocks::detail::UdpListenerState;
        using Listener=shadowsocks::detail::BasicUdpListener<Lookup>;
        static auto valid_listen_endpoint(udp_io::endpoint const& ep) noexcept -> bool {
            return ep.port() != 0 &&
                (ep.address().is_v4() || (ep.address().is_v6() && ep.address().to_v6().scope_id() == 0));
        }
        struct Group {
            State* state;
            std::vector<udp_io::endpoint> endpoints;
            std::vector<rules::RouteProgram> policies;
            std::vector<Server*> traffic_listeners;
            std::vector<std::optional<shadowsocks::detail::UdpIdentityRoute>> identities;
        };
        struct DynamicBase {
            std::shared_ptr<shadowsocks::detail::UdpIdentitySecret const> secret;
            std::uint8_t key_len = 0;
            udp_io::endpoint listen{};
            rules::RouteProgram policy;
            Server* traffic = nullptr;
            std::shared_ptr<relay::ShadowsocksUserDirectory> users;
        };
        struct DynamicActive {
            std::shared_ptr<relay::ShadowsocksDynamicUser> entry;
            std::unique_ptr<Group> group;
            std::unique_ptr<Listener> listener;
        };
        struct Generation {
            std::unique_ptr<udp_io::io_context> owned_context;
            platform::SocketBinding binding;
            std::optional<shadowsocks::detail::UdpListenerIngress> owned_ingress;
            shadowsocks::detail::UdpListenerIngress* ingress=nullptr;
            std::uint64_t generation=0; bool reuse_port=false;
            shadowsocks::detail::UdpListenerRegistry registry{0};
            std::deque<Group> groups;
            Setup setup;
            std::shared_ptr<shadowsocks::detail::UdpOrderedRouting const> ordered;
            std::vector<std::unique_ptr<Listener>> listeners;
            std::vector<DynamicBase> dynamic_bases;
            std::vector<DynamicActive> dynamic_active;
            std::vector<std::uint64_t> dynamic_revisions;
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

        auto sync_dynamic_users() -> void {
            auto& g = *gen_;
            std::erase_if(g.retired_dynamic, [](auto& item) { return item.first->drained(); });
            if (!g.started_dns_config || g.dynamic_bases.empty()) return;
            for (auto it = g.dynamic_active.begin(); it != g.dynamic_active.end(); ) {
                if (it->entry->admits()) { ++it; continue; }
                it->listener->stop();
                g.retired_dynamic.emplace_back(std::move(it->listener), std::move(it->group));
                it = g.dynamic_active.erase(it);
            }
            if (g.dynamic_revisions.size() != g.dynamic_bases.size())
                g.dynamic_revisions.assign(g.dynamic_bases.size(), std::numeric_limits<std::uint64_t>::max());
            containers::FlatHashSet<void const*> active_ptrs;
            bool built_active = false;
            for (std::size_t i = 0; i < g.dynamic_bases.size(); ++i) {
                auto const& base = g.dynamic_bases[i];
                if (!base.users) continue;
                auto rev = base.users->revision();
                if (rev == g.dynamic_revisions[i]) continue;
                if (!built_active) {
                    active_ptrs.reserve(g.dynamic_active.size());
                    built_active = true;
                } else active_ptrs.clear();
                for (auto const& a : g.dynamic_active)
                    if (std::ranges::contains(a.group->endpoints, base.listen)) active_ptrs.insert(a.entry.get());
                auto snap = base.users->snapshot();
                bool complete = true;
                for (auto const& entry : *snap) {
                    if (entry->key_len != base.key_len || !entry->admits() || active_ptrs.contains(entry.get())) continue;
                    auto* st = g.registry.find(entry->key_span(), shadowsocks::CipherMethod::aes);
                    if (!st) {
                        shadowsocks::UdpListenerReplay rep;
                        if (g.ingress) {
                            rep = {g.ingress->replay(entry->key_span(), 64, shadowsocks::CipherMethod::aes), g.generation};
                            if (!rep.sessions) { complete = false; continue; }
                        }
                        auto created = g.registry.add(entry->key_span(), base.policy, 64, 64, 64, &g.binding, std::move(rep));
                        if (!created) { complete = false; continue; }
                        st = *created;
                    }
                    if (st->attached()) {
                        if (std::ranges::any_of(g.retired_dynamic, [st](auto const& r) { return r.second->state == st; })) complete = false;
                        continue;
                    }
                    auto grp = std::make_unique<Group>();
                    grp->state = st;
                    for (auto const& b : g.dynamic_bases) {
                        if (b.users != base.users || b.key_len != entry->key_len) continue;
                        auto const* bp = b.traffic ? b.traffic->principal_policy() : nullptr;
                        grp->endpoints.push_back(b.listen); grp->policies.push_back(b.policy); grp->traffic_listeners.push_back(b.traffic);
                        grp->identities.push_back(shadowsocks::detail::UdpIdentityRoute{b.secret, entry->identity_hash,
                            entry->username, bp ? bp->find(entry->username) : nullptr, entry, false});
                    }
                    auto unused = udp_io::endpoint(udp_io::ipv4_address::loopback(), 0);
                    auto lst = std::make_unique<Listener>(context_, *st, unused, 64, std::chrono::milliseconds(5),
                        g.started_dns_config->options, g.started_dns_config->routing, &g.setup.cache(), g.setup.reader(),
                        g.setup.extra(), g.ordered, g.ingress, g.generation);
                    lst->set_stop_ordered(false); lst->set_reuse_port(g.reuse_port);
                    if (lst->start(grp->endpoints, grp->policies, grp->traffic_listeners, grp->identities)) {
                        complete = false;
                        continue;
                    }
                    active_ptrs.insert(entry.get());
                    g.dynamic_active.push_back({entry, std::move(grp), std::move(lst)});
                }
                if (complete) g.dynamic_revisions[i] = rev;
            }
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
        auto set_ingress(shadowsocks::detail::UdpListenerIngress& owner,std::uint64_t generation) noexcept -> void {
            gen_->ingress=&owner; gen_->generation=generation;
        }
        auto set_reuse_port(bool value) noexcept -> void { gen_->reuse_port=value; }
        auto poll_dynamic_users() -> void { sync_dynamic_users(); }
        // The callbacks and their transferred work must remain valid until
        // stop() has drained the listeners and the external sender owner.
        [[nodiscard]] auto set_ordered(shadowsocks::detail::UdpOrderedRouting routing) -> bool {
            if (gen_->setup.active() || !routing.program || routing.sniff_timeout <= std::chrono::milliseconds::zero() ||
                !routing.allows || !routing.send || !routing.stop || !routing.drained || !routing.finish) return false;
            gen_->ordered=std::make_shared<shadowsocks::detail::UdpOrderedRouting>(std::move(routing)); return true;
        }
        [[nodiscard]] auto set_socket_binding(platform::SocketBinding binding) noexcept -> bool {
            if (!gen_->groups.empty() || gen_->setup.active() || !binding.valid()) return false;
            gen_->binding=std::move(binding); return true;
        }
        [[nodiscard]] auto add(std::span<std::uint8_t const> key,udp_io::endpoint listen,rules::RouteProgram const& policy,
            Server* traffic=nullptr,shadowsocks::CipherMethod method=shadowsocks::CipherMethod::aes,
            std::optional<shadowsocks::detail::UdpIdentityRoute> identity={})
            -> std::expected<void,std::string> {
            auto& g = *gen_;
            if (g.setup.active() || !valid_listen_endpoint(listen)) return std::unexpected("invalid UDP listener state");
            if (identity && (!g.ingress || !identity->secret || method!=shadowsocks::CipherMethod::aes))
                return std::unexpected("invalid UDP identity route");
            auto* state=g.registry.find(key,method);
            if (!state) {
                shadowsocks::UdpListenerReplay replay;
                if (g.ingress) {
                    replay={g.ingress->replay(key,64,method),g.generation};
                    if (!replay.sessions) return std::unexpected("native UDP replay owner capacity exhausted");
                } else if (method!=shadowsocks::CipherMethod::aes)
                    replay.sessions=std::make_shared<shadowsocks::UdpServerSessions>(64,method);
                auto created=g.registry.add(key,policy,64,64,64,&g.binding,std::move(replay));
                if (!created) return std::unexpected("cannot create UDP key owner");
                state=*created;
                g.groups.push_back({state,{},{}});
            }
            auto group=std::ranges::find(g.groups,state,[](auto const& x) noexcept { return x.state; });
            if (group==g.groups.end()) return std::unexpected("too many UDP listeners for one key");
            group->policies.push_back(policy);
            group->endpoints.push_back(listen);
            group->traffic_listeners.push_back(traffic);
            group->identities.push_back(std::move(identity));
            return {};
        }
        [[nodiscard]] auto add(std::span<std::uint8_t const> key,std::uint16_t port,rules::RouteProgram const& policy,
            Server* traffic=nullptr,shadowsocks::CipherMethod method=shadowsocks::CipherMethod::aes,
            std::optional<shadowsocks::detail::UdpIdentityRoute> identity={})
            -> std::expected<void,std::string> {
            return add(key,udp_io::endpoint(udp_io::ipv4_address::loopback(),port),policy,traffic,method,std::move(identity));
        }
        [[nodiscard]] auto add_dynamic_base(std::span<std::uint8_t const> primary, udp_io::endpoint listen,
            rules::RouteProgram const& policy, Server* traffic, std::shared_ptr<relay::ShadowsocksUserDirectory> users)
            -> std::expected<void, std::string> {
            auto& g = *gen_;
            if (g.setup.active() || !valid_listen_endpoint(listen) || (primary.size() != 16 && primary.size() != 32) || !users)
                return std::unexpected("invalid dynamic UDP listener state");
            if (!g.ingress) { g.owned_ingress.emplace(); g.ingress = &*g.owned_ingress; }
            bool bound = std::ranges::any_of(g.groups, [&](Group const& grp) {
                return std::ranges::any_of(grp.endpoints, [&](auto const& e) { return e == listen; });
            });
            auto secret = std::make_shared<shadowsocks::detail::UdpIdentitySecret const>(primary);
            if (!bound) {
                auto added = add(primary, listen, policy, traffic, shadowsocks::CipherMethod::aes,
                    shadowsocks::detail::UdpIdentityRoute{secret, {}, {}, nullptr, {}, true});
                if (!added) return added;
            }
            g.dynamic_bases.push_back({std::move(secret), static_cast<std::uint8_t>(primary.size()),
                listen, policy, traffic, std::move(users)});
            return {};
        }
        [[nodiscard]] auto add_dynamic_base(std::span<std::uint8_t const> primary, std::uint16_t port,
            rules::RouteProgram const& policy, Server* traffic, std::shared_ptr<relay::ShadowsocksUserDirectory> users)
            -> std::expected<void, std::string> {
            return add_dynamic_base(primary, udp_io::endpoint(udp_io::ipv4_address::loopback(), port), policy, traffic, std::move(users));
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
                    g.listeners.push_back(std::make_unique<Listener>(context_,*group.state,unused,64,
                        std::chrono::milliseconds(5),config->options,config->routing,&g.setup.cache(),g.setup.reader(),g.setup.extra(),g.ordered,g.ingress,g.generation));
                    g.listeners.back()->set_reuse_port(g.reuse_port);
                    if (auto error=g.listeners.back()->start(group.endpoints,group.policies,group.traffic_listeners,group.identities)) {
                        (void)stop(); return error;
                    }
                }
                g.started_dns_config.emplace(detail::UdpDnsConfig{config->routing, config->options});
                sync_dynamic_users();
            } catch (...) { (void)stop(); throw; }
            return {};
        }
        auto poll(std::chrono::milliseconds wait) -> void {
            auto& g = *gen_;
            if (g.listeners.empty() && g.dynamic_active.empty() && g.dynamic_bases.empty()) return;
            run_timed(wait); sync_dynamic_users(); g.dns_tls_maintenance.poll(context_);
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
            std::erase_if(g.dynamic_active, [](auto const& item) noexcept { return item.listener->drained(); });
            std::erase_if(g.retired_dynamic, [](auto const& item) noexcept { return item.first->drained(); });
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
