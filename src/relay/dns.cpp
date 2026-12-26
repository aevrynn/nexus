module relay;
import :dns_internal;
import std;
import relay.dns_state;
import dns.corosio_local;
import dns.response_program;
import dns.address_race_program;
import dns.response_race_walk;
import dns.response_query;
import dns.local_response;
import dns.shared_coordinator;
import platform.socket_options;
import relay.dns_backend;
import relay.request_backend;
import capy;
import corosio;
namespace relay {
    namespace {
        auto coordinated_strategy(dns::detail::AddressStrategy value) -> dns_shared::CoordinatedStrategy {
            using Source=dns::detail::AddressStrategy;
            using Target=dns_shared::CoordinatedStrategy;
            switch (value) {
            case Source::prefer_ipv4: return Target::prefer_ipv4;
            case Source::prefer_ipv6: return Target::prefer_ipv6;
            case Source::ipv4_only: return Target::ipv4_only;
            case Source::ipv6_only: return Target::ipv6_only;
            }
            std::terminate();
        }
        using dns_detail::strategy;
        using dns_detail::endpoints;
        using dns_detail::LocalSnapshotRef;
        using CachePolicy=std::optional<dns::detail::FamilyCachePolicy>;
        using DnsResult=std::expected<std::vector<corosio::endpoint>,dns::detail::ResolveError>;
        template<bool Full> using DnsValue=std::conditional_t<Full,dns::AddressAnswer,std::vector<corosio::endpoint>>;
        template<bool Full> using DnsValueResult=std::expected<DnsValue<Full>,dns::detail::ResolveError>;
        template<bool Full>
        auto resolve_local_value(Session& session, corosio::io_context& context, std::string name, std::uint16_t port,
                                dns::detail::AddressStrategy family, Clock::time_point deadline,
                                void*& dns_operation, void (*&cancel_dns)(void*) noexcept,LocalSnapshotRef retained=nullptr,CachePolicy cache_policy={},
                                std::optional<dns::ClientSubnet> subnet={}, std::uint32_t rule_scope=0) -> capy::task<DnsValueResult<Full>> {
            if (session.closed) co_return std::unexpected(dns::detail::ResolveError::canceled);
            if (!session.local_dns || !port || cancel_dns) co_return std::unexpected(dns::detail::ResolveError::state);
            if (subnet && !dns::valid_client_subnet(*subnet)) co_return std::unexpected(dns::detail::ResolveError::state);
            auto snapshot=retained ? *retained : session.local_dns->source.acquire();
            if (!snapshot) co_return std::unexpected(dns::detail::ResolveError::state);
            auto rotation=snapshot->config.rotate ? session.local_dns->rotation++ : 0;
            if (!session.dns || !session.dns->coordinator || !session.dns->reader || !session.dns->local_views)
                co_return std::unexpected(dns::detail::ResolveError::state);
            using LocalResolver=dns_shared::LocalCoordinatedResolver;
            auto const* active_r = dns_detail::active_dns_routing(session);
            LocalResolver operation(*session.dns->coordinator,*session.dns->reader,*session.dns->local_views,
                snapshot,family,rotation,active_r ? active_r->disable_cache : session.dns->routing.disable_cache,
                cache_policy,subnet,rule_scope,
                session.direct_tcp_options ? session.direct_tcp_options->binding : platform::SocketBinding{});
            struct Registration {
                void*& operation; void (*&cancel)(void*) noexcept;
                ~Registration() { cancel=nullptr; operation=nullptr; }
            } registration{dns_operation,cancel_dns};
            dns_operation=&operation;
            cancel_dns=[](void* pointer) noexcept { static_cast<LocalResolver*>(pointer)->cancel(); };
            auto addresses=co_await [&] {
                if constexpr (Full) return operation.resolve_answer(std::move(name),deadline);
                else return operation.resolve(std::move(name),deadline);
            }();
            if (session.closed) co_return std::unexpected(dns::detail::ResolveError::canceled);
            if (!addresses) co_return std::unexpected(addresses.error());
            if constexpr (Full) co_return std::move(*addresses);
            else { auto r=endpoints(*addresses,port); if (r.empty()) co_return std::unexpected(dns::detail::ResolveError::no_data); co_return r; }
        }
        // Only filter infrastructure lookups. A mixed answer keeps the order
        // of its usable candidates, including when the answer came from cache.
        auto filter_bootstrap(Session const& session, std::vector<corosio::endpoint>& candidates) -> bool {
#ifdef NEXUS_ENABLE_FAKEIP
            if (session.fakeip) {
                std::erase_if(candidates, [&](auto const& ep) {
                    auto address = ep.address();
                    return address.is_v4() ? !dns::validate_fakeip_resolution(*session.fakeip, address.to_v4().to_bytes())
                                           : !dns::validate_fakeip_resolution(*session.fakeip, address.to_v6().to_bytes());
                });
            }
#endif
            return !candidates.empty();
        }
        auto bootstrap_endpoints(Session const& session, DnsResult&& result, bool const* canceled)
            -> std::optional<std::vector<corosio::endpoint>> {
            if (!result || session.closed || (canceled && *canceled) || !filter_bootstrap(session, *result))
                return std::nullopt;
            return std::move(*result);
        }
        auto resolve_local_bootstrap(Session& session, corosio::io_context& context, std::string name,
            std::uint16_t port, Clock::time_point deadline, void*& operation, void (*&cancel)(void*) noexcept,
            bool const* canceled = nullptr) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
            if (canceled && *canceled) co_return std::nullopt;
            auto result = co_await resolve_local_value<false>(session, context, name, port,
                dns::detail::AddressStrategy::prefer_ipv4, deadline, operation, cancel);
            if (!result && !session.closed && (!canceled || !*canceled))
                notify_dns_exchange_failure(dns_detail::active_dns_routing(session), name, 1, 0, result.error());
            co_return bootstrap_endpoints(session, std::move(result), canceled);
        }
        template<bool Full>
        auto try_resolve_cached(Session& session, std::size_t server_index, std::span<corosio::endpoint const> servers,
            std::string_view name, std::uint16_t port, dns::detail::AddressStrategy family, CachePolicy cache_policy,
            std::optional<dns::ClientSubnet> const& subnet, std::uint32_t rule_scope) -> std::optional<DnsValueResult<Full>> {
            auto const* rp = dns_detail::active_dns_routing(session);
            if (!session.dns || !rp || session.closed || server_index >= rp->servers.size() || !rp->servers[server_index].port) return std::nullopt;
            if (subnet && !dns::valid_client_subnet(*subnet)) return std::unexpected(dns::detail::ResolveError::state);
            auto const& routing = *rp;
            auto disable = cache_policy.value_or(dns::detail::FamilyCachePolicy{routing.disable_cache, routing.disable_cache});
            auto types = dns::detail::address_types(family);
            auto count = dns::detail::address_type_count(family);
            for (unsigned i = 0; i < count; ++i) if (disable[types[i] == 1 ? 0 : 1]) return std::nullopt;
            corosio::endpoint upstream; bool found_up = false;
            for (auto const& ep : servers) if (valid_destination(ep)) { upstream = ep; found_up = true; break; }
            if (!found_up) return std::nullopt;
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
            auto now_ms = ms < 0 ? std::uint64_t{0} : static_cast<std::uint64_t>(ms);
            dns::detail::AddressAnswers<Full> answers;
            auto neg_err = [](dns::NegativeKind k) noexcept {
                return k == dns::NegativeKind::name_not_found ? dns::detail::ResolveError::name_not_found : dns::detail::ResolveError::no_data;
            };
            if (!session.dns->coordinator || !session.dns->reader) return std::nullopt;
            auto view = dns_detail::active_dns_view(session, server_index, upstream, subnet, rule_scope);
            if (!view) return std::nullopt;
            for (unsigned i = 0; i < count; ++i) {
                auto hit = session.dns->cache.lookup_fresh(dns::CacheKey{*view, std::string(name), types[i]}, now_ms, *session.dns->reader);
                if (!hit || !*hit) return std::nullopt;
                auto& entry = **hit;
                std::expected<dns::AddressAnswer, dns::detail::ResolveError> step = std::unexpected(dns::detail::ResolveError::state);
                if (entry.answer) step = std::move(*entry.answer);
                else if (entry.negative) step = std::unexpected(neg_err(*entry.negative));
                else return std::nullopt;
                if (auto added = answers.add(std::move(step)); !added) return std::unexpected(added.error());
            }
            auto finished = answers.finish();
            if (!finished) return std::unexpected(finished.error());
            if constexpr (Full) return std::move(*finished);
            else return endpoints(*finished, port);
        }

        template<bool Full>
        auto query_server(Session& session, corosio::io_context& context, std::size_t server_index,
                          std::span<corosio::endpoint const> servers, std::string const& name, std::uint16_t port,
                          dns::detail::AddressStrategy family, Clock::time_point deadline,
                          void*& dns_operation, void (*&cancel_dns)(void*) noexcept,LocalSnapshotRef retained=nullptr,CachePolicy cache_policy={},
                          std::optional<dns::ClientSubnet> subnet={}, std::uint32_t rule_scope=0) -> capy::task<DnsValueResult<Full>> {
            if (Clock::now()>=deadline) co_return std::unexpected(dns::detail::ResolveError::timeout);
            if (session.closed) co_return std::unexpected(dns::detail::ResolveError::canceled);
            if (cancel_dns) co_return std::unexpected(dns::detail::ResolveError::state);
            if (auto cached = try_resolve_cached<Full>(session, server_index, servers, name, port, family, cache_policy, subnet, rule_scope))
                co_return std::move(*cached);
            auto const* rp = dns_detail::active_dns_routing(session);
            if (!session.dns || !rp || server_index >= rp->servers.size()) co_return std::unexpected(dns::detail::ResolveError::state);
            auto const& routing = *rp;
            auto const& server = routing.servers[server_index];
            auto const& protection = dns_detail::active_dns_protection(session, server_index);
            if (!server.port) {
                co_return co_await resolve_local_value<Full>(session,context,name,port,family,deadline,dns_operation,cancel_dns,retained,cache_policy,subnet,rule_scope);
            }
            for (auto const& upstream : servers) {
                if (!valid_destination(upstream)) continue;
                if (!session.dns->coordinator || !session.dns->reader)
                    co_return std::unexpected(dns::detail::ResolveError::state);
                auto view=dns_detail::active_dns_view(session,server_index,upstream,subnet,rule_scope);
                std::uint64_t active_view=0;
                bool bypass_cache=routing.disable_cache;
                auto effective_policy=cache_policy;
                if (view) active_view=*view;
                else if (view.error()==dns_shared::ViewRegistry::Error::limit) {
                    bypass_cache=true;
                    effective_policy=dns::detail::FamilyCachePolicy{true,true};
                } else co_return std::unexpected(view.error()==dns_shared::ViewRegistry::Error::allocation
                    ? dns::detail::ResolveError::limit : dns::detail::ResolveError::state);
                using Resolver=dns_shared::CoordinatorQuery;
                bool opt = !bypass_cache && session.dns->optimistic && (!session.route_snapshot || !session.route_snapshot->dns_runtime || routing.optimistic_cache_seconds != 0);
                Resolver operation(*session.dns->coordinator,&*session.dns->reader,coordinated_strategy(family),server.tcp,
                    bypass_cache,routing.edns,opt,effective_policy,subnet,protection);
                struct Registration {
                    void*& operation; void (*&cancel)(void*) noexcept;
                    ~Registration() { cancel=nullptr; operation=nullptr; }
                } registration{dns_operation,cancel_dns};
                dns_operation=&operation;
                cancel_dns=[](void* pointer) noexcept { static_cast<Resolver*>(pointer)->cancel(); };
                auto resolved=co_await [&] {
                    if constexpr (Full) return operation.resolve_answer(upstream,active_view,name,deadline);
                    else return operation.resolve_native(upstream,active_view,name,deadline);
                }();
                if (session.closed) co_return std::unexpected(dns::detail::ResolveError::canceled);
                if (!resolved) { if (resolved.error()==dns::detail::ResolveError::transport) continue; co_return std::unexpected(resolved.error()); }
                if constexpr (Full) co_return std::move(*resolved); else co_return endpoints(*resolved,port);
            }
            co_return std::unexpected(dns::detail::ResolveError::transport);
        }
        template<bool Full>
        auto resolve_dns_value(Session& session, corosio::io_context& context, std::size_t selected,
                         std::string name, std::uint16_t port, dns::detail::AddressStrategy family, Clock::time_point deadline,
                         void*& dns_operation, void (*&cancel_dns)(void*) noexcept, bool const* canceled=nullptr,LocalSnapshotRef retained=nullptr,CachePolicy cache_policy={},
                         std::optional<dns::ClientSubnet> subnet={}, std::uint32_t rule_scope=0) -> capy::task<DnsValueResult<Full>> {
            auto const* rp = dns_detail::active_dns_routing(session);
            if (!session.dns || !rp || selected >= rp->servers.size()) co_return std::unexpected(dns::detail::ResolveError::state);
            auto const& routing = *rp;
            if (!routing.servers[selected].resolver) {
                if (canceled && *canceled) co_return std::unexpected(dns::detail::ResolveError::canceled);
                if (routing.servers[selected].port) {
                    auto ep = dns_detail::active_dns_endpoint(session, selected); std::span<corosio::endpoint const> one(&ep, 1);
                    if (!cancel_dns && Clock::now() < deadline)
                        if (auto cached = try_resolve_cached<Full>(session, selected, one, name, port, family, cache_policy, subnet, rule_scope))
                            co_return std::move(*cached);
                    co_return co_await query_server<Full>(session,context,selected,one,name,port,family,deadline,dns_operation,cancel_dns,retained,cache_policy,subnet,rule_scope);
                }
                co_return co_await query_server<Full>(session,context,selected,{},name,port,family,deadline,dns_operation,cancel_dns,retained,cache_policy,subnet,rule_scope);
            }
            auto servers = co_await dns_detail::resolve_server_chain(session, context, routing, selected,
                deadline, dns_operation, cancel_dns, canceled, retained);
            if (!servers) co_return std::unexpected(servers.error());
            co_return co_await query_server<Full>(session,context,selected,*servers,name,port,family,deadline,dns_operation,cancel_dns,retained,cache_policy,subnet,rule_scope);
        }
    }

    namespace dns_detail {
        auto resolve_server_chain(Session& session, corosio::io_context& context, DnsRouting const& routing,
            std::size_t selected, Clock::time_point deadline, void*& operation, void (*&cancel)(void*) noexcept,
            bool const* canceled, LocalSnapshotRef retained) -> capy::task<DnsResult> {
            using Error = dns::detail::ResolveError;
            std::vector<std::size_t> chain;
            auto current = selected;
            while (auto resolver = routing.servers[current].resolver) {
                chain.push_back(current);
                current = *resolver;
            }
            corosio::endpoint root;
            std::span<corosio::endpoint const> upstreams;
            if (routing.servers[current].port) {
                root = active_dns_endpoint(session, current);
                upstreams = {&root, 1};
            }
            std::vector<corosio::endpoint> candidates;
            for (auto index : chain | std::views::reverse) {
                if (session.closed || (canceled && *canceled)) co_return std::unexpected(Error::canceled);
                auto const& next = routing.servers[index];
                auto resolved = co_await query_server<false>(session, context, current, upstreams, next.host,
                    next.port, strategy(session), deadline, operation, cancel, retained);
                if (session.closed || (canceled && *canceled)) co_return std::unexpected(Error::canceled);
                if (!resolved) co_return std::unexpected(resolved.error());
                if (!filter_bootstrap(session, *resolved)) co_return std::unexpected(Error::policy_rejected);
                candidates = std::move(*resolved);
                upstreams = candidates;
                current = index;
            }
            co_return candidates;
        }
        auto resolve_dns_full(Session& s, corosio::io_context& ctx, std::size_t sel, std::string name, std::uint16_t port,
            dns::detail::AddressStrategy fam, Clock::time_point dl, void*& op, void (*&can)(void*) noexcept, bool const* cxl,
            LocalSnapshotRef ret, dns::detail::FamilyCachePolicy cp, std::optional<dns::ClientSubnet> sub, std::uint32_t sc)
            -> capy::task<std::expected<dns::AddressAnswer, dns::detail::ResolveError>> {
            return resolve_dns_value<true>(s, ctx, sel, std::move(name), port, fam, dl, op, can, cxl, ret, cp, sub, sc);
        }
    }
    auto Session::dns_rules() const noexcept -> std::span<policy::DnsRule const> {
        if (route_snapshot && route_snapshot->dns_disabled) return {};
        return (route_snapshot && route_snapshot->dns) ? route_snapshot->dns->rules : dns ? std::span<policy::DnsRule const>(dns->routing.rules) : std::span<policy::DnsRule const>{};
    }
    auto Session::dns_requirements() const noexcept -> policy::DnsContextRequirements {
        if (route_snapshot && route_snapshot->dns_disabled) return {};
        return (route_snapshot && route_snapshot->dns) ? route_snapshot->dns->context : dns ? dns->context : policy::DnsContextRequirements{};
    }

    static auto resolve_destination_policy(Session& session,corosio::io_context& context,std::string name,std::uint16_t port,
        Clock::time_point deadline,policy::DnsContext input,void*& operation,
        void (*&cancel)(void*) noexcept,bool const* canceled=nullptr,std::optional<std::size_t> view_final={},
        ResolveOverride ov={}) -> capy::task<DnsResult> {
        if (session.closed || (canceled && *canceled)) co_return std::unexpected(dns::detail::ResolveError::canceled);
        if (Clock::now()>=deadline) co_return std::unexpected(dns::detail::ResolveError::timeout);
        auto family=dns_detail::to_address_strategy(ov.strategy,strategy(session));
        auto types=dns::detail::address_types(family);
        auto count=dns::detail::address_type_count(family);
        auto const* routing_ptr=dns_detail::active_dns_routing(session);
        if (!session.dns || !routing_ptr) {
            auto r=co_await resolve_local_value<false>(session,context,name,port,family,deadline,operation,cancel);
            if (!r && !session.closed && (!canceled || !*canceled))
                notify_dns_exchange_failure(routing_ptr,name,types[0],0,r.error());
            co_return r;
        }
        session.fill_dns_context(input);
        auto const& routing=*routing_ptr;
        StackDnsContextScratch dns_ctx_scratch;
        std::shared_ptr<dns::LocalSnapshot const> ctx_local_snapshot;
        if (session.dns_requirements().dns_context && (!input.dns_server_addresses || !input.dns_search_domains)) {
            if (session.local_dns) ctx_local_snapshot=session.local_dns->source.acquire();
            dns_ctx_scratch.populate(input,routing,ctx_local_snapshot ? &ctx_local_snapshot->config : nullptr);
        }
        if (ov.server) {
            if (*ov.server>=routing.servers.size()) co_return std::unexpected(dns::detail::ResolveError::state);
            CachePolicy cache_policy;
            if (ov.disable_cache) cache_policy=dns::detail::FamilyCachePolicy{*ov.disable_cache,*ov.disable_cache};
            if (!cancel && !routing.servers[*ov.server].resolver && routing.servers[*ov.server].port) {
                auto ep = dns_detail::active_dns_endpoint(session, *ov.server);
                if (auto cached = try_resolve_cached<false>(session, *ov.server, std::span(&ep, 1), name, port, family, cache_policy, ov.client_subnet, 0))
                    co_return std::move(*cached);
            }
            auto r=co_await resolve_dns_value<false>(session,context,*ov.server,name,port,family,deadline,
                operation,cancel,canceled,nullptr,cache_policy,ov.client_subnet);
            if (!r && !session.closed && (!canceled || !*canceled))
                notify_dns_exchange_failure(&routing,name,types[0],*ov.server,r.error());
            co_return r;
        }
#ifdef NEXUS_DNS_RESPONSE
        auto has_response=session.route_snapshot && session.route_snapshot->dns ?
            session.route_snapshot->dns->has_response_program : session.dns->has_response_program;
        if (has_response) {
            for (unsigned i=0;i<count;++i) if (policy::dns_preflight_reject(session.dns_rules(),name,types[i],input))
                co_return std::unexpected(dns::detail::ResolveError::policy_rejected);
            co_return co_await dns_detail::resolve_response_program(session,context,name,port,family,deadline,input,operation,cancel,canceled,view_final,{},ov);
        }
#endif
        auto select=[&](std::uint16_t type) {
            return policy::select_question_dns_action(session.dns_rules(),name,type,view_final.value_or(routing.final),routing.disable_cache,input);
        };
        auto first=select(types[0]);
        auto second=count==2 ? select(types[1]) : first;
        if (first.action==policy::DnsAction::reject || second.action==policy::DnsAction::reject)
            co_return std::unexpected(dns::detail::ResolveError::policy_rejected);
        if (first.action!=policy::DnsAction::route || second.action!=policy::DnsAction::route)
            co_return std::unexpected(dns::detail::ResolveError::state);
        if (!ov.strategy && first.strategy) {
            if (count==1 || first.strategy==second.strategy) {
                auto reordered=dns_detail::to_address_strategy(first.strategy,family);
                if (reordered!=family) {
                    auto old_first=types[0];
                    auto old_count=count;
                    family=reordered;
                    types=dns::detail::address_types(family);
                    count=dns::detail::address_type_count(family);
                    if (old_count==2 && types[0]!=old_first) std::swap(first,second);
                    else if (old_count==1) {
                        if (count==2) {
                            if (types[0]==old_first) second=select(types[1]);
                            else { second=first; first=select(types[0]); }
                        } else {
                            first=select(types[0]);
                            second=first;
                        }
                        if (first.action==policy::DnsAction::reject || second.action==policy::DnsAction::reject)
                            co_return std::unexpected(dns::detail::ResolveError::policy_rejected);
                        if (first.action!=policy::DnsAction::route || second.action!=policy::DnsAction::route)
                            co_return std::unexpected(dns::detail::ResolveError::state);
                    }
                    if (count==1) second=first;
                }
            }
        }
        auto want=[&](std::uint16_t qt,policy::DnsDecision const& dec) {
            auto st=ov.strategy ? ov.strategy : dec.strategy;
            if (!st) return true;
            return !((*st==rules::DnsRuleStrategy::ipv4_only && qt==28) ||
                     (*st==rules::DnsRuleStrategy::ipv6_only && qt==1));
        };
        if (count==2) {
            bool w0=want(types[0],first), w1=want(types[1],second);
            if (!w0 && !w1) co_return std::unexpected(dns::detail::ResolveError::no_data);
            if (!w0) {
                types[0]=types[1]; first=second; count=1;
                family=types[0]==1 ? dns::detail::AddressStrategy::ipv4_only : dns::detail::AddressStrategy::ipv6_only;
            } else if (!w1) {
                count=1; second=first;
                family=types[0]==1 ? dns::detail::AddressStrategy::ipv4_only : dns::detail::AddressStrategy::ipv6_only;
            }
        } else if (!want(types[0],first)) {
            co_return std::unexpected(dns::detail::ResolveError::no_data);
        }
        // Keep local search, hosts and ordinary same-server dual lookups as
        // one operation. Different routes must expose their canonical names
        // before their independently resolved families may be combined.
        dns::detail::FamilyCachePolicy cache_policy{};
        cache_policy[types[0]==1 ? 0 : 1]=ov.disable_cache.value_or(first.disable_cache);
        if (count==2) cache_policy[types[1]==1 ? 0 : 1]=ov.disable_cache.value_or(second.disable_cache);
        constexpr std::uint32_t scope0 = 0u, scope1 = 0u;
        if (count==1 || first.server==second.server) {
            if (!cancel && !routing.servers[first.server].resolver && routing.servers[first.server].port) {
                auto ep = dns_detail::active_dns_endpoint(session, first.server);
                if (auto cached = try_resolve_cached<false>(session, first.server, std::span(&ep, 1), name, port, family, cache_policy, ov.client_subnet, scope0))
                    co_return std::move(*cached);
            }
            auto r=co_await resolve_dns_value<false>(session,context,first.server,name,port,family,deadline,
                operation,cancel,canceled,nullptr,cache_policy,ov.client_subnet,scope0);
            if (!r && !session.closed && (!canceled || !*canceled))
                notify_dns_exchange_failure(&routing,name,types[0],first.server,r.error());
            co_return r;
        }
        auto uses_local=[&](std::size_t server) {
            while (routing.servers[server].resolver) server=*routing.servers[server].resolver;
            return !routing.servers[server].port;
        };
        // Capture before either question suspends, including a local
        // dependency needed only by the second question's bootstrap chain.
        std::shared_ptr<dns::LocalSnapshot const> snapshot;
        if (uses_local(first.server) || uses_local(second.server)) {
            if (!session.local_dns) co_return std::unexpected(dns::detail::ResolveError::state);
            snapshot=session.local_dns->source.acquire();
            if (!snapshot) co_return std::unexpected(dns::detail::ResolveError::state);
        }
        dns::detail::AddressAnswers<false> answers;
        for (unsigned i=0;i<count;++i) {
            auto selected=i ? second.server : first.server;
            auto sc=i ? scope1 : scope0;
            auto one=types[i]==1 ? dns::detail::AddressStrategy::ipv4_only : dns::detail::AddressStrategy::ipv6_only;
            auto result=co_await resolve_dns_value<true>(session,context,selected,name,port,one,deadline,
                operation,cancel,canceled,snapshot ? &snapshot : nullptr,cache_policy,ov.client_subnet,sc);
            if (!result && !session.closed && (!canceled || !*canceled))
                notify_dns_exchange_failure(&routing,name,types[i],selected,result.error());
            auto added=answers.add(std::move(result));
            if (!added) co_return std::unexpected(added.error());
        }
        auto result=answers.finish();
        if (!result) co_return std::unexpected(result.error());
        co_return dns_detail::endpoints(*result,port);
    }

    auto resolve_destination(Session& session,corosio::io_context& context,std::string name,std::uint16_t port,
        Clock::time_point deadline,policy::DnsContext input,ResolveOverride ov) -> capy::task<DnsResult> {
        return resolve_destination_policy(session,context,std::move(name),port,deadline,input,session.dns_operation,session.cancel_dns,nullptr,{},ov);
    }
    auto resolve_local(Session& session, corosio::io_context& context, std::string name, std::uint16_t port,
                       Clock::time_point deadline) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
        return resolve_local_bootstrap(session, context, std::move(name), port, deadline, session.dns_operation, session.cancel_dns);
    }
    auto resolve_local_owned(Session& session, corosio::io_context& context, DnsSlot& slot, std::string name,
                             std::uint16_t port, Clock::time_point deadline) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
        return resolve_local_bootstrap(session, context, std::move(name), port, deadline, slot.operation, slot.cancel_operation, &slot.canceled);
    }
    auto resolve_bootstrap_impl(Session& session, corosio::io_context& context, std::size_t selected,
                           std::string name, std::uint16_t port, Clock::time_point deadline,
                           void*& dns_operation, void (*&cancel_dns)(void*) noexcept, bool const* canceled=nullptr) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
        auto const* rp=dns_detail::active_dns_routing(session);
        if (!session.dns || !rp || session.closed || (canceled && *canceled) || selected>=rp->resolver_count()) co_return std::nullopt;
        auto const& routing=*rp;
        if (selected<routing.servers.size()) {
            auto family=strategy(session);
            auto resolved=co_await resolve_dns_value<false>(session,context,selected,name,port,family,deadline,dns_operation,cancel_dns,canceled);
            if (!resolved && !session.closed && (!canceled || !*canceled))
                notify_dns_exchange_failure(&routing,name,dns::detail::address_types(family)[0],selected,resolved.error());
            co_return bootstrap_endpoints(session, std::move(resolved), canceled);
        }
        auto resolved=co_await resolve_destination_policy(session,context,std::move(name),port,deadline,{},dns_operation,cancel_dns,canceled,routing.view_finals[selected-routing.servers.size()]);
        co_return bootstrap_endpoints(session, std::move(resolved), canceled);
    }
    auto resolve_bootstrap(Session& s, corosio::io_context& c, std::size_t sel, std::string n, std::uint16_t p, Clock::time_point d)
        -> capy::task<std::optional<std::vector<corosio::endpoint>>> { return resolve_bootstrap_impl(s,c,sel,std::move(n),p,d,s.dns_operation,s.cancel_dns); }
    auto resolve_bootstrap_owned(Session& s, corosio::io_context& c, DnsSlot& sl, std::size_t sel, std::string n, std::uint16_t p, Clock::time_point d)
        -> capy::task<std::optional<std::vector<corosio::endpoint>>> { return resolve_bootstrap_impl(s,c,sel,std::move(n),p,d,sl.operation,sl.cancel_operation,&sl.canceled); }

    auto Server::resolve_bootstrap_host(std::size_t selected, std::string host, std::uint16_t port, Clock::time_point deadline)
        -> capy::task<std::optional<std::vector<io::endpoint>>> {
        if (!running || !port || host.empty()) co_return std::nullopt;
        auto lease = acquire_session();
        if (!lease) co_return std::nullopt;
        Session session(context);
        attach_session(session, std::move(*lease));
        DnsSlot slot{};
        utility::scope_exit cleanup([&]() noexcept {
            slot.cancel();
            session.close();
        });
        co_return co_await resolve_bootstrap_owned(session, context, slot, selected, std::move(host), port, deadline);
    }
#ifdef NEXUS_DNS_RESPONSE
    auto resolve_destination_race(Session& session,corosio::io_context& context,std::string name,std::uint16_t port,
        Clock::time_point deadline,policy::DnsContext input,std::span<dns::ResponseRaceMode const> modes) -> capy::task<DnsResult> {
        if(session.closed)co_return std::unexpected(dns::detail::ResolveError::canceled);
        if(!session.dns || !dns_detail::active_dns_routing(session) || !port)co_return std::unexpected(dns::detail::ResolveError::state);
        co_return co_await dns_detail::resolve_response_program(session,context,name,port,strategy(session),deadline,input,session.dns_operation,session.cancel_dns,nullptr,{},modes);
    }
#endif
    auto resolve_udp_domain(Session& session, corosio::io_context& context, std::string name,
                            std::uint16_t port, Clock::time_point deadline,net::UdpEndpoint const* source) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
        if (session.closed) co_return std::nullopt;
        // Native SOCKS UDP supplies its admitted datagram peer explicitly; stream-carried UDP uses the immediate stream peer.
        auto stream_source=!source ? source_endpoint(session,session.dns_requirements().source) : std::nullopt;
        if (stream_source) source=&*stream_source;
        policy::DnsContext input{.network=rules::Network::udp};
        if (source) { input.source_port=source->port; input.source_ip_bytes=std::span(source->address).first(source->family==4 ? 4 : 16); }
        auto resolved=co_await resolve_destination(session,context,std::move(name),port,deadline,input);
        if (!resolved || resolved->empty() || resolved->size()>64 || session.closed || Clock::now()>=deadline) co_return std::nullopt;
        co_return std::move(*resolved);
    }

}
