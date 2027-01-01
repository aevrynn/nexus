module relay;
import std;
import net.datagram_frame;
import capy;
import corosio;
import rules;
import relay.dns_state;
import relay.request_backend;
import platform.network_state;
import platform.socket_options;

namespace relay {
    struct SharedOutboundContextLease {
        SharedOutboundsHandle table;
        std::vector<Server const*> servers;
        TcpSocketOptions direct_options;
#ifdef NEXUS_ENABLE_FAKEIP
        std::shared_ptr<dns::FakeIpShared> fakeip;
        std::uint64_t fakeip_view = 0;
#endif
        std::vector<std::uint32_t> order;
        bool stopping = false;
        bool stopped = false;
    };

    namespace {
        class OutboundContextRegistry final : public capy::execution_context::service {
            auto shutdown() noexcept -> void override { entries.clear(); }
        public:
            std::vector<std::shared_ptr<SharedOutboundContextLease>> entries;
            explicit OutboundContextRegistry(capy::execution_context&) noexcept {}
            auto find(SharedOutbounds const* key) noexcept -> std::shared_ptr<SharedOutboundContextLease> {
                for (auto const& e : entries)
                    if (e && e->table.get() == key && !e->stopped) return e;
                return {};
            }
            auto erase(SharedOutboundContextLease const* lease) noexcept -> void {
                std::erase_if(entries, [lease](auto const& e) { return e.get() == lease; });
            }
        };

        auto prewarm_allowed_for(Server const* srv, std::vector<TunnelFactory> const* factories,
            std::size_t factory_index, DnsState* fallback_dns) noexcept -> bool {
            if (!srv || !factories) return true;
            auto snapshot=srv->current_route_snapshot();
            if (!snapshot) return true;
            auto matches_chain=[&](std::size_t root) noexcept -> bool {
                auto candidate=std::optional{root};
                for (std::size_t hops=0;candidate && *candidate<factories->size() && hops<factories->size();++hops) {
                    if (*candidate==factory_index) return true;
                    candidate=(*factories)[*candidate].detour;
                }
                return false;
            };
            auto matches_outbound=[&](std::size_t root) noexcept -> bool {
                auto const& dist=snapshot->matcher.distribution();
                auto const physical=dist ? dist->physical_count : (2+factories->size());
                if (root<2) return false;
                if (root<physical) return root-2<factories->size() && matches_chain(root-2);
                if (!dist) return false;
                auto const n_groups=dist->groups.size();
                auto const start_g=root-physical;
                if (start_g>=n_groups) return false;
                if (n_groups<=512) {
                    std::bitset<512> seen_group{};
                    std::array<std::size_t,512> stack{};
                    std::size_t sp=0;
                    seen_group.set(start_g);
                    stack[sp++]=start_g;
                    while (sp) {
                        auto g=stack[--sp];
                        for (auto member : dist->groups[g]) {
                            if (member<2) continue;
                            if (member<physical) {
                                if (member-2<factories->size() && matches_chain(member-2)) return true;
                            } else if (auto mg=member-physical; mg<n_groups && !seen_group.test(mg)) {
                                seen_group.set(mg);
                                stack[sp++]=mg;
                            }
                        }
                    }
                    return false;
                }
                try {
                    std::vector<std::uint8_t> seen_group(n_groups,0);
                    std::vector<std::size_t> stack;
                    stack.reserve(std::min<std::size_t>(n_groups,64));
                    seen_group[start_g]=1;
                    stack.push_back(start_g);
                    while (!stack.empty()) {
                        auto g=stack.back();
                        stack.pop_back();
                        for (auto member : dist->groups[g]) {
                            if (member<2) continue;
                            if (member<physical) {
                                if (member-2<factories->size() && matches_chain(member-2)) return true;
                            } else if (auto mg=member-physical; mg<n_groups && !seen_group[mg]) {
                                seen_group[mg]=1;
                                stack.push_back(mg);
                            }
                        }
                    }
                    return false;
                } catch (...) {
                    return true;
                }
            };
            if (snapshot->dns_transports) {
                for (auto const& outbound : snapshot->dns_transports->outbounds)
                    if (outbound && matches_outbound(*outbound)) return true;
            } else if (!snapshot->dns_disabled) {
                auto const* active_routing = snapshot->dns_runtime ? &snapshot->dns_runtime->routing :
                    (fallback_dns ? &fallback_dns->routing : nullptr);
                if (active_routing && std::ranges::any_of(active_routing->servers, &DnsServer::proxy_detour))
                    return true;
            }
            auto const& runtime=snapshot->matcher.runtime_mode() ? snapshot->matcher.runtime_mode() : srv->get_runtime_mode();
            if (runtime) {
                auto mode=runtime->mode.load(std::memory_order_acquire);
                if (mode==rules::RouteMode::global)
                    return matches_outbound(runtime->global_outbound.load(std::memory_order_acquire));
                if (mode==rules::RouteMode::direct) return false;
            }
            if (!snapshot->tunnel_references) return true;
            auto const& referenced=*snapshot->tunnel_references;
            auto limit=std::min(factories->size(),referenced.size());
            for (std::size_t index=0;index<limit;++index)
                if (referenced.test(index) && matches_chain(index)) return true;
            return false;
        }
    }

    // Pooled connections can outlive the listener that created the worker.
    // Resolve live state from the lease once per dial, never through a stale owner.
    auto OutboundContext::init_session(Session& session, bool inherit_direct) const noexcept -> void {
        session.tunnel_factories = factories;
        session.direct_tcp_options = inherit_direct ? direct_options : nullptr;
        if (shared_lease) {
            for (auto const* server : shared_lease->servers) {
                if (!server) continue;
                if (!session.dns) session.dns = server->dns.get();
                if (!session.local_dns) session.local_dns = server->local_dns.get();
                if (!session.route_snapshot) session.route_snapshot = server->current_route_snapshot();
                if (session.dns && session.local_dns && session.route_snapshot) break;
            }
#ifdef NEXUS_ENABLE_FAKEIP
            session.fakeip = shared_lease->fakeip.get();
            session.fakeip_view = shared_lease->fakeip_view;
#endif
        } else {
            session.dns = dns;
            session.local_dns = local_dns;
            if (!owner) return;
            session.route_snapshot = owner->current_route_snapshot();
#ifdef NEXUS_ENABLE_FAKEIP
            session.fakeip = owner->fakeip.get();
            session.fakeip_view = owner->fakeip_view;
#endif
        }
#ifdef NEXUS_ENABLE_FAKEIP
        if (auto const& snap = session.route_snapshot; snap && snap->dns && snap->dns->view)
            session.fakeip_view = *snap->dns->view;
#endif
    }

    auto OutboundContext::prewarm_allowed() const noexcept -> bool {
        if (shared_lease) {
            if (shared_lease->servers.empty()) return false;
            for (auto const* s : shared_lease->servers)
                if (prewarm_allowed_for(s, factories, factory_index, s ? s->dns.get() : nullptr)) return true;
            return false;
        }
        return prewarm_allowed_for(owner, factories, factory_index, dns);
    }
    PacketTunnel::~PacketTunnel()=default;
    auto PacketTunnel::transport() const noexcept -> net::PacketTransport {
        return tunnel_ ? tunnel_->packet_transport() : net::PacketTransport{};
    }
    auto PacketTunnel::fixed_peer() const noexcept -> bool {
        return fixed_peer_;
    }
    auto PacketTunnel::connection_deadline(Clock::time_point limit) const noexcept -> Clock::time_point {
        return std::min(limit,Clock::now()+timeout_);
    }
    auto PacketTunnel::connect(Clock::time_point deadline) -> capy::task<PacketConnectResult> {
        return connect_until(connection_deadline(deadline));
    }
    auto PacketTunnel::connect(net::ProxyAddress peer,Clock::time_point deadline) -> capy::task<PacketConnectResult> {
        return connect_until(peer,connection_deadline(deadline));
    }
    auto PacketTunnel::connect_until(Clock::time_point deadline) -> capy::task<PacketConnectResult> {
        return connect_until(net::ProxyAddress{},deadline);
    }
    auto PacketTunnel::connect_until(net::ProxyAddress peer,Clock::time_point deadline) -> capy::task<PacketConnectResult> {
        if (!tunnel_) co_return PacketConnectResult::failed;
        if (Clock::now()>=deadline) co_return PacketConnectResult::timeout;
        auto result=co_await tunnel_->connect_packets(peer,deadline);
        switch(result) {
        case TunnelConnectResult::connected: co_return PacketConnectResult::connected;
        case TunnelConnectResult::retryable: co_return PacketConnectResult::retryable;
        case TunnelConnectResult::timeout: co_return PacketConnectResult::timeout;
        case TunnelConnectResult::failed: co_return PacketConnectResult::failed;
        }
        co_return PacketConnectResult::failed;
    }
    namespace {
        auto closed_packet_read() -> capy::task<std::expected<std::size_t,std::string>> {
            co_return std::unexpected("packet tunnel closed");
        }
    }
    auto PacketTunnel::send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
        return tunnel_ ? tunnel_->send(bytes) : Session::unavailable_transfer();
    }
    auto PacketTunnel::read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t,std::string>> {
        return tunnel_ ? tunnel_->read(bytes) : closed_packet_read();
    }
    auto PacketTunnel::cancel() noexcept -> void {if(tunnel_)tunnel_->cancel();}
    auto Server::share_outbounds(std::uint64_t config_generation, std::optional<std::size_t> service_outbound)
        -> std::expected<SharedOutboundsHandle, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before sharing outbounds");
        if (shared_outbounds) {
            if (service_outbound && shared_outbounds->service_outbound_index() != service_outbound)
                return std::unexpected("cannot change a published service outbound");
            return shared_outbounds;
        }
        if (borrowed_outbounds) return std::unexpected("cannot share borrowed outbounds");
        if (service_outbound && (*service_outbound < 2 || *service_outbound - 2 >= outbounds.size()))
            return std::unexpected("invalid service outbound index");
        outbounds.shrink_to_fit();
        shared_outbounds = SharedOutboundsHandle(new SharedOutbounds(
            std::move(outbounds), max_bootstrap_index, service_outbound, config_generation, std::move(endpoint_monitors)));
        outbounds.clear();
        return shared_outbounds;
    }

    auto Server::use_shared_outbounds(SharedOutboundsHandle shared) -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing the outbound");
        if (!shared) return std::unexpected("shared outbounds handle is null");
        if (!outbounds.empty() || borrowed_outbounds)
            return std::unexpected("cannot attach shared outbounds when local outbounds are already configured");
        if (auto max_boot = shared->max_bootstrap_index()) {
            if (!dns_routing || *max_boot >= dns_routing->resolver_count())
                return std::unexpected("invalid bootstrap resolver");
            if (!max_bootstrap_index || *max_boot > *max_bootstrap_index) max_bootstrap_index = max_boot;
        }
        shared_outbounds = std::move(shared);
        return {};
    }

    auto Server::has_packet_outbound(std::size_t outbound) const noexcept -> bool {
        auto const& factories=outbound_factories();
        return outbound>=2 && outbound-2<factories.size();
    }
    auto Server::open_stream(Session& session,std::size_t outbound,corosio::endpoint target,Clock::time_point limit)
        -> capy::task<PacketConnectResult> {
        auto const& factories=outbound_factories();
        if(!running || session.closed || session.registry!=&sessions || session.tunnel ||
            outbound<2 || outbound-2>=factories.size() || !valid_destination(target))
            co_return PacketConnectResult::failed;
        auto const& factory=factories[outbound-2];
        auto deadline=std::min(limit,session.started+std::chrono::milliseconds(factory.timeout_ms));
        if(Clock::now()>=deadline)co_return PacketConnectResult::timeout;
        session.tunnel=factory(session,context,false);
        if(!session.tunnel)co_return PacketConnectResult::failed;
        auto result=co_await session.tunnel->connect_until(target,deadline);
        if(result==TunnelConnectResult::connected && !session.closed)co_return PacketConnectResult::connected;
        if(!session.closed) session.record_dial_failure(outbound);
        session.tunnel->cancel();
        session.tunnel={};
        if(result==TunnelConnectResult::timeout)co_return PacketConnectResult::timeout;
        if(result==TunnelConnectResult::retryable)co_return PacketConnectResult::retryable;
        co_return PacketConnectResult::failed;
    }
    auto Server::open_packet_tunnel(Session& session,std::size_t outbound) -> std::unique_ptr<PacketTunnel> {
        if (!running || session.closed || session.registry!=&sessions || outbound<2) return {};
        auto const& factories=outbound_factories();
        auto index=outbound-2;
        if (index>=factories.size()) return {};
        auto tunnel=factories[index](session,context,false);
        if (!tunnel || tunnel->packet_transport().kind==net::PacketTransportKind::none) return {};
        return std::unique_ptr<PacketTunnel>(new PacketTunnel(
            std::move(tunnel), std::chrono::milliseconds(factories[index].timeout_ms), factories[index].packet_fixed_peer));
    }
    auto Server::start_outbound_contexts() -> bool {
        if (outbound_contexts_started) return false;
        outbound_contexts_started=true;
        owns_shared_outbound_stop=false;
        active_shared_lease.reset();
        auto const& factories=outbound_factories();
        auto compute_order = [&](std::vector<std::uint32_t>& out) -> bool {
            out.clear();
            out.reserve(factories.size());
            std::vector<std::uint8_t> marks(factories.size(),0);
            auto visit=[&](auto&& self,std::size_t index) -> bool {
                if(index>=factories.size() || marks[index]==1)return false;
                if(marks[index]==2)return true;
                marks[index]=1;
                if(factories[index].detour && !self(self,*factories[index].detour))return false;
                marks[index]=2;out.push_back(static_cast<std::uint32_t>(index));return true;
            };
            for(std::size_t index=0;index<factories.size();++index)if(!visit(visit,index))return false;
            return true;
        };
        if (shared_outbounds) {
            auto& reg = context.use_service<OutboundContextRegistry>();
            if (auto existing = reg.find(shared_outbounds.get()); existing && !existing->stopping) {
                existing->servers.push_back(this);
#ifdef NEXUS_ENABLE_FAKEIP
                if (!existing->fakeip && fakeip) {
                    existing->fakeip = fakeip;
                    existing->fakeip_view = fakeip_view;
                }
#endif
                active_shared_lease = std::move(existing);
                outbound_context_order = active_shared_lease->order;
                return true;
            }
            if (!compute_order(outbound_context_order)) return false;
            auto lease = std::make_shared<SharedOutboundContextLease>();
            lease->table = shared_outbounds;
            lease->servers.push_back(this);
            lease->direct_options = direct_tcp_options;
#ifdef NEXUS_ENABLE_FAKEIP
            lease->fakeip = fakeip;
            lease->fakeip_view = fakeip_view;
#endif
            lease->order = outbound_context_order;
            reg.entries.push_back(lease);
            active_shared_lease = lease;
            OutboundContext environment{context,dns.get(),local_dns.get(),&factories,&lease->direct_options,this,0,lease};
            for(auto idx : lease->order) {
                environment.factory_index=idx;
                auto const& factory=factories[idx];
                if (!factory.start_context) continue;
                TunnelFactory const* detour=factory.detour ? &factories[*factory.detour] : nullptr;
                if (!factory.start_context(environment,detour,factory.detour_direct)) {
                    stop_outbound_contexts();
                    std::erase(reg.entries, lease);
                    active_shared_lease.reset(); outbound_contexts_started=false;
                    return false;
                }
            }
            return true;
        }
        if (!compute_order(outbound_context_order)) { outbound_contexts_started=false; return false; }
        OutboundContext environment{context,dns.get(),local_dns.get(),&factories,&direct_tcp_options,this};
        for(auto idx : outbound_context_order) {
            environment.factory_index=idx;
            auto const& factory=factories[environment.factory_index];
            if (!factory.start_context) continue;
            TunnelFactory const* detour=nullptr;
            if(factory.detour)detour=&factories[*factory.detour];
            if (!factory.start_context(environment,detour,factory.detour_direct)) {
                stop_outbound_contexts();
                outbound_contexts_started=false;
                return false;
            }
        }
        return true;
    }
    auto Server::stop_outbound_contexts(std::optional<Clock::time_point> overall_deadline) noexcept -> void {
        if (plugin_tasks) stop_plugin_tasks(*plugin_tasks);
        if (!outbound_contexts_started) return;
        if (active_shared_lease) {
            std::erase(active_shared_lease->servers, this);
            if (!active_shared_lease->servers.empty()) {
                owns_shared_outbound_stop = false;
                return;
            }
            active_shared_lease->stopping = true;
            owns_shared_outbound_stop = true;
        }
        auto const& factories=outbound_factories();
        auto const& order = active_shared_lease ? active_shared_lease->order : outbound_context_order;
        bool context_broken=false;
        for(std::size_t i=order.size();i>0;--i) {
            auto const& factory=factories[order[i-1]];
            if(factory.stop_context)factory.stop_context(context);
            if(!context_broken && factory.quiesced_context) {
                auto const now=Clock::now();
                auto const step_deadline=overall_deadline ? std::min(now+std::chrono::milliseconds(250),*overall_deadline) : (now+std::chrono::milliseconds(250));
                try {
                    while(!factory.quiesced_context(context) && Clock::now()<step_deadline) {
                        context.restart();(void)context.run_one_until(step_deadline);
                    }
                } catch (...) { context_broken=true; }
            }
        }
    }
    auto network_affects_outbound(TunnelFactory const* leaf, std::span<TunnelFactory const> factories,
        platform::SocketBinding const& direct, platform::network::Snapshot const* prev,
        platform::network::Snapshot const* curr) noexcept -> bool {
        if (!prev || !curr) return true;
        platform::network::EgressResetScope scope{};
        if (leaf) {
            for (std::size_t hops = 0; hops < factories.size() && leaf->detour && *leaf->detour < factories.size(); ++hops)
                leaf = &factories[*leaf->detour];
            auto const& pin = leaf->pinned_egress;
            if (pin.pinned()) {
                if (pin.network_namespace() || pin.routing_mark_only()) return false;
                scope.bind_interface = pin.interface_name();
                scope.interface_index = pin.interface_index();
            } else if (!leaf->detour_direct) return true;
        }
        if (!scope.bound_to_link()) {
            scope.bind_interface = direct.interface_name();
            scope.interface_index = direct.interface_index;
            scope.routing_mark = direct.routing_mark.value_or(0);
            scope.network_namespace = direct.network_namespace;
            scope.auto_detect_interface = direct.auto_detect_interface;
            if (!scope.bound_to_link()) return scope.watches_host();
        }
        try { return platform::network::egress_scope_changed(*prev, *curr, scope); }
        catch (...) { return false; }
    }

    auto Server::reap_outbound_contexts(platform::network::Change const& change) noexcept -> void {
        if (!outbound_contexts_started) return;
        auto* prev = change.previous.get();
        auto* curr = change.current.get();
        auto const& factories = outbound_factories();
        auto const& order = active_shared_lease ? active_shared_lease->order : outbound_context_order;
        for (auto idx : order) {
            auto const& factory = factories[idx];
            if (!factory.reap_context && !(curr && factory.network_change)) continue;
            if (!network_affects_outbound(&factory, factories, direct_tcp_options.binding, prev, curr)) continue;
            if (curr && factory.network_change) factory.network_change(change.id);
            if (factory.reap_context) factory.reap_context(context, curr ? ReclaimReason::network : ReclaimReason::memory);
        }
    }
    auto Server::outbound_contexts_quiesced() const noexcept -> bool {
        if (!outbound_contexts_started) return true;
        if (active_shared_lease && !owns_shared_outbound_stop) return true;
        auto const& factories=outbound_factories();
        auto const& order = active_shared_lease ? active_shared_lease->order : outbound_context_order;
        for(auto idx : order) {
            auto const& factory=factories[idx];
            if(factory.quiesced_context && !factory.quiesced_context(context)) return false;
        }
        return true;
    }
    auto Server::finish_outbound_contexts() noexcept -> void {
        plugin_tasks.reset();
        if (!outbound_contexts_started) return;
        if (active_shared_lease) {
            if (owns_shared_outbound_stop) {
                auto const& factories=outbound_factories();
                auto const& order = active_shared_lease->order;
                for(std::size_t i=order.size();i>0;--i) {
                    auto const& factory=factories[order[i-1]];
                    if(factory.finish_context)factory.finish_context(context);
                }
                active_shared_lease->stopped = true;
                if (auto* reg = context.find_service<OutboundContextRegistry>())
                    reg->erase(active_shared_lease.get());
            }
            active_shared_lease.reset();
            owns_shared_outbound_stop = false;
            outbound_context_order.clear();
            outbound_contexts_started = false;
            return;
        }
        auto const& factories=outbound_factories();
        for(std::size_t i=outbound_context_order.size();i>0;--i) {
            auto const& factory=factories[outbound_context_order[i-1]];
            if(factory.finish_context)factory.finish_context(context);
        }
        outbound_context_order.clear();outbound_contexts_started=false;
    }
}
