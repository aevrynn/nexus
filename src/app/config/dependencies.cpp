module config;
import std;
import config.kdl_common;
import platform.ip_address;
import rules;
namespace config {
    auto validate_certificate_providers(Config&) -> std::expected<void, std::string>;
    auto make_outbound_distribution(Config const& config, std::string_view direct,
                                    std::optional<std::string> const& block)
        -> std::shared_ptr<rules::OutboundDistribution const>;
    auto bind_indexed_dependencies(Config&, std::string_view, std::optional<std::string> const&)
        -> std::expected<void, std::string>;
    auto detour_supports_udp(Config const&, std::size_t) noexcept -> bool;
    static auto populate_physical_index(Config& config,std::string_view direct,std::optional<std::string> const& block) -> void {
        config.physical_index.clear();
        config.physical_index.reserve(1 + std::size_t{block.has_value()} + config.tunnel_count());
        config.physical_index.try_emplace(direct, std::uint32_t{0});
        if (block) config.physical_index.emplace(*block, std::uint32_t{1});
        std::uint32_t idx = 2;
        config.visit_outbound_lists([&](auto const& entries, std::string_view) {
            for (auto const& e : entries) config.physical_index.emplace(e.name, idx++);
            return true;
        });
        for (auto const& ep : config.endpoints)
            if (ep.is_routable()) config.physical_index.emplace(ep.name, idx++);
    }
    static auto populate_selector_index(Config& config) -> void {
        config.selector_index.clear();
        config.selector_index.reserve(config.selectors.size());
        for (std::uint32_t i = 0; i < config.selectors.size(); ++i)
            config.selector_index.emplace(config.selectors[i].name, i);
    }
    auto find_selector(Config const& config, std::string_view name) noexcept -> OutboundSelector const* {
        auto index = selector_index(config, name);
        return index ? &config.selectors[*index] : nullptr;
    }
    static auto physical_outbound_index(Config const& config,std::string_view direct,std::optional<std::string> const& block,std::string_view name)
        -> std::optional<std::size_t> {
        if (name==direct) return 0;
        if (block && name==*block) return 1;
        auto expected = 1 + std::size_t{block.has_value()} + config.tunnel_count();
        if (config.physical_index.size() == expected && config.physical_index.contains(direct)) {
            auto it = config.physical_index.find(name);
            return it == config.physical_index.end() ? std::nullopt : std::optional<std::size_t>{it->second};
        }
        // Partial manifests and manually constructed Config values may lack an index.
        std::size_t index = 2;
        if (!config.visit_outbound_lists([&](auto const& entries, std::string_view) {
                for (auto const& entry : entries) {
                    if (entry.name == name) return false;
                    ++index;
                }
                return true;
            })) return index;
        for (auto const& ep : config.endpoints) {
            if (!ep.is_routable()) continue;
            if (ep.name == name) return index;
            ++index;
        }
        return {};
    }
    auto selected_outbound(Config const& config,std::string_view name) noexcept -> std::string_view {
        auto const* group=find_selector(config,name);
        return !group ? name : std::string_view(group->selected_leaf);
    }
    auto outbound_index(Config const& config,std::string_view direct,std::optional<std::string> const& block,
        std::string_view name) -> std::optional<std::size_t> {
        return physical_outbound_index(config,direct,block,selected_outbound(config,name));
    }
    auto configured_outbound_index(Config const& config,std::string_view name) -> std::optional<std::size_t> {
        return outbound_index(config,config.direct_outbound_name,config.block_outbound_name,name);
    }
    auto pick_initial_udp_member(Config const&, OutboundSelector const&) noexcept -> std::string_view;
    static auto resolve_selector_members(Config& config) -> std::expected<void,std::string> {
        std::vector<policy::DependencyEdge> edges;
        for (std::size_t index=0;index<config.selectors.size();++index) {
            for (auto const& member : config.selectors[index].members) {
                if (auto it=config.selector_index.find(member); it!=config.selector_index.end())
                    edges.push_back({index,it->second});
                else if (!config.physical_index.contains(member))
                    return kdl::error("unknown selector member: ", member);
            }
        }
        auto order=policy::dependency_order(config.selectors.size(),edges);
        if (!order) return kdl::error("outbound selector cycle");
        for (auto index : *order) {
            auto& selector=config.selectors[index];
            selector.selected_leaf=selector.selected.empty() ? std::string_view{} : selected_outbound(config,selector.selected);
            // The chosen name can borrow selected_udp itself.
            auto udp_pick = pick_initial_udp_member(config, selector);
            if (udp_pick != selector.selected_udp) selector.selected_udp = udp_pick;
            selector.selected_udp_leaf = selector.selected_udp.empty() ? std::string_view{} :
                selected_udp_outbound(config, selector.selected_udp);
            auto probes=selector.mode==OutboundGroupMode::fallback || selector.mode==OutboundGroupMode::url_test;
            selector.uses_balance=selector.mode==OutboundGroupMode::load_balance;
            selector.uses_split_udp=selector.selected_udp_leaf!=selector.selected_leaf;
            selector.uses_probe=probes;
            for (auto const& name : selector.members) {
                if (auto const* member=find_selector(config,name)) {
                    selector.uses_balance |= member->uses_balance;
                    selector.uses_split_udp |= member->uses_split_udp;
                    selector.uses_probe |= member->uses_probe;
                }
            }
            if (probes && selector.uses_balance)
                return kdl::error("outbound probe groups require deterministically selected members");
        }
        return {};
    }
    auto bind_outbound_selectors(Config& config,std::string_view direct,std::optional<std::string> const& block)
        -> std::expected<void,std::string> {
        populate_physical_index(config,direct,block);
        config.selector_index.clear();
        config.selector_index.reserve(config.selectors.size());
        for (std::uint32_t index=0;index<config.selectors.size();++index) {
            auto const& selector=config.selectors[index];
            if (config.physical_index.contains(selector.name) ||
                !config.selector_index.emplace(selector.name,index).second)
                return kdl::error("outbound names must be unique");
        }
        if (!config.selectors.empty()) {
            for (auto const& ep : config.endpoints)
                if (!ep.is_routable() && config.selector_index.contains(ep.name))
                    return kdl::error("outbound names must be unique");
        }
        return resolve_selector_members(config);
    }
    static auto finish_reselection(Config const& running,Config&& next) -> std::expected<Config,std::string> {
        auto const& direct=next.direct_outbound_name;
        auto const& block=next.block_outbound_name;
        // Reselection preserves the running definitions and their slot order.
        bool indexed=next.selector_index.size()==next.selectors.size() && next.physical_index.contains(direct) &&
            next.physical_index.size()==1+std::size_t{block.has_value()}+next.tunnel_count();
        if (indexed) {
            for (auto const& [name, slot] : next.selector_index) {
                if (slot>=next.selectors.size() || next.selectors[slot].name!=name) {
                    indexed=false;
                    break;
                }
            }
        }
        auto resolved=indexed ? resolve_selector_members(next) : bind_outbound_selectors(next,direct,block);
        if (!resolved) return std::unexpected(std::move(resolved.error()));
        auto same_detour=[&](auto const& entry) {
            auto const& outbound=[&]() -> auto const& {
                if constexpr (requires { entry.config.connection; }) return entry.config.connection;
                else return entry.config;
            }();
            auto const& name=outbound.detour;
            return !name || selected_outbound(running,*name)==selected_outbound(next,*name);
        };
        if (!next.visit_outbound_lists([&](auto const& entries, std::string_view) {
                return std::ranges::all_of(entries, same_detour);
            }) ||
            !std::ranges::all_of(next.endpoints, [&](auto const& ep) {
                return std::visit([&](auto const& c) {
                    if constexpr (requires { c.detour; })
                        return !c.detour || selected_outbound(running, *c.detour) == selected_outbound(next, *c.detour);
                    else return true;
                }, ep.config);
            }))
            return kdl::error("selector change alters a running detour and requires restart");
        auto lookup=[&](std::string_view name) {return *outbound_index(next,direct,block,name);};
        next.default_outbound=lookup(next.default_outbound_name);
        if (next.default_outbound==1) return kdl::error("default-outbound cannot select block");
        if (!next.global_outbound_name.empty() && lookup(next.global_outbound_name)==1)
            return kdl::error("global-outbound cannot select block");
        if (next.ordered_tcp)
            for (auto& rule : next.ordered_tcp->rules)
                if (rule.outbound_name) rule.outbound=lookup(*rule.outbound_name);
        if (auto bound=bind_indexed_dependencies(next,direct,block); !bound)
            return std::unexpected(std::move(bound.error()));
        return next;
    }

    auto reselect_outbounds(Config const& running,Config const& requested) -> std::expected<Config,std::string> {
        if (running.selectors.size()!=requested.selectors.size())
            return kdl::error("selector definitions require restart");
        auto next=running;
        next.outbound_display_names=requested.outbound_display_names;
        for (auto& selector : next.selectors) {
            auto const* wanted=find_selector(requested,selector.name);
            if (!wanted || wanted->members!=selector.members ||
                wanted->mode!=selector.mode || wanted->probe!=selector.probe)
                return kdl::error("selector definitions require restart");
            selector.selected=wanted->selected;
            selector.selected_udp=wanted->selected_udp;
        }
        return finish_reselection(running,std::move(next));
    }

    auto reselect_outbounds(Config const& running,std::span<SelectorUpdate const> updates)
        -> std::expected<Config,std::string> {
        auto next=running;
        for (auto const& update : updates) {
            if (update.group>=next.selectors.size()) return kdl::error("unknown selector group");
            auto& group=next.selectors[update.group];
            if (update.member) {
                if (*update.member>=group.members.size()) return kdl::error("unknown selector member");
                group.selected=group.members[*update.member];
            }
            group.selected_udp=update.udp_member;
        }
        return finish_reselection(running,std::move(next));
    }

    auto bind_outbound_dependencies(Config& config,std::string_view direct,std::optional<std::string> const& block)
        -> std::expected<void,std::string> {
        populate_physical_index(config,direct,block);
        populate_selector_index(config);
        return bind_indexed_dependencies(config, direct, block);
    }

    // Full parsing and hot reselect already indexed both name spaces when resolving selectors.
    auto bind_indexed_dependencies(Config& config, std::string_view direct, std::optional<std::string> const& block)
        -> std::expected<void, std::string> {
        auto group_base=config.tunnel_count()+2;
        auto count=group_base+config.selectors.size();
        auto physical=[&](std::string_view name) -> std::optional<std::size_t> {
            auto found=config.physical_index.find(name);
            if (found==config.physical_index.end()) return {};
            return found->second;
        };
        std::vector<policy::DependencyEdge> dependencies;
        auto bind_stream = [&](PluginSpec& spec, std::optional<std::size_t> source) {
            if (!spec.host || spec.host->outbound.empty()) return true;
            auto& host = *spec.host;
            host.index = physical(host.outbound);
            if (!host.index || *host.index == 1) return false;
            if (source) dependencies.push_back({*source, *host.index});
            return true;
        };
        auto declared=[&](std::string_view name) -> std::optional<std::size_t> {
            if (auto it=config.selector_index.find(name); it!=config.selector_index.end())
                return group_base+it->second;
            return physical(name);
        };
        for (auto& in : config.inbounds)
            if (in.plugin && !bind_stream(*in.plugin, {})) return kdl::error("invalid plugin host-stream outbound");
        for (std::size_t index=0;index<config.selectors.size();++index)
            for (auto const& member : config.selectors[index].members) {
                auto target = declared(member);
                if (!target) return kdl::error("unknown selector member: ", member);
                dependencies.push_back({group_base + index, *target});
            }
        auto bind_detour = [&](std::string_view name, std::optional<std::size_t>& target_index, std::size_t index) {
            auto const* group = find_selector(config, name);
            if (group && (group->uses_probe || group->uses_balance)) return false;
            auto leaf = group ? std::string_view(group->selected_leaf) : name;
            auto target = physical(leaf);
            if (!target || *target == 1) return false;
            target_index = *target;
            auto node = group ? group_base + static_cast<std::size_t>(group - config.selectors.data()) : *target;
            dependencies.push_back({index, node});
            return true;
        };
        auto bind = [&](auto& outbound, std::size_t index) {
            if constexpr (requires { outbound.plugin.has_value(); }) {
                if (outbound.plugin && !bind_stream(*outbound.plugin, index)) return false;
            } else if constexpr (requires { outbound.plugin.library; }) {
                if (!bind_stream(outbound.plugin, index)) return false;
            } else if constexpr (requires { outbound.application.library; }) {
                if (!bind_stream(outbound.application, index)) return false;
            }
            if (outbound.detour) {
                if constexpr (requires { outbound.effective_tcp_options(); }) {
                    if (outbound.effective_tcp_options().configured()) return false;
                } else if (outbound.tcp_options.configured()) return false;
                if (!bind_detour(*outbound.detour, outbound.detour_index, index)) return false;
            }
            if (outbound.bootstrap_index) dependencies.push_back({index, count + *outbound.bootstrap_index});
            return true;
        };
        std::size_t next = 2;
        std::string_view invalid_protocol;
        auto bind_list = [&](auto& entries, std::string_view kind) {
            for (auto& entry : entries) {
                auto& outbound = [&]() -> auto& {
                    if constexpr (requires { entry.config.connection; }) return entry.config.connection;
                    else return entry.config;
                }();
                if (!bind(outbound, next++)) {
                    invalid_protocol = kind;
                    return false;
                }
                if constexpr (std::same_as<std::remove_cvref_t<decltype(outbound)>, TcpProxyOutbound>) {
                    if (outbound.udp && outbound.protocol == TcpProxyProtocol::socks5 && outbound.detour_index.value_or(0))
                        return false;
                }
            }
            return true;
        };
        if (!config.visit_outbound_lists(bind_list)) {
            if (invalid_protocol.empty()) return kdl::error("SOCKS5 UDP requires a physical or direct detour outbound");
            return kdl::error("invalid ", invalid_protocol, " detour or socket settings on a layered node");
        }
        for (auto& ep : config.endpoints) {
            if (!ep.is_routable()) {
                if (auto* mesh=std::get_if<MeshEndpoint>(&ep.config))
                    for (auto& channel:mesh->channel_detours) {
                        auto const* group=find_selector(config,channel.outbound);
                        if (group && (group->uses_probe || group->uses_balance))
                            return kdl::error("invalid Mesh channel-detour on ",ep.name);
                        channel.index=physical(group ? std::string_view(group->selected_leaf) : channel.outbound);
                        if (!channel.index || *channel.index==1 ||
                            (*channel.index>=2 && mesh->tcp_options.configured()))
                            return kdl::error("invalid Mesh channel-detour on ",ep.name);
                    }
                if (auto* mesh = std::get_if<MeshEndpoint>(&ep.config); mesh && mesh->detour) {
                    if (auto const* g = find_selector(config, *mesh->detour);
                        g && (g->uses_probe || g->uses_balance))
                        return kdl::error("invalid endpoint detour or socket settings on ", ep.name);
                    auto target = outbound_index(config, direct, block, *mesh->detour);
                    if (!target || *target == 1 || (*target >= 2 && mesh->tcp_options.configured()))
                        return kdl::error("invalid endpoint detour or socket settings on ", ep.name);
                    mesh->detour_index = *target;
                }
                continue;
            }
            if (ep.is_exit_view()) {
                auto parent = physical(ep.kind() == EndpointKind::plugin
                    ? std::get<PluginEndpoint>(ep.config).exit_parent : std::get<MeshEndpoint>(ep.config).exit_parent);
                if (!parent || *parent < 2 || *parent >= next) return kdl::error("invalid exit parent");
                dependencies.push_back({next, *parent});
            }
            auto ok = std::visit([&](auto& c) {
                if constexpr (std::same_as<std::remove_cvref_t<decltype(c)>, MeshEndpoint>)
                    for (auto& channel:c.channel_detours)
                        if (!bind_detour(channel.outbound,channel.index,next) ||
                            (*channel.index>=2 && c.tcp_options.configured())) return false;
                if constexpr (std::same_as<std::remove_cvref_t<decltype(c)>, PluginEndpoint>)
                    if (!ep.is_exit_view() && !bind_stream(c.spec, next)) return false;
                if constexpr (requires { c.detour; c.detour_index; c.bootstrap_index; c.tcp_options; })
                    return bind(c, next);
                else return true;
            }, ep.config);
            if (!ok) return kdl::error("invalid endpoint detour or socket settings on ", ep.name);
            ++next;
        }
        auto packet_capable = [&](std::optional<std::size_t> index) { return !index || detour_supports_udp(config, *index); };
        for (auto const& entry : config.tcp_proxy_outbounds)
            if (entry.config.http_version == HttpProxyVersion::h3 && entry.config.protocol == TcpProxyProtocol::http_connect &&
                !packet_capable(entry.config.detour_index))
                return kdl::error("HTTP/3 detour requires a datagram-capable outbound");
        for (auto const& entry : config.tcp_proxy_outbounds)
            if (entry.config.plugin && entry.config.plugin->native_datagrams && !packet_capable(entry.config.detour_index))
                return kdl::error("native UDP detour requires a datagram-capable outbound");
        for(auto const& entry:config.quic_app_outbounds)
            if(!packet_capable(entry.config.detour_index))
                return kdl::error("QUIC detour requires a datagram-capable outbound");
        for(auto const& entry:config.http3_datagram_outbounds)
            if(!packet_capable(entry.config.detour_index))
                return kdl::error("MASQUE detour requires a datagram-capable outbound");
        for (auto const& ep : config.endpoints) {
            if (auto const* mc = std::get_if<Http3ClientEndpoint>(&ep.config); mc && !packet_capable(mc->detour_index))
                return kdl::error("MASQUE client endpoint detour requires a datagram-capable outbound");
            if (auto const* wg = std::get_if<WireGuardEndpoint>(&ep.config); wg && !packet_capable(wg->detour_index))
                return kdl::error("IP endpoint detour requires a datagram-capable outbound");
        }
        if (config.dns) {
            for (std::size_t i = 0; i < config.dns->servers.size(); ++i) {
                auto const& srv = config.dns->servers[i];
                if (srv.kind != DnsServerKind::mesh && !uses_ip_lease(srv.kind)) continue;
                auto ep = std::ranges::find(config.endpoints, srv.endpoint_tag, &NamedEndpoint::name);
                if (ep == config.endpoints.end() || !ep->supplies_dns(srv.kind))
                    return kdl::error({"DNS server '", srv.name, "' references missing or mismatched endpoint '", srv.endpoint_tag, "'"});
                if (auto plugin = std::get_if<PluginEndpoint>(&ep->config)) plugin->dns_lease = true;
                if (auto mesh = std::get_if<MeshEndpoint>(&ep->config)) mesh->supplies_names = true;
                // A lookup may start its own endpoint. Its bootstrap path
                // therefore cannot route back through this resolver.
                if (uses_ip_lease(srv.kind))
                    if (auto target = physical(ep->name)) dependencies.push_back({count + i, *target});
            }
            std::shared_ptr<rules::OutboundDistribution const> distribution;
            for (std::size_t i=0;i<config.dns->servers.size();++i) {
                auto& upstream=config.dns->servers[i].upstream;
                if (!upstream) continue;
                if (upstream->resolver) dependencies.push_back({count+i,count+*upstream->resolver});
                if (!upstream->detour) continue;
                auto const* group = find_selector(config, *upstream->detour);
                upstream->detour_group = group != nullptr;
                bool packets=upstream->tls ?
                    (upstream->tls->transport==DnsSecurity::quic || upstream->tls->transport==DnsSecurity::https3) :
                    !upstream->tcp;
                auto validate=[&](std::string_view name) -> std::expected<std::size_t,std::string> {
                    auto target=outbound_index(config,direct,block,name);
                    if (!target || *target==1)
                        return kdl::error("encrypted DNS detour must name a direct or proxy outbound");
                    if (packets && !detour_supports_udp(config, *target))
                        return kdl::error("DNS over QUIC/UDP detour requires a datagram-capable outbound");
                    return *target;
                };
                auto target=validate(*upstream->detour);
                if (!target) return std::unexpected(std::move(target.error()));
                if (upstream->detour_group && (group->uses_probe || group->uses_balance)) {
                    std::vector<bool> visited(config.selectors.size());
                    auto all_members=[&](auto&& self,std::string_view name) -> std::expected<void,std::string> {
                        auto const* nested = find_selector(config, name);
                        if (!nested) {
                            auto result=validate(name);
                            if (!result) return std::unexpected(std::move(result.error()));
                        } else {
                            auto index=static_cast<std::size_t>(nested-config.selectors.data());
                            if (visited[index]) return {};
                            visited[index]=true;
                            for (auto const& member:nested->members)
                                if (auto result=self(self,member); !result) return result;
                        }
                        return {};
                    };
                    if (auto result=all_members(all_members,*upstream->detour); !result) return result;
                }
                if (upstream->detour_group && group->uses_balance) {
                    std::string formatted;
                    auto host=std::string_view(upstream->host);
                    if (host.empty()) {
                        auto address=platform::format_ip_address(
                            std::span(upstream->address).first(upstream->ipv6 ? 16u : 4u));
                        if (!address) return kdl::error("cannot format DNS upstream target");
                        formatted=std::move(*address);
                        host=formatted;
                    }
                    if (!distribution) distribution=make_outbound_distribution(config,direct,block);
                    target=distribution->choose(group_base+static_cast<std::size_t>(group-config.selectors.data()),host);
                }
                dependencies.push_back({count+i,group ? group_base+static_cast<std::size_t>(group-config.selectors.data()) : *target});
                upstream->detour_index=*target ? std::optional(*target) : std::nullopt;
            }
        }
        auto nodes=count;
        if (config.dns) {
            auto const& dns=*config.dns;
            auto view_base=count+dns.servers.size();
            nodes=view_base+dns.views.size();
            // All views evaluate the same rule targets but have independent
            // fallbacks. Represent that shared fan-out once, without charging
            // an extra node or edge to configurations at either graph limit.
            if (!dns.views.empty()) {
                std::vector<std::uint8_t> seen(dns.servers.size());
                std::vector<std::size_t> targets;
                for (auto const& rule:dns.rules) {
                    if (rule.action!=policy::DnsAction::route && rule.action!=policy::DnsAction::evaluate) continue;
                    if (rule.server>=seen.size()) return kdl::error("DNS rule server not found");
                    if (!std::exchange(seen[rule.server],1)) targets.push_back(count+rule.server);
                }
                if (dns.views.size()>1 && targets.size()>1 && nodes<policy::max_dependency_nodes) {
                    for (auto target:targets) dependencies.push_back({nodes,target});
                    targets.assign(1,nodes++);
                }
                for (std::size_t i=0;i<dns.views.size();++i) {
                    dependencies.push_back({view_base+i,count+dns.views[i].final});
                    for (auto target:targets) {
                        if (dependencies.size()>=policy::max_dependency_edges)
                            return kdl::error("outbound or DNS dependency limit exceeded");
                        dependencies.push_back({view_base+i,target});
                    }
                }
            }
        }
        if (!policy::validate_dependencies(nodes,dependencies))
            return kdl::error("outbound or DNS dependency cycle (detour, DNS server or policy view)");
        std::vector<policy::DependencyEdge> inbound_edges;
        containers::FlatHashMap<std::string_view,std::size_t> inbound_names;
        for (std::size_t i=0;i<config.inbounds.size();++i) {
            auto const& detour=config.inbounds[i].listen.detour;
            if (!detour) continue;
            if (inbound_names.empty()) {
                inbound_names.reserve(config.inbounds.size());
                for (std::size_t j=0;j<config.inbounds.size();++j)
                    inbound_names.try_emplace(std::string_view(config.inbounds[j].name),j);
            }
            auto target=inbound_names.find(*detour);
            if (target==inbound_names.end())
                return kdl::error("unknown inbound detour target: ", *detour);
            auto idx=target->second;
            if (idx==i) return kdl::error("inbound cannot detour to itself: ", *detour);
            if (config.inbounds[idx].type==Inbound::tun)
                return kdl::error("inbound detour target cannot be a TUN inbound: ", *detour);
            config.inbounds[i].detour_index=idx;
            inbound_edges.push_back({i,idx});
        }
        if (!inbound_edges.empty() && !policy::validate_dependencies(config.inbounds.size(),inbound_edges))
            return kdl::error("inbound detour cycle");
        return validate_certificate_providers(config);
    }
}
