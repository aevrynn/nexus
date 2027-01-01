module config;
import std;
import logging.options;
import glaze;
import config.kdl_common;
import containers.flat_hash_set;
import config.rule_set_parse;
import http.header;
import http.connect;
import platform.ip_address;
import rules;
import rules.kdl_predicate;
import config.routing;
namespace config {
    namespace g = ::glaze;

    auto selector_index(Config const& config,std::string_view name) noexcept
        -> std::optional<std::size_t> {
        if (!config.selectors.empty() && config.selector_index.size()==config.selectors.size()) {
            auto it=config.selector_index.find(name);
            if (it==config.selector_index.end()) return {};
            if (it->second<config.selectors.size() && config.selectors[it->second].name==name) return it->second;
        }
        auto group=std::ranges::find(config.selectors,name,&OutboundSelector::name);
        if (group==config.selectors.end()) return {};
        return static_cast<std::size_t>(group-config.selectors.begin());
    }
    auto selector_member_index(OutboundSelector const& group,std::string_view name) noexcept
        -> std::optional<std::size_t> {
        auto it=std::ranges::find(group.members,name);
        if (it==group.members.end()) return {};
        return static_cast<std::size_t>(it-group.members.begin());
    }


    auto parse_logging(g::KdlNode const&) -> std::expected<logging::Config,std::string>;
    auto parse_services_node(g::KdlNode&, ServicesConfig&) -> std::expected<void, std::string>;
    auto validate_service_mounts(ServicesConfig const&, bool http_listener) -> std::expected<void, std::string>;
    auto parse_certificate_providers_node(kdl::Node const&, std::vector<CertificateProviderConfig>&) -> std::expected<void, std::string>;
    auto logging_paths(g::KdlDocument const&) -> std::vector<std::string>;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t,4>>;
    auto dns_hostname(std::string_view) -> bool;
    auto parse_dns(g::KdlNode const&, DnsRouting&) -> std::expected<void, std::string>;
    auto apply_routing_defaults(Config&) -> std::expected<void,std::string>;
    auto validate_listeners(Config const&, bool native_udp) -> std::expected<void, std::string>;
    auto configure_tun_network(Config&) -> std::expected<void,std::string>;
    auto parse_physical_outbound(kdl::Node&, std::string const&, std::string_view, Config&,
                                 std::optional<std::string>&, std::optional<std::string>&)
        -> std::expected<bool, std::string>;
    auto bind_endpoint_references(g::KdlDocument const&, Config&) -> std::expected<void, std::string>;
    auto append_endpoint(g::KdlNode&, std::vector<NamedEndpoint>&) -> std::expected<void, std::string>;
    auto validate_outbounds(Config&, std::span<std::uint8_t const>) -> std::expected<void, std::string>;
    auto bind_indexed_dependencies(Config&, std::string_view, std::optional<std::string> const&)
        -> std::expected<void, std::string>;
    using namespace config::kdl;
    using routing_detail::Route;
    using routing_detail::valid_fakeip_routing;
    using routing_detail::routing;
    auto inbound_with_limits(kdl::Node&, InboundConfig&) -> std::expected<void, std::string>;
    auto parse_http_clients(kdl::Node const&) -> std::expected<std::vector<NamedHttpClient>, std::string>;
    auto parse_state_options(kdl::Node const&) -> std::expected<StateOptions, std::string>;
    auto apply_state_options(Config&) -> std::expected<void, std::string>;
    auto parse_certificate_block(kdl::Node const&) -> std::expected<CertificateConfig, std::string>;
    auto parse_ntp_block(kdl::Node const&) -> std::expected<NtpConfig, std::string>;
    auto apply_certificate_defaults(Config&) -> std::expected<void, std::string>;
    auto normalize_groups(g::KdlDocument&, bool, FlatNameMap<std::string>*) -> std::expected<void, std::string>;
    auto parse_outbound_selector(g::KdlNode const&, std::string_view, std::string_view) -> std::expected<OutboundSelector, std::string>;
    auto is_process_option(std::string_view) noexcept -> bool;
    auto parse_process_option(kdl::Node const&, Config&) -> std::expected<void, std::string>;
    auto parse_workers_node(kdl::Node const&, Config&, bool&) -> std::expected<void, std::string>;
    auto normalized_reload_identities(g::KdlDocument&) -> std::expected<ReloadIdentities, std::string>;
    [[gnu::cold, clang::minsize]] static auto bind_ordered_resolve_servers(Config& result) -> std::expected<void, std::string> {
        if (!result.ordered_tcp) return {};
        for (auto& rule : result.ordered_tcp->rules) {
            if (!rule.extra.resolve_server_name) continue;
            if (!result.dns) return error("resolve server requires dns configuration");
            auto it = std::ranges::find(result.dns->servers, *rule.extra.resolve_server_name, [](auto const& x) noexcept -> auto const& { return x.name; });
            if (it == result.dns->servers.end())
                return error("resolve DNS server not found: ", *rule.extra.resolve_server_name);
            rule.extra.resolve_server = static_cast<std::size_t>(it - result.dns->servers.begin());
        }
        return {};
    }

    [[gnu::cold, clang::minsize, gnu::noinline]]
    static auto assemble_config(std::string_view input, ReloadIdentities* identities, Config& result)
        -> std::expected<void, std::string> {
        auto document = kdl::read_document(input);
        if (!document) return std::unexpected(std::move(document.error()));
        // Group normalization resolves aliases and discards even unused
        // declarations. Record their origin before that information is lost.
        result.declares_libraries = std::ranges::contains(*document, "libraries", &Node::name);
        result.host_parallelism = detect_host_parallelism();
        if (auto norm=normalize_groups(*document,false,&result.outbound_display_names); !norm) return norm;
        if (identities) {
            auto ids = normalized_reload_identities(*document);
            if (!ids) return std::unexpected(std::move(ids.error()));
            *identities = std::move(*ids);
        }
        bool workers_seen = false;
        std::optional<std::string> direct, block;
        std::optional<Route> route;
        // Keep one span per block. Validate their shape before parsing so
        // diagnostics retain document order without allocating per-child pointers.
        std::vector<std::span<Node>> blocks;
        blocks.reserve(document->size());
        bool inbounds_block=false, outbounds_block=false, endpoints_block=false;
        bool has_log = false;
        for (auto& node : *document) {
            if (node.name=="inbounds" || node.name=="outbounds" || node.name=="endpoints") {
                auto& seen = node.name=="inbounds" ? inbounds_block : node.name=="outbounds" ? outbounds_block : endpoints_block;
                auto expected = node.name=="inbounds" ? "inbound" : node.name=="outbounds" ? "outbound" : "endpoint";
                if (seen || node.tag || !node.arguments.empty() || !node.properties.empty())
                    return error("invalid or duplicate ", node.name, " block");
                seen=true;
                for (auto const& child : node.children)
                    if (child.name != expected) return error("invalid child in ", node.name);
                blocks.emplace_back(node.children);
            } else if (node.name=="inbound" || node.name=="outbound" || node.name=="endpoint") {
                return error({"top-level ", node.name, " is removed; wrap in ", node.name, "s { ... }"});
            } else {
                if (node.name == "log") has_log = true;
                blocks.emplace_back(&node, 1);
            }
        }
        // Parsers transfer option subtrees to their owners. Collect paths
        // before the first move, including host-only credential fields.
        if (has_log) result.log_protected_paths = logging_paths(*document);
        auto require = [&](std::string_view type, ProtocolRole role) {
            if (std::ranges::none_of(result.protocols, [&](auto const& p) {
                    return p.name == type && p.role == role;
                })) result.protocols.emplace_back(std::string(type), role);
        };
        std::size_t inbound_count = 0;
        containers::FlatHashSet<std::string_view> inbound_names;
        for (auto block_nodes : blocks) for (auto& node : block_nodes) {
            if (node.name == "log") {
                if (result.log) return error("duplicate log block");
                auto parsed = parse_logging(node);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                result.log = std::move(*parsed);
            } else if (node.name == "state") {
                if (result.state) return error("duplicate state block");
                auto parsed=parse_state_options(node);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                result.state=std::move(*parsed);
            } else if (node.name == "certificate") {
                if (result.certificate) return error("duplicate certificate block");
                auto parsed=parse_certificate_block(node);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                result.certificate=std::move(*parsed);
            } else if (node.name == "ntp") {
                if (result.ntp) return error("duplicate ntp block");
                auto parsed=parse_ntp_block(node);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                result.ntp=std::move(*parsed);
            } else if (node.name == "services") {
                bool derp = std::ranges::contains(node.children, "derp-server", &Node::name);
                if (auto ok=parse_services_node(node,result.services); !ok) return ok;
                if (derp) require("derp-server", ProtocolRole::service);
                if (result.services.tor) {
                    require("tor", ProtocolRole::service);
                    require("tor", ProtocolRole::outbound);
                }
            } else if (node.name == "certificate-providers") {
                if (auto ok=parse_certificate_providers_node(node,result.certificate_providers); !ok)
                    return ok;
            } else if (node.name == "workers") {
                if (auto ok = parse_workers_node(node, result, workers_seen); !ok) return ok;
            } else if (is_process_option(node.name)) {
                if (auto parsed=parse_process_option(node,result); !parsed) return parsed;
            } else if (node.name == "dns") {
                if (result.dns) return error("only one DNS configuration is supported");
                if (auto parsed = parse_dns(node, result.dns.emplace()); !parsed) return parsed;
            } else if (node.name == "http-clients") {
                if(!result.http_clients.empty())return error("duplicate http-clients block");
                auto clients=parse_http_clients(node);
                if(!clients)return std::unexpected(std::move(clients.error()));
                result.http_clients=std::move(*clients);
            } else if (node.name == "inbound") {
                auto name = argument(node);
                if (!name) return error("invalid or duplicate inbound name");
                // A single validated block supplies the final count. Avoid
                // moving every protocol's optional state as the vector grows.
                if (!inbound_count) {
                    result.inbounds = std::vector<InboundConfig>(block_nodes.size());
                    if (block_nodes.size() > 1) inbound_names.reserve(block_nodes.size());
                }
                auto& parsed = result.inbounds[inbound_count++];
                parsed.name = *name;
                if (block_nodes.size() > 1 && !inbound_names.insert(parsed.name).second)
                    return error("invalid or duplicate inbound name");
                if (auto ok = inbound_with_limits(node, parsed); !ok) return ok;
                // A native name can project onto the HTTP or plugin listener.
                // Keep the requested catalog role before that distinction is lost.
                auto type = text_property(node, "type");
                if (!type) return error("inbound requires a type");
                if (*type != "socks5" && *type != "mixed" && *type != "http" && *type != "plugin" &&
                    *type != "fixed-tcp" && *type != "fixed-udp" && *type != "redirect" &&
                    *type != "tproxy" && *type != "tun")
                    require(*type, ProtocolRole::inbound);
            } else if (node.name == "outbound") {
                auto name = argument(node);
                auto type = text_property(node, "type");
                if (!name || !valid_name(*name) || !type || (*type != "reference" && node.properties.size() != 1))
                    return error("outbound requires a name and type");
                if (*type == "reference") continue;
                if (*type == "selector" || *type == "fallback" || *type == "url-test" || *type == "load-balance") {
                    auto selector = parse_outbound_selector(node, *name, *type);
                    if (!selector) return std::unexpected(std::move(selector.error()));
                    result.selectors.push_back(std::move(*selector));
                } else {
                    auto parsed = parse_physical_outbound(node, *name, *type, result, direct, block);
                    if (!parsed) return std::unexpected(std::move(parsed.error()));
                    if (!*parsed) return error("unsupported or duplicate outbound type");
                    if (*type != "direct" && *type != "block" && *type != "socks5" &&
                        *type != "http-connect" && *type != "plugin") require(*type, ProtocolRole::outbound);
                }
            } else if (node.name == "endpoint") {
                if (auto parsed = append_endpoint(node, result.endpoints); !parsed) return parsed;
                if (auto type = text_property(node, "type"); type && *type != "plugin")
                    require(endpoint_kind_name(result.endpoints.back().kind), ProtocolRole::endpoint);
            } else if (node.name == "routing") {
                if (route) return error("only one routing node is supported");
                if (auto parsed = routing(node, route.emplace()); !parsed) return parsed;
            } else return error("unsupported configuration node: ", node.name);
            // References skipped above are the only entries needed by
            // bind_endpoint_references. Keep the enclosing block stable.
            node = {};
        }
        if (auto bound = bind_endpoint_references(*document, result); !bound) return bound;
        document->clear();
        if (auto mounts = validate_service_mounts(result.services, result.control_http.has_value()); !mounts)
            return mounts;
        if (result.workers > 16 && std::ranges::any_of(result.endpoints, [](auto const& ep) { return ep.kind == EndpointKind::mesh; }))
            return error("Mesh endpoint supports at most 16 workers");
        if (auto applied=apply_state_options(result); !applied) return applied;
        if (auto certs=apply_certificate_defaults(result); !certs) return certs;
        if ((result.inbounds.empty() && result.endpoints.empty()) || !direct || !route)
            return error("inbound or endpoint, direct outbound and routing are required");
        if (auto bound = validate_listeners(result, !route->ordered_tcp || route->ordered_tcp->udp); !bound)
            return bound;
        if (auto bound = bind_outbound_selectors(result, *direct, block); !bound)
            return bound;
        // Slots 0 and 1 are reserved for direct and block, even when block is absent.
        if (result.physical_index.size() != 1 + std::size_t{block.has_value()} + result.tunnel_count())
            return error("outbound names must be unique");
        for(auto& client:result.http_clients) {
            if(!result.dns) return error("HTTP client requires a DNS block");
            std::string_view name=client.outbound;
            if (auto group=result.selector_index.find(name); group!=result.selector_index.end()) {
                auto const& selector=result.selectors[group->second];
                if (selector.uses_probe || selector.uses_balance)
                    return error("HTTP client requires a manual outbound group");
                name=selector.selected_leaf;
            }
            auto outbound=result.physical_index.find(name);
            if (outbound==result.physical_index.end() || outbound->second==1)
                return error("HTTP client outbound is not available");
            client.outbound_index=outbound->second;
            if (client.resolver.empty() && route->defaults.default_domain_resolver)
                client.resolver = *route->defaults.default_domain_resolver;
            if (client.resolver.empty()) return error("HTTP client requires domain-resolver");
            auto resolver=std::ranges::find(result.dns->servers,client.resolver,&DnsServer::name);
            if(resolver==result.dns->servers.end())return error("HTTP client domain-resolver not found");
            client.resolver_index=static_cast<std::size_t>(resolver-result.dns->servers.begin());
        }
        if (route->default_http_client) {
            if (std::ranges::find(result.http_clients,*route->default_http_client,&NamedHttpClient::name)==result.http_clients.end())
                return error("http-clients default not found in http-clients");
            result.default_http_client=*route->default_http_client;
        }
        std::map<std::string,std::string> remote_sha256;
        auto bind_remote_client=[&](BlockRules& spec) -> std::expected<void,std::string> {
            if (spec.url.empty()) return {};
            if (spec.http_client.empty()) spec.http_client=result.default_http_client;
            if (spec.http_client.empty() ||
                std::ranges::find(result.http_clients,spec.http_client,&NamedHttpClient::name)==result.http_clients.end())
                return error("remote rule-set requires a configured http-client or http-clients default");
            auto [it,inserted]=remote_sha256.emplace(kdl::normalize_remote_url(spec.url),spec.sha256);
            if (!inserted && it->second!=spec.sha256)
                return error("conflicting sha256 declarations for remote rule-set URL: ", spec.url);
            return {};
        };
        for (auto& file : route->files)
            if (auto ok=bind_remote_client(file.file); !ok) return ok;
        if (result.dns) for (auto& entry : result.dns->rule_files)
            if (auto ok=bind_remote_client(entry.file); !ok) return ok;
        for (auto& inbound_config:result.inbounds) {
            if (!inbound_config.admission || !inbound_config.admission->reality) continue;
            auto& reality=*inbound_config.admission->reality;
            if (!reality.fallback_resolver) continue;
            if (!result.dns || !dns_hostname(reality.fallback_host) || dns_ipv4(reality.fallback_host))
                return error("Reality fallback-resolver requires DNS configuration and a domain fallback host");
            auto found=std::ranges::find(result.dns->servers,*reality.fallback_resolver,&DnsServer::name);
            if (found==result.dns->servers.end()) return error("Reality fallback-resolver not found");
            reality.fallback_resolver_index=static_cast<std::size_t>(found-result.dns->servers.begin());
        }
        if (auto valid = validate_outbounds(result, routing_detail::referenced_outbounds(result, *route)); !valid)
            return valid;
        result.defaults=std::move(route->defaults);
        if (auto applied=apply_routing_defaults(result); !applied) return applied;
        auto outbound=[&](std::string const& name) -> std::optional<std::size_t> {
            return outbound_index(result,*direct,block,name);
        };
        if (auto valid = bind_indexed_dependencies(result, *direct, block); !valid)
            return valid;
        if (auto valid=configure_tun_network(result); !valid) return valid;
        auto fallback=outbound(*route->default_outbound);
        if (!fallback || *fallback==1) return error("routing final must name a direct or tunnel outbound");
        if (std::ranges::any_of(result.inbounds,[](auto const& entry) {
            return !entry.unix_path.empty() || (entry.fixed_tcp && !entry.fixed_tcp->unix_path.empty());
        }) && (*fallback!=0 || route->ordered_tcp ||
               result.direct_tcp_options.configured() || result.direct_network))
            return error("fixed-tcp Unix streams require a plain direct outbound");
        result.default_outbound=*fallback;
        result.default_outbound_name=*route->default_outbound;
        if (route->global_outbound) {
            auto glob=outbound(*route->global_outbound);
            if (!glob || *glob==1) return error("routing global-outbound must name a direct or tunnel outbound");
            result.global_outbound_name=*route->global_outbound;
        }
        result.direct_outbound_name=*direct;
        result.block_outbound_name=block;
        if (auto checked=valid_fakeip_routing(result,*route); !checked) return checked;
        auto tun_dns_tcp=std::ranges::any_of(result.inbounds,[](auto const& entry) {
            return entry.tun && entry.tun->dns_hijack_tcp;
        });
        auto dns_hijack=route->ordered_tcp && std::ranges::any_of(route->ordered_tcp->rules,[](auto const& rule) {
            return rule.action==OrderedTcpAction::hijack_dns;
        });
        if (tun_dns_tcp && (!dns_hijack || !result.dns))
            return error("TUN dns-hijack-tcp requires DNS and an ordered hijack-dns rule");
        if (auto ok = routing_detail::validate_rule_set_refs(*route, result); !ok) return ok;
        if(route->ordered_tcp) {
            auto dns_udp_in=[](auto const& e){return e.type==Inbound::socks5||e.type==Inbound::mixed||e.type==Inbound::plugin||e.type==Inbound::fixed_udp||e.type==Inbound::admission||(e.type==Inbound::tproxy&&e.transparent_udp)||e.tun.has_value();};
            auto dns_udp_inbounds=std::ranges::any_of(result.inbounds,dns_udp_in);
            if (dns_hijack && (!result.dns || (!route->ordered_tcp->udp && !tun_dns_tcp) ||
                (route->ordered_tcp->udp && !dns_udp_inbounds)))
                return error("hijack-dns requires DNS and an enabled interception path");
            for (auto& rule : route->ordered_tcp->rules) {
                if (!rule.outbound_name) continue;
                auto selected = outbound(*rule.outbound_name);
                if (!selected) return error("routing rule outbound not found");
                rule.outbound = *selected;
            }
            result.ordered_tcp = std::move(route->ordered_tcp);
            if (auto bound=bind_ordered_resolve_servers(result); !bound) return bound;
        }
        result.route_sets = std::move(route->files);
        // This MASQUE slice uses its explicit CIDR allowlist and system local
        // resolver; other routing/DNS programs are not yet wired to it.
        if(std::ranges::any_of(result.inbounds,[](auto const& entry){return entry.masque.has_value();}) &&
           (result.inbounds.size()!=1 || result.dns || result.ordered_tcp || result.default_outbound!=0 || result.tunnel_count() || block || result.direct_network || result.direct_tcp_options.configured() || result.direct_connect_timeout_ms!=10000))
            return error("MASQUE currently requires a single inbound, direct default, local DNS and no global routing options");
        result.quic_app_outbounds.shrink_to_fit();
        result.selectors.shrink_to_fit();
        return {};
    }

    auto parse_kdl(std::string_view input, ReloadIdentities* identities) -> std::expected<Config, std::string> {
        std::expected<Config, std::string> result(std::in_place);
        if (auto status = assemble_config(input, identities, *result); !status)
            result = std::unexpected(std::move(status.error()));
        return result;
    }
}
