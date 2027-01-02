module policy.explain;
import std;
import policy.route_files;
import config;
import dns.policy;
import platform.ip_address;
import rulefile;
import rules;

namespace diagnostics {
namespace {
    auto leaf_name(config::Config const& config,std::size_t outbound) -> std::string_view {
        if (outbound==0) return config.direct_outbound_name;
        if (outbound==1) return config.block_outbound_name ? std::string_view(*config.block_outbound_name) : std::string_view{};
        auto index = outbound - 2;
        std::string_view name;
        if (!config.visit_outbound_lists([&](auto const& entries, std::string_view) {
            if (index < entries.size()) {
                name = entries[index].name;
                return false;
            }
            index -= entries.size();
            return true;
        })) return name;
        for (auto const& ep : config.endpoints) {
            if (!ep.is_routable()) continue;
            if (index == 0) return ep.name;
            --index;
        }
        return {};
    }

    auto evaluate_dns_policy(config::Config& config,route_config::RuleFileInput& rinput,Query const& q)
        -> std::expected<std::string,std::string> {
        if (!config.dns) return std::string("none");
        auto domain=q.input.explicit_domain ? q.input.explicit_domain
            : q.input.sniffed_domain ? q.input.sniffed_domain
            : q.input.fakeip_domain ? q.input.fakeip_domain
            : q.input.reverse_domain;
        if (!domain) return std::string("none");
        if (auto bound=route_config::load_dns_rules(*config.dns, rinput, config.state); !bound)
            return std::unexpected(std::move(bound.error()));
        policy::DnsContext ctx{.network=q.input.network,.source_port=q.input.source_port,
            .inbound=q.input.inbound,.auth_user=q.input.auth_user,.source_interface=q.input.source_interface,
            .network_type=q.input.network_type,.network_is_expensive=q.input.network_is_expensive,
            .network_is_constrained=q.input.network_is_constrained,.wifi_ssid=q.input.wifi_ssid,
            .wifi_bssid=q.input.wifi_bssid,.gateway_mac=q.input.gateway_mac,.default_interface_addresses=q.default_if_addrs,
            .source_uid=q.input.source_uid,.source_gid=q.input.source_gid,.source_user=q.input.source_user,
            .process_name=q.process_name,.process_path=q.input.process_path,.package_name=q.input.package_name,
            .route_mode=q.input.route_mode,.client=q.input.client};
        std::array<std::uint8_t,16> sip_bytes{};
        if (q.input.source_ip) {
            if (auto p=platform::parse_ip_address(*q.input.source_ip)) {
                sip_bytes=p->bytes;
                ctx.source_ip_bytes=std::span(sip_bytes).first(p->size);
            }
        }
        auto server_label=[&](std::size_t idx) -> std::string {
            return idx<config.dns->servers.size() ? config.dns->servers[idx].name : std::string("unknown");
        };
        auto dec=policy::select_question_dns_action(config.dns->rules,*domain,q.dns_qtype,config.dns->final,config.dns->disable_cache,ctx);
        if (dec.action==policy::DnsAction::reject)
            return dec.reject_rcode ? ("reject:rcode="+std::to_string(*dec.reject_rcode)) : std::string("reject");
        if (dec.action==policy::DnsAction::predefined) return std::string("predefined");
        if (dec.action==policy::DnsAction::evaluate) return "evaluate:"+server_label(dec.server);
        return server_label(dec.server);
    }

    auto route(config::Config const& config,std::string_view name,std::size_t outbound,ExplainOutcome& out,std::ostream* report) -> void {
        auto leaf=leaf_name(config,outbound);
        out.action=(outbound==1 ? "reject" : "route");
        out.outbound=leaf.empty() ? "block" : std::string(leaf);
        if (report)
            *report << out.action << " configured=" << name << " outbound=" << out.outbound << '\n';
    }

    auto apply_mode(config::Config const& config, rules::RouteProgram const& matcher, Query const& query,
        ExplainOutcome& out, std::ostream* report) -> std::expected<void, std::string> {
        auto const& input = query.input;
        if (input.route_mode == rules::RouteMode::direct) {
            route(config, config.direct_outbound_name, 0, out, report);
        } else {
            auto [index, name] = route_config::resolve_global(config);
            auto const host = input.fakeip_domain.value_or(input.explicit_domain.value_or(input.ip.value_or("")));
            route(config, name, matcher.choose_outbound(index, host, input.network == rules::Network::udp), out, report);
        }
        return {};
    }

    auto explain_ordered(config::Config const& config,rules::RouteProgram const& matcher,
        rules::RouteProgram const& ordered, std::size_t fallback, Query const& query,ExplainOutcome& out,std::ostream* report)
        -> std::expected<void,std::string> {
        auto input=query.input;
        bool const override_mode = input.route_mode != rules::RouteMode::rule;
        if (override_mode && !ordered.has_dns_hijack()) return apply_mode(config, matcher, query, out, report);
        auto const& declared=*config.ordered_tcp;
        input.sniffed_domain.reset();
        input.domain_absent[3]=false;
        input.protocol.reset();
        input.tls_ech.reset();
        input.client.reset();
        if (!query.default_if_addrs.empty()) input.default_interface_addresses=query.default_if_addrs;
        rules::ProgramCursor cursor;
        auto apply_route=[&](std::string_view name,std::size_t action) {
            route(config,name,matcher.choose_outbound(action,
                input.fakeip_domain.value_or(input.explicit_domain.value_or(input.ip.value_or(""))), input.network==rules::Network::udp),out,report);
        };
        for (;;) {
            auto next=cursor.poll(ordered,input);
            if (!next) return std::unexpected(next.error().message);
            if (next->kind==rules::ProgramPreflightKind::exhausted) {
                if (override_mode) return apply_mode(config, matcher, query, out, report);
                out.rule_index.reset(); out.protocol=input.protocol;
                if (report) *report << "default ";
                apply_route(config.default_outbound_name,fallback);
                return {};
            }
            auto const& configured=declared.rules[next->rule_index];
            auto label=[&] {
                if (!report) return;
                *report << "rule=" << next->rule_index+1;
                if (configured.set_index)
                    *report << " file=" << std::quoted(config.route_sets[*configured.set_index].file.path);
                *report << ' ';
            };
            if (next->kind==rules::ProgramPreflightKind::uncertain) {
                label();
                if (report) *report << (declared.skip_unknown ? "unknown skipped\n" : "requires predicate metadata\n");
                if (!declared.skip_unknown) { out.action="needs-metadata"; out.outbound="unknown"; return {}; }
                if (!cursor.skip_unknown(next->rule_index)) return std::unexpected("invalid rule cursor");
                continue;
            }
            auto step=*next->step;
            if (override_mode && (step.action.kind == rules::ProgramActionKind::route ||
                step.action.kind == rules::ProgramActionKind::bypass || step.action.kind == rules::ProgramActionKind::reject))
                return apply_mode(config, matcher, query, out, report);
            label();
            if (!override_mode && step.action.udp_timeout_ms) out.udp_timeout_ms=step.action.udp_timeout_ms;
            if (!override_mode && step.action.udp_adaptive_timeout) out.udp_adaptive=true;
            switch (step.action.kind) {
            case rules::ProgramActionKind::bypass:
            case rules::ProgramActionKind::route: {
                out.rule_index=next->rule_index;
                out.protocol=input.protocol;
                if (report) {
                    if (configured.action==config::OrderedTcpAction::bypass || step.action.kind==rules::ProgramActionKind::bypass)
                        *report << "bypass ";
                    if (step.action.connect_timeout_ms) *report << "connect-timeout-ms=" << step.action.connect_timeout_ms << ' ';
                    if (step.action.udp_timeout_ms) *report << "udp-timeout-ms=" << step.action.udp_timeout_ms << ' ';
                    if (step.action.udp_adaptive_timeout) *report << "udp-adaptive-timeout=true ";
                    if (step.action.udp_disable_domain_unmapping) *report << "udp-disable-domain-unmapping=true ";
                }
                auto target_name = configured.outbound_name ? std::string_view(*configured.outbound_name)
                                                            : std::string_view(config.direct_outbound_name);
                apply_route(target_name,step.action.outbound);
                if (configured.action==config::OrderedTcpAction::bypass || step.action.kind==rules::ProgramActionKind::bypass)
                    out.action="bypass";
                return {};
            }
            case rules::ProgramActionKind::reject:
                out.rule_index=next->rule_index;
                out.action="reject"; out.outbound="reject";
                if (report) {
                    *report << "reject";
                    if (step.action.reject_method==rules::RejectMethod::drop) *report << " method=drop";
                    if (step.action.reject_no_drop) *report << " no-drop=true";
                    *report << '\n';
                }
                return {};
            case rules::ProgramActionKind::hijack_dns:
                out.rule_index=next->rule_index;
                out.action="hijack-dns"; out.outbound="dns";
                if (report) *report << "hijack-dns\n";
                return {};
            case rules::ProgramActionKind::resolve: {
                auto action=step.action.route_only ? "resolve(route-only)" : "resolve";
                if (input.explicit_domain && query.resolved.empty()) {
                    out.action="needs-resolve"; out.outbound="unknown";
                    if (report) *report << action << " requires resolved-ip\n";
                    return {};
                }
                if (input.explicit_domain) input.candidates=std::span(query.resolved);
                if (report) {
                    *report << action;
                    if (step.action.resolve_strategy) *report << " strategy=" << rules::dns_rule_strategy_name(*step.action.resolve_strategy);
                    if (step.action.resolve_disable_cache) *report << " disable-cache=" << (*step.action.resolve_disable_cache ? "true" : "false");
                    if (step.action.resolve_rewrite_ttl) *report << " rewrite-ttl=" << *step.action.resolve_rewrite_ttl;
                    *report << '\n';
                }
                break;
            }
            case rules::ProgramActionKind::sniff:
                if (!query.input.sniffed_domain && !query.input.domain_absent[3] && !query.input.protocol && !query.input.client) {
                    out.action="needs-sniff"; out.outbound="unknown";
                    if (report) *report << "sniff requires protocol or sniffed-domain\n";
                    return {};
                }
                input.sniffed_domain=query.input.sniffed_domain;
                input.domain_absent[3]=query.input.domain_absent[3];
                input.protocol=query.input.protocol;
                input.tls_ech=query.input.tls_ech;
                input.client=query.input.client;
                if (report) {
                    *report << "sniff";
                    if (step.action.sniff_override_destination) *report << " override-destination=true";
                    if (step.action.sniff_timeout_ms) *report << " sniff-timeout-ms=" << step.action.sniff_timeout_ms;
                    *report << '\n';
                }
                break;
            case rules::ProgramActionKind::route_options:
                if (report) {
                    *report << "route-options";
                    if (step.action.connect_timeout_ms) *report << " connect-timeout-ms=" << step.action.connect_timeout_ms;
                    if (step.action.tls_record_fragment) *report << " tls-record-fragment=true";
                    if (step.action.tls_fragment_fallback_delay_ms) *report << " tls-fragment-fallback-delay-ms=" << step.action.tls_fragment_fallback_delay_ms;
                    if (step.action.override_address) *report << " override-address=" << *step.action.override_address;
                    if (step.action.override_port) *report << " override-port=" << step.action.override_port;
                    if (step.action.tcp_prefix_len) *report << " tcp-prefix-len=" << unsigned(step.action.tcp_prefix_len);
                    if (step.action.udp_timeout_ms) *report << " udp-timeout-ms=" << step.action.udp_timeout_ms;
                    if (step.action.udp_adaptive_timeout) *report << " udp-adaptive-timeout=true";
                    if (step.action.udp_disable_domain_unmapping) *report << " udp-disable-domain-unmapping=true";
                    *report << '\n';
                }
                break;
            }
            if (!cursor.complete(step)) return std::unexpected("invalid rule cursor");
        }
    }

    auto explain_indexed(config::Config const& config,rules::RouteProgram const& matcher,
        Query const& query,ExplainOutcome& out,std::ostream* report) -> std::expected<void,std::string> {
        auto const& input=query.input;
        rules::MatchInput match{.domain=input.explicit_domain,.ip=input.ip,.port=input.port,.network=input.network,
            .source_ip=input.source_ip,.source_port=input.source_port,.inbound=input.inbound,.auth_user=input.auth_user,
            .protocol=input.protocol,.source_uid=input.source_uid,.process_path=input.process_path,
            .source_interface=input.source_interface,.tls_ech=input.tls_ech,.dscp=input.dscp,
            .source_mac=input.source_mac,.gateway_mac=input.gateway_mac,.route_mode=input.route_mode,
            .network_type=input.network_type,.network_is_expensive=input.network_is_expensive,
            .network_is_constrained=input.network_is_constrained,.wifi_ssid=input.wifi_ssid,
            .wifi_bssid=input.wifi_bssid,
            .default_interface_addresses=query.default_if_addrs.empty() ?
                std::optional<std::span<rules::ProgramAddress const>>{} :
                std::optional<std::span<rules::ProgramAddress const>>{query.default_if_addrs},
            .source_gid=input.source_gid,.source_user=input.source_user,
            .package_name=input.package_name,.client=input.client};
        if (input.route_mode != rules::RouteMode::rule) return apply_mode(config, matcher, query, out, report);
        if (!matcher.empty_rules() && match.domain && query.resolved.empty()) {
            auto preflight=matcher.preflight(match);
            if (!preflight) return std::unexpected(preflight.error().message);
            if (!*preflight) {
                out.action="needs-resolve"; out.outbound="unknown";
                if (report) *report << "requires resolved-ip before dialing\n";
                return {};
            }
        }
        auto show=[&](rules::MatchInput candidate) -> std::expected<void,std::string> {
            auto found=matcher.match_with_rule(candidate);
            if (!found) return std::unexpected(found.error().message);
            if (found->rule) {
                out.rule_index=*found->rule;
                if (report)
                    *report << "rule=" << *found->rule+1 << ' ';
                route(config,{},found->outbound,out,report);
                return {};
            }
            out.rule_index.reset();
            if (report) *report << "default ";
            route(config,config.default_outbound_name,found->outbound,out,report);
            return {};
        };
        if (query.resolved.empty()) return show(match);
        for (auto text : query.resolved_text) {
            if (report) *report << "candidate=" << text << ' ';
            match.ip=text;
            auto result=show(match);
            if (!result) return result;
        }
        return {};
    }
}

auto explain(std::string_view kdl, std::string_view path, std::string_view inbound_tag, Query query,
    std::ostream* report) -> std::expected<ExplainOutcome,std::string> {
    auto config = config::parse_kdl(kdl);
    if (!config) return std::unexpected(std::move(config.error()));
    auto inbound = std::ranges::find(config->inbounds, inbound_tag, &config::InboundConfig::name);
    if (inbound == config->inbounds.end()) return std::unexpected("unknown inbound");
    if (inbound->type == config::Inbound::http3_datagrams)
        return std::unexpected("inbound uses its own routing policy");
    query.input.inbound = inbound->name;
    if (!query.input.route_mode) query.input.route_mode = rules::RouteMode::rule;
    query.input.dns_hijack_tcp = inbound->tun && inbound->tun->dns_hijack_tcp;
    route_config::RuleFileInput input(path, true);
    auto files = route_config::load_route_files(*config, input);
    if (!files) return std::unexpected(std::move(files.error()));
    auto routes = route_config::project_routes(*config, std::move(files->ordered));
    auto count = 2 + config->tunnel_count() + (routes.distribution ? routes.distribution->groups.size() : 0);
    auto matcher = rules::RouteProgram::compile_policy({}, routes.default_outbound, count,
        rules::SourceMetadata::provided, inbound->name, rules::AuthMetadata::provided);
    if (!matcher) return std::unexpected(std::move(matcher.error().message));
    matcher->set_distribution(std::move(routes.distribution));
    ExplainOutcome out{};
    if (query.show_dns) {
        auto dns = evaluate_dns_policy(*config, input, query);
        if (!dns) return std::unexpected(std::move(dns.error()));
        out.dns = std::move(*dns);
    }
    if (auto const& ordered = config->ordered_tcp; ordered &&
        (query.input.network != rules::Network::udp || ordered->udp)) {
        auto program = rules::RouteProgram::compile_ordered(routes.ordered, routes.default_outbound, count,
            ordered->sniff_timeout_ms);
        if (!program) return std::unexpected(std::move(program.error()));
        if (auto result = explain_ordered(*config, *matcher, *program, routes.default_outbound, query, out, report); !result)
            return std::unexpected(std::move(result.error()));
    } else if (auto result = explain_indexed(*config, *matcher, query, out, report); !result) {
        return std::unexpected(std::move(result.error()));
    }
    if (query.input.network != rules::Network::udp) out.udp_timeout_ms = 0;
    else if (!out.udp_timeout_ms && out.udp_adaptive)
        out.udp_timeout_ms = rules::adaptive_udp_timeout_ms(out.protocol, query.input.port.value_or(0), 60000);
    return out;
}

auto explain_file(std::string_view path, std::string_view inbound, std::string_view network,
    std::string_view target, std::span<std::string_view const> metadata) -> std::expected<ExplainOutcome, std::string> {
    auto kdl = rulefile::read_regular_file(std::string(path));
    if (!kdl) return std::unexpected(std::move(kdl.error()));
    return explain_text(*kdl, path, inbound, network, target, metadata);
}

auto explain_text(std::string_view kdl, std::string_view path, std::string_view inbound, std::string_view network,
    std::string_view target, std::span<std::string_view const> metadata) -> std::expected<ExplainOutcome, std::string> {
    auto query = parse_query_args(network, target, metadata);
    if (!query) return std::unexpected(std::move(query.error()));
    query->show_dns = true;
    return explain(kdl, path, inbound, std::move(*query));
}
}
