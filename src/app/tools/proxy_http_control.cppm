// Private snapshot builder bridging ProxyRun state to control_api::HttpControlServer.
export module cli.proxy_http_control;
import std;
import relay.tun_tcp_resets;
import cli.control;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.endpoint_system_tun;
import cli.openvpn_server;
import cli.proxy_control;
import cli.proxy_control_operations;
import cli.proxy_group_health;
export import cli.proxy_http_endpoints;
import cli.proxy_listener;
import cli.proxy_mode;
import cli.proxy_run_state;
import config;
import control_api;
import control_api.types;
import platform.network_state;
import quic.diagnostics;
import relay;
import rules;

export namespace cli::run_detail {
    inline auto ordered_action_name(config::OrderedTcpAction action) noexcept -> std::string_view {
        switch (action) {
        case config::OrderedTcpAction::sniff: return "sniff";
        case config::OrderedTcpAction::resolve: return "resolve";
        case config::OrderedTcpAction::route: return "route";
        case config::OrderedTcpAction::reject: return "reject";
        case config::OrderedTcpAction::route_options: return "route-options";
        case config::OrderedTcpAction::hijack_dns: return "hijack-dns";
        case config::OrderedTcpAction::bypass: return "bypass";
        }
        return "route";
    }

    auto summarize_rule_predicate(rules::Rule const& rule) -> std::string {
        if (rule.children.empty())
            return rule.value.empty() ? rule.type : std::format("{}={}", rule.type, rule.value);
        std::string out = rule.type + "(";
        for (std::size_t i = 0; i < rule.children.size() && i < 4; ++i) {
            if (i) out += ", ";
            out += summarize_rule_predicate(rule.children[i]);
        }
        if (rule.children.size() > 4) out += std::format(", +{} more", rule.children.size() - 4);
        out.push_back(')');
        return out;
    }

    auto build_rules_snapshot(config::Config const& cfg) -> std::vector<control_api::RuleMetric> {
        std::vector<control_api::RuleMetric> out;
        auto default_target = cfg.default_outbound_name.empty()
            ? (cfg.default_outbound == 1 ? std::string("block") : cfg.direct_outbound_name)
            : cfg.default_outbound_name;
        if (cfg.ordered_tcp) {
            out.reserve(cfg.ordered_tcp->rules.size() + 1);
            for (std::size_t i = 0; i < cfg.ordered_tcp->rules.size(); ++i) {
                auto const& r = cfg.ordered_tcp->rules[i];
                control_api::RuleMetric rm{};
                rm.index = i + 1;
                rm.action = std::string(ordered_action_name(r.action));
                if (r.outbound_name) rm.target = *r.outbound_name;
                else if (r.action == config::OrderedTcpAction::bypass) rm.target = cfg.direct_outbound_name;
                else if (r.action == config::OrderedTcpAction::reject) rm.target = "reject";
                else if (r.action == config::OrderedTcpAction::hijack_dns) rm.target = "dns";
                if (r.set_index && *r.set_index < cfg.route_sets.size()) {
                    rm.type = "rule-set";
                    rm.summary = "rule-set=" + cfg.route_sets[*r.set_index].name;
                } else if (!r.predicates.rules.empty()) {
                    rm.type = r.predicates.rules.front().type;
                    rm.summary = summarize_rule_predicate(r.predicates.rules.front());
                } else {
                    rm.type = "match-all";
                    rm.summary = "any";
                }
                if (r.domain != config::OrderedTcpDomain::explicit_target) {
                    auto const* src = r.domain == config::OrderedTcpDomain::fakeip ? "fakeip"
                        : (r.domain == config::OrderedTcpDomain::reverse_dns ? "reverse" : "sniffed");
                    rm.summary += std::format(" domain-source={}", src);
                }
                if (rm.summary.size() > 192) { rm.summary.resize(189); rm.summary += "..."; }
                rm.target_display_name = std::string(cfg.outbound_display_name(rm.target));
                out.push_back(std::move(rm));
            }
            auto final_label = std::string(cfg.outbound_display_name(default_target));
            out.push_back({cfg.ordered_tcp->rules.size() + 1, "final",
                cfg.default_outbound == 1 ? "reject" : "route", default_target, "default-outbound", std::move(final_label)});
            return out;
        }
        auto final_label = std::string(cfg.outbound_display_name(default_target));
        out.push_back({1, "final",
            cfg.default_outbound == 1 ? "reject" : "route", std::move(default_target), "default-outbound", std::move(final_label)});
        return out;
    }

    struct ResolvedOutboundMeta {
        std::string type;
        std::string kind = "outbound";
        std::optional<int> version;
        std::optional<bool> system;
        std::string interface_name;
    };

    inline auto resolve_outbound_member_meta(config::Config const& cfg, std::string_view name,
        std::optional<std::size_t> physical = {}) -> ResolvedOutboundMeta {
        if (name == "direct" || (!cfg.direct_outbound_name.empty() && name == cfg.direct_outbound_name))
            return {.type = "direct"};
        if (name == "block") return {.type = "block"};

        // The probe observes the selected leaf. A nested group's own mode still
        // belongs in the member list, independently of the current selection.
        if (auto group = config::selector_index(cfg, name))
            return {.type = std::string(control_group_mode(cfg.selectors[*group].mode))};
        if (!physical) {
            if (auto it = cfg.physical_index.find(name); it != cfg.physical_index.end()) physical = it->second;
            else physical = config::configured_outbound_index(cfg, name);
        }
        if (physical && *physical >= 2) {
            auto slot = *physical - 2;
            ResolvedOutboundMeta meta;
            if (!cfg.visit_outbound_lists([&](auto const& entries, std::string_view) {
                if (slot >= entries.size()) {
                    slot -= entries.size();
                    return true;
                }
                auto const& value = entries[slot].config;
                using T = std::remove_cvref_t<decltype(value)>;
                if constexpr (std::same_as<T, config::VlessOutbound>) meta.type = "vless";
                else if constexpr (std::same_as<T, config::ShadowsocksOutbound>) meta.type = "shadowsocks";
                else if constexpr (std::same_as<T, config::TrojanOutbound>) meta.type = "trojan";
                else if constexpr (std::same_as<T, config::AnyTlsOutbound>) meta.type = "anytls";
                else if constexpr (std::same_as<T, config::Hysteria2Outbound>) meta.type = "hysteria2";
                else if constexpr (std::same_as<T, config::SnellOutbound>) {
                    meta.type = "snell";
                    meta.version = static_cast<int>(value.version);
                } else if constexpr (std::same_as<T, config::ShadowTlsOutbound>) meta.type = "shadowtls";
                else if constexpr (std::same_as<T, config::TuicOutbound>) meta.type = "tuic";
                else if constexpr (std::same_as<T, config::MasqueOutbound>) meta.type = "masque";
                else if constexpr (std::same_as<T, config::SshOutbound>) meta.type = "ssh";
                else if constexpr (std::same_as<T, config::NaiveOutbound>) meta.type = "naive";
                else if constexpr (std::same_as<T, config::TcpProxyOutbound>)
                    meta.type = value.protocol == config::TcpProxyProtocol::plugin ? "plugin" : value.protocol == config::TcpProxyProtocol::http_connect ? "http" : "socks5";
                return false;
            })) return meta;
        }
        for (auto const& ep : cfg.endpoints) {
            if (ep.name == name)
                return {.type = std::string(config::endpoint_kind_name(ep.kind)), .kind = "endpoint",
                        .system = ep.is_system(), .interface_name = ep.l3().interface_name};
        }
        if (cfg.services.tor && name == "tor") return {.type = "tor"};
        return {};
    }

    template<class Listeners>
    auto active_endpoint_table(Listeners const& listeners, DnsMessageRuntime const& dns, relay::Server const* endpoint)
        -> relay::SharedOutboundsHandle {
        for (auto const& listener : listeners)
            if (listener.server && listener.server->shared_outbounds_handle())
                return listener.server->shared_outbounds_handle();
        if (auto table = dns.shared_outbounds_handle()) return table;
        return endpoint ? endpoint->shared_outbounds_handle() : relay::SharedOutboundsHandle{};
    }

    template<class Listeners, class Udp, class Hy2, class Masque, class Tuic, class Tun>
    auto build_runtime_components(
        Listeners const& listeners,
        std::optional<config::Config> const& running,
        DnsMessageRuntime const& dns_messages,
        Udp const& udp,
        Hy2 const& hy2,
        Masque const& masque,
        Tuic const& tuic,
        Tun const& tun,
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr,
        cli::EndpointSystemTunRuntime const* system_endpoints = nullptr, relay::Server const* endpoint = nullptr) -> control_api::RuntimeComponents {
        control_api::RuntimeComponents comp{};
        std::size_t tun_count = 0;
        bool ordinary_ok = true;
        for (auto const& l : listeners) {
            if (l.tun) { ++tun_count; continue; }
            if (!l.hy2 && !l.masque && !l.tuic && l.server && !l.server->healthy()) ordinary_ok = false;
        }
        bool listeners_ok = ordinary_ok && hy2.healthy() && masque.healthy() && tuic.healthy() && udp.healthy();
        comp.listeners.count = listeners.size();
        comp.listeners.healthy = listeners_ok;
        comp.listeners.state = listeners.empty() ? "disabled" : (listeners_ok ? "running" : "degraded");
        if (!listeners_ok) {
            comp.listeners.detail = !hy2.healthy() ? "hy2-failed" :
                !masque.healthy() ? "masque-failed" : !tuic.healthy() ? "tuic-failed" :
                !udp.healthy() ? "udp-failed" : "listener-failed";
        }
        bool has_dns = running && running->dns.has_value();
        bool has_dns_listener = dns_messages.has_listeners();
        bool dns_ok = !has_dns_listener || dns_messages.healthy();
        comp.dns.count = has_dns ? running->dns->servers.size() : (has_dns_listener ? 1u : 0u);
        comp.dns.healthy = dns_ok;
        comp.dns.state = (!has_dns && !has_dns_listener) ? "disabled" : (dns_ok ? "running" : "degraded");
        if (has_dns_listener) comp.dns.detail = dns_ok ? "listener" : "dns-listener-failed";
        else if (has_dns) comp.dns.detail = "resolver";

        bool tun_ok = tun_count == 0 || tun.healthy();
        comp.tun.count = tun_count;
        comp.tun.healthy = tun_ok;
        comp.tun.state = tun_count == 0 ? "disabled" : (tun_ok ? "running" : "degraded");
        if (tun_count > 0 && !tun_ok) comp.tun.detail = "tun-failed";

        auto ep_health = capture_endpoint_runtime_health(masque, tun, openvpn_servers, system_endpoints,
            active_endpoint_table(listeners, dns_messages, endpoint));
        auto ep_rows = running ? build_endpoints_snapshot(*running, ep_health) : std::vector<control_api::EndpointStatusMetric>{};
        std::size_t const ep_count = ep_rows.size();
        auto bad_ep = std::ranges::find_if(ep_rows, [](auto const& r) { return r.state != "running"; });
        bool const ep_ok = (bad_ep == ep_rows.end());
        comp.endpoints.count = ep_count;
        comp.endpoints.healthy = ep_ok;
        comp.endpoints.state = ep_count == 0 ? "disabled" : (ep_ok ? "running" : "degraded");
        if (!ep_ok) {
            if (bad_ep->type == "openvpn-server") comp.endpoints.detail = "openvpn-server-failed";
            else if (bad_ep->type == "masque-server") comp.endpoints.detail = "masque-server-failed";
            else if (bad_ep->type == "masque-client") comp.endpoints.detail = "masque-tun-failed";
            else comp.endpoints.detail = bad_ep->type + "-" + bad_ep->state;
        }
        return comp;
    }

    template<class Listeners, class Udp, class Hy2, class Masque, class Tuic, class Tun>
    auto sync_runtime_health(
        Listeners const& listeners,
        std::optional<config::Config> const& running,
        DnsMessageRuntime const& dns_messages,
        Udp const& udp,
        Hy2 const& hy2,
        Masque const& masque,
        Tuic const& tuic,
        Tun const& tun,
        ControlOperations const& operations,
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr,
        cli::EndpointSystemTunRuntime const* system_endpoints = nullptr, relay::Server const* endpoint = nullptr) -> control_api::RuntimeComponents {
        auto comp = build_runtime_components(listeners, running, dns_messages, udp, hy2, masque, tuic, tun,
            openvpn_servers, system_endpoints, endpoint);
        auto rs = operations.reload_status();
        publish_runtime_health({
            .active = true,
            .listeners_state = comp.listeners.state,
            .listeners_healthy = comp.listeners.healthy,
            .listeners_count = comp.listeners.count,
            .dns_state = comp.dns.state,
            .dns_healthy = comp.dns.healthy,
            .tun_state = comp.tun.state,
            .tun_healthy = comp.tun.healthy,
            .endpoints_state = comp.endpoints.state,
            .endpoints_healthy = comp.endpoints.healthy,
            .endpoints_count = comp.endpoints.count,
            .restart_required = rs.restart_required,
            .restart_reasons = std::move(rs.restart_reasons),
        });
        return comp;
    }

    template<class Listeners>
    auto build_control_api_snapshot(
        Listeners const& listeners,
        std::optional<config::Config> const& running,
        unsigned workers,
        std::span<std::string const> outbound_names,
        platform::network::Snapshot const* network,
        OutboundGroupHealth const* health,
        ControlOperations const& operations,
        LocalControl const& control,
        RuntimeRouteModeController const* route_mode = nullptr,
        control_api::SnapshotFields fields = control_api::SnapshotFields::all,
        std::optional<std::uint64_t> target_connection_id = std::nullopt,
        std::span<std::unique_ptr<RetiredTcpGeneration> const> retired_tcp = {},
        std::span<relay::TrafficBytes const> reclaimed_bytes = {},
        std::optional<control_api::RuntimeComponents> const& components = std::nullopt,
        cli::OpenVpnServerRuntime const* openvpn_servers = nullptr,
        EndpointRuntimeHealth const* endpoint_health = nullptr,
        relay::Server const* endpoint_server = nullptr,
        std::optional<relay::OutboundTraffic> const& traffic_by_tag = {}) -> control_api::ControlSnapshot {
        control_api::ControlSnapshot snap{};
        bool need_meta = control_api::has_field(fields, control_api::SnapshotFields::meta);
        bool need_listeners = control_api::has_field(fields, control_api::SnapshotFields::listeners);
        bool need_connections = control_api::has_field(fields, control_api::SnapshotFields::connections);
        bool need_groups = control_api::has_field(fields, control_api::SnapshotFields::groups);
        bool need_diagnostics = control_api::has_field(fields, control_api::SnapshotFields::diagnostics);
        bool need_metrics = control_api::has_field(fields, control_api::SnapshotFields::metrics);
        bool need_rules = control_api::has_field(fields, control_api::SnapshotFields::rules);
        bool need_endpoints = control_api::has_field(fields, control_api::SnapshotFields::endpoints);
        if (traffic_by_tag && control_api::has_field(fields, control_api::SnapshotFields::outbound_traffic))
            traffic_by_tag->snapshot([&](auto const& tag, auto up, auto down) {
                snap.outbound_traffic.push_back({tag, up, down});
            });
        if (fields == control_api::SnapshotFields::outbound_traffic) {
            snap.instance = std::string(operations.resolve_instance(control.instance()));
            return snap;
        }
        if (need_meta || need_metrics || need_diagnostics || need_endpoints) snap.control_generation = operations.generation();
        if (need_metrics || need_diagnostics) {
            auto diag = control.diagnostics();
            snap.authorized_requests = diag.authorized;
            snap.unauthorized_requests = diag.unauthorized;
            snap.expired_requests = diag.expired;
            snap.reply_failed = diag.reply_failed;
            snap.tun_tcp_resets = relay::tun_tcp_reset_counts();
            snap.quic_excessive_load = quic::excessive_load_total();
            snap.dns_detour_timeouts = detour_timeouts();
            snap.dns_detour_connect_timeouts = detour_connect_timeouts();
        }
        if (need_meta || need_diagnostics || need_endpoints) snap.instance = std::string(operations.resolve_instance(control.instance()));
        if (need_meta) {
            if (route_mode) {
                snap.route_mode = std::string(route_mode->mode_name());
                snap.global_outbound = route_mode->global_outbound_name;
            } else if (running) {
                snap.global_outbound = running->default_outbound_name;
            }
            if (running && !snap.global_outbound.empty())
                snap.global_outbound_display_name = std::string(running->outbound_display_name(snap.global_outbound));
            snap.workers = workers;
            snap.groups_version = health ? health->version() : 0;
            auto rs = operations.reload_status();
            snap.reload = {rs.last_operation_id, std::move(rs.last_state), rs.restart_required, std::move(rs.restart_reasons)};
            if (components) {
                snap.components = *components;
            } else {
                snap.components.listeners = {listeners.empty() ? "disabled" : "running", true, listeners.size(), {}};
                if (running && running->dns)
                    snap.components.dns = {"running", true, running->dns->servers.size(), running->dns->listen ? "listener" : "resolver"};
                std::size_t tun_n = running ? static_cast<std::size_t>(std::ranges::count_if(running->inbounds,
                    [](auto const& in) { return in.tun.has_value(); })) : 0u;
                if (tun_n > 0) snap.components.tun = {"running", true, tun_n, {}};
                if (running && !running->endpoints.empty())
                    snap.components.endpoints = {"running", true, running->endpoints.size(), {}};
            }
        }

        if (need_listeners || need_connections) {
            auto now = std::chrono::steady_clock::now();
            if (need_listeners) snap.listeners.reserve(listeners.size());
            auto collect_rows = [&](std::size_t index, std::span<relay::ActiveConnection> active_rows) {
                if (snap.connections.empty() && !target_connection_id) snap.connections.reserve(active_rows.size());
                for (auto& row : active_rows) {
                    if (target_connection_id && row.id != *target_connection_id) continue;
                    control_api::ConnectionMetric cm{};
                    cm.id = row.id;
                    cm.listener = index;
                    cm.protocol = std::string(relay::traffic_protocol_name(row.protocol));
                    cm.path = std::string(control_path(row.path));
                    cm.destination_port = row.destination_port;
                    cm.upload_only = row.upload_only();
                    cm.upload_bytes = row.bytes.upload();
                    cm.download_bytes = row.bytes.download();
                    cm.direct_upload_bytes = row.bytes.direct_upload;
                    cm.direct_download_bytes = row.bytes.direct_download;
                    cm.proxy_upload_bytes = row.bytes.proxy_upload;
                    cm.proxy_download_bytes = row.bytes.proxy_download;
                    cm.inbound = std::move(row.inbound_name);
                    if (row.source) cm.source = control_endpoint(*row.source);
                    cm.process_path = std::move(row.process_path);
                    cm.source_uid = row.source_uid;
                    cm.can_close = row.can_close;
                    if (now >= row.started)
                        cm.duration_ms = static_cast<std::uint64_t>(
                            std::chrono::duration_cast<std::chrono::milliseconds>(now - row.started).count());
                    if (row.route) {
                        cm.target = control_endpoint(row.route->target);
                        cm.route_mode = row.route->mode == relay::TrafficRouteMode::ordered ? "ordered" : "indexed";
                        cm.route_rule = row.route->rule ? std::to_string(*row.route->rule + 1) : "default";
                        if (row.route->outbound < outbound_names.size()) {
                            cm.outbound = outbound_names[row.route->outbound];
                            if (running) cm.outbound_display_name = std::string(running->outbound_display_name(cm.outbound));
                        }
                    }
                    snap.connections.push_back(std::move(cm));
                }
            };
            if (target_connection_id && fields == control_api::SnapshotFields::connections) {
                if (auto hit = find_control_connection(*target_connection_id, listeners, retired_tcp, endpoint_server))
                    collect_rows(hit->first, {&hit->second, 1});
                return snap;
            }
            auto add_listener = [](control_api::ListenerMetric& dst, std::size_t active, relay::TrafficBytes const& b) {
                dst.active_sessions += active;
                dst.upload_bytes += b.upload();
                dst.download_bytes += b.download();
                dst.direct_upload_bytes += b.direct_upload;
                dst.direct_download_bytes += b.direct_download;
                dst.proxy_upload_bytes += b.proxy_upload;
                dst.proxy_download_bytes += b.proxy_download;
            };
            for (std::size_t index = 0; index < listeners.size(); ++index) {
                auto const& listener = listeners[index];
                if (!need_connections) {
                    auto t = listener.server->traffic_totals();
                    control_api::ListenerMetric lm{index, listener.port};
                    add_listener(lm, t.active_sessions, t.bytes);
                    snap.listeners.push_back(lm);
                } else {
                    auto traffic = listener.server->traffic_snapshot();
                    if (need_listeners) {
                        control_api::ListenerMetric lm{index, listener.port};
                        add_listener(lm, traffic.active.size(), traffic.bytes);
                        snap.listeners.push_back(lm);
                    }
                    collect_rows(index, traffic.active);
                }
            }
            auto add_endpoint = [&](std::size_t active, relay::TrafficBytes const& b) {
                if (!need_listeners) return;
                if (!snap.endpoint_traffic) snap.endpoint_traffic = control_api::ListenerMetric{listeners.size(), 0};
                add_listener(*snap.endpoint_traffic, active, b);
            };
            for (auto const& gen : retired_tcp) {
                if (!gen) continue;
                auto const lim = listeners.empty() ? std::size_t{1} : std::min(gen->bucket_cap, listeners.size());
                for (std::size_t index = 0; index < gen->listeners.size(); ++index) {
                    auto const dst = std::min(index, lim - 1);
                    if (!need_connections) {
                        auto t = gen->listeners[index].server->traffic_totals();
                        if (!snap.listeners.empty()) add_listener(snap.listeners[dst], t.active_sessions, t.bytes);
                        else add_endpoint(t.active_sessions, t.bytes);
                    } else {
                        auto traffic = gen->listeners[index].server->traffic_snapshot();
                        if (need_listeners) {
                            if (!snap.listeners.empty()) add_listener(snap.listeners[dst], traffic.active.size(), traffic.bytes);
                            else add_endpoint(traffic.active.size(), traffic.bytes);
                        }
                        collect_rows(dst, traffic.active);
                    }
                }
            }
            if (endpoint_server) {
                if (!need_connections) {
                    auto t = endpoint_server->traffic_totals();
                    add_endpoint(t.active_sessions, t.bytes);
                } else {
                    auto traffic = endpoint_server->traffic_snapshot();
                    add_endpoint(traffic.active.size(), traffic.bytes);
                    collect_rows(listeners.size(), traffic.active);
                }
            }
            if (need_listeners) {
                for (std::size_t i = 0; i < reclaimed_bytes.size(); ++i) {
                    auto const& rb = reclaimed_bytes[i];
                    if (!snap.listeners.empty()) add_listener(snap.listeners[std::min(i, snap.listeners.size() - 1)], 0, rb);
                    else if (snap.endpoint_traffic || rb.upload() > 0 || rb.download() > 0) add_endpoint(0, rb);
                }
            }
        }
        if ((need_groups || need_metrics) && running) {
            auto generation = network ? std::optional(network->generation) : std::nullopt;
            snap.groups.reserve(running->selectors.size());
            for (std::size_t idx = 0; idx < running->selectors.size(); ++idx) {
                auto const& group = running->selectors[idx];
                auto& gm = snap.groups.emplace_back();
                gm.name = group.name;
                gm.mode = control_group_mode(group.mode);
                gm.manual_override = health && health->override_member(idx).has_value();
                if (need_groups) {
                    gm.selected = group.selected;
                    gm.display_name = running->outbound_display_name(group.name);
                    gm.selected_display_name = running->outbound_display_name(group.selected);
                    if (!group.selected_udp.empty() && group.selected_udp != group.selected) {
                        gm.selected_udp = group.selected_udp;
                        gm.selected_udp_display_name = running->outbound_display_name(group.selected_udp);
                    }
                    gm.members.reserve(group.members.size());
                } else if (!health) continue;
                for (std::size_t m = 0; m < group.members.size(); ++m) {
                    auto obs = health ? health->observe(*running, idx, m, generation) :
                        OutboundGroupHealth::Observation{.state = "not-probed"};
                    if (!need_groups) {
                        if (obs.state == "up") ++gm.members_up;
                        continue;
                    }
                    auto meta = resolve_outbound_member_meta(*running, group.members[m], obs.outbound);
                    gm.members.push_back({group.members[m], std::string(obs.state), obs.latency_ms,
                        obs.ewma_ms, obs.last_status, obs.breaker_open,
                        std::string(running->outbound_display_name(group.members[m])),
                        meta.type, std::move(meta.type), std::move(meta.kind), meta.version, meta.system, std::move(meta.interface_name)});
                }
            }
        }
        if (need_endpoints && running) {
            snap.endpoints = endpoint_health ? build_endpoints_snapshot(*running, *endpoint_health)
                : build_endpoints_snapshot(*running, !components || components->endpoints.detail != "masque-server-failed",
                    !components || components->endpoints.detail != "masque-tun-failed", openvpn_servers);
        }
        if (need_rules && running) snap.rules = build_rules_snapshot(*running);
        return snap;
    }
}
