// Private command adapter for the CLI host. Socket transport owns packet limits
// and peer authorization; Session workers keep ownership of connection close.
export module cli.proxy_control;
export import :format;
import std;
import cli.control;
import cli.dns_live_query;
import cli.proxy_control_operations;
import cli.proxy_group_health;
import cli.proxy_listener;
import cli.proxy_mode;
import cli.proxy_outbound_probe;
import cli.proxy_run_state;
import cli.proxy_selector_state;
import config;
import dns.reverse;
import functional;
import platform.network_state;
import relay;
import state.core;
import state.dns_cache;
import state.file;
import state.maintenance;
import state.ruleset_cache;

export namespace cli::run_detail {
    template<class Listeners>
    auto find_control_connection(std::uint64_t id, Listeners const& listeners,
        std::span<std::unique_ptr<RetiredTcpGeneration> const> retired_tcp, relay::Server const* endpoint_server)
        -> std::optional<std::pair<std::size_t, relay::ActiveConnection>> {
        for (std::size_t idx = 0; idx < listeners.size(); ++idx)
            if (auto row = listeners[idx].server->find_connection(id)) return std::pair{idx, std::move(*row)};
        for (auto const& gen : retired_tcp) {
            if (!gen) continue;
            auto const lim = std::max(std::size_t{1}, std::min(gen->bucket_cap, listeners.size()));
            for (std::size_t idx = 0; idx < gen->listeners.size(); ++idx)
                if (auto row = gen->listeners[idx].server->find_connection(id))
                    return std::pair{std::min(idx, lim - 1), std::move(*row)};
        }
        if (endpoint_server) {
            if (auto row = endpoint_server->find_connection(id)) return std::pair{std::size_t{0}, std::move(*row)};
        }
        return std::nullopt;
    }

    template<class Listeners>
    auto control_request(Listeners& listeners, std::optional<config::Config>& running, unsigned workers,
        std::span<std::string const> outbound_names, std::span<std::string_view const> args,
        functional::function_ref<std::expected<bool, std::string>(config::Config const&, std::string_view, std::string_view, bool)> publish,
        std::optional<std::uint64_t> listener_generation, platform::network::Snapshot const* network,
        OutboundGroupHealth* health, ControlRole role, ControlOperations& operations, LocalControl const& control,
        dns::ReverseCache* reverse_cache = nullptr, RuntimeRouteModeController* route_mode = nullptr,
        AdHocOutboundProber* prober = nullptr, bool reload_supported = true,
        std::span<std::unique_ptr<RetiredTcpGeneration> const> retired_tcp = {},
        std::span<relay::TrafficBytes const> reclaimed_bytes = {},
        std::optional<functional::function_ref<ReloadOutcome()>> reload_preflight = std::nullopt,
        bool include_reload_restart = false,
        CoreComponentHealthState const* component_health = nullptr,
        relay::Server* endpoint_server = nullptr, std::optional<functional::function_ref<void()>> reset_network = {})
        -> std::expected<std::string, std::string> {
        auto command = args.front();
        if (role == ControlRole::reader && command != "status" && command != "operation" &&
            command != "events" && command != "diagnostics" && command != "probe-result" &&
            command != "dns-query-result" &&
            !(command == "mode" && args.size() == 1)) return std::unexpected("permission-denied");
        auto flush_dns_caches = [&]() {
            if (reverse_cache) (void)reverse_cache->clear();
            for (auto& l : listeners) if (l.server) l.server->clear_dns_caches();
            for (auto const& g : retired_tcp) if (g) for (auto& l : g->listeners) if (l.server) l.server->clear_dns_caches();
            if (endpoint_server) endpoint_server->clear_dns_caches();
            LiveDnsQueryHub::instance().clear_active_dns_caches();
        };
        if (command == "mode") {
            if (!route_mode) return std::unexpected("mode-unavailable");
            auto pm = route_mode->shared->mode.load(std::memory_order_acquire);
            auto po = route_mode->shared->global_outbound.load(std::memory_order_acquire);
            auto res = route_mode->handle_command(running, role, args, operations);
            if (args.size() >= 2 && (route_mode->shared->mode.load(std::memory_order_acquire) != pm ||
                    route_mode->shared->global_outbound.load(std::memory_order_acquire) != po)) flush_dns_caches();
            return res;
        }
        if (command == "connection" && args.size() == 2) {
            auto id = control_number(args[1]);
            if (!id || !*id) return std::unexpected("invalid-id");
            auto now = std::chrono::steady_clock::now();
            auto format_row = [&](std::size_t idx, relay::ActiveConnection const& row) -> std::string {
                auto dur = now >= row.started ? std::chrono::duration_cast<std::chrono::milliseconds>(now - row.started).count() : 0;
                auto out = std::format("id={} listener={} protocol={} path={} destination-port={} duration-ms={} can-close={} upload={} download={} direct-upload={} direct-download={} proxy-upload={} proxy-download={}",
                    row.id, idx, relay::traffic_protocol_name(row.protocol), control_path(row.path),
                    row.destination_port, dur, row.can_close ? 1 : 0, row.bytes.upload(), row.bytes.download(),
                    row.bytes.direct_upload, row.bytes.direct_download, row.bytes.proxy_upload, row.bytes.proxy_download);
                if (!row.inbound_name.empty()) append_control(out, " inbound={}", control_name(row.inbound_name));
                if (row.source) append_control(out, " source={}", control_endpoint(*row.source));
                if (!row.process_path.empty()) append_control(out, " process-path={:?}", row.process_path);
                if (row.source_uid) append_control(out, " source-uid={}", *row.source_uid);
                if (row.route) {
                    append_control(out, " target={} route-mode={} route-rule={}", control_endpoint(row.route->target),
                        row.route->mode == relay::TrafficRouteMode::ordered ? "ordered" : "indexed",
                        row.route->rule ? std::to_string(*row.route->rule + 1) : "default");
                    if (row.route->outbound < outbound_names.size())
                        append_control(out, " outbound={}", control_name(outbound_names[row.route->outbound]));
                }
                out.push_back('\n');
                return out;
            };
            if (auto hit = find_control_connection(*id, listeners, retired_tcp, endpoint_server))
                return format_row(hit->first, hit->second);
            return std::unexpected("unknown-connection");
        }
        if (command == "events" && args.size() <= 3)
            return operations.events(args, operations.resolve_instance(control.instance()));
        if (command == "diagnostics" && args.size() == 1) {
            auto info = control.diagnostics();
            return std::format("authorized={} unauthorized={} expired={} reply-failed={}\n",
                info.authorized, info.unauthorized, info.expired, info.reply_failed);
        }
        if (command == "reload" && args.size() == 1) {
            if (!running || !reload_supported) return std::unexpected("reload-unavailable");
            if (include_reload_restart && reload_preflight) {
                auto pre = (*reload_preflight)();
                return operations.queue_reload(pre.restart_required, pre.restart_reasons, true);
            }
            return operations.queue_reload(false, {}, include_reload_restart);
        }
        if (command == "flush-fakeip" && args.size() == 1) {
            auto flushed = LiveDnsQueryHub::instance().flush_active_fakeip();
            if (!flushed) return std::unexpected("fakeip-unavailable");
            operations.published();
            operations.record(ControlOperations::EventKind::cache_cleared);
            return std::format("flushed={}\n", *flushed);
        }
        if (command == "dns-query" && (args.size() == 3 || args.size() == 4)) {
            auto qtype = control_number(args[2]);
            if (!qtype || !*qtype || *qtype > 65535u) return std::unexpected("invalid-qtype");
            std::string server = args.size() == 4 ? std::string(args[3]) : std::string{};
            auto active_ob = !listeners.empty() ? listeners.front().server->shared_outbounds_handle() : relay::SharedOutboundsHandle{};
            auto cfg_gen = listener_generation.value_or(1);
            return LiveDnsQueryHub::instance().enqueue(running, std::string(args[1]),
                static_cast<std::uint16_t>(*qtype), std::move(server), 5000, std::move(active_ob), cfg_gen);
        }
        if (command == "dns-query-result" && args.size() == 2) {
            auto id = control_number(args[1]);
            if (!id || !*id) return std::unexpected("invalid-id");
            return LiveDnsQueryHub::instance().result(*id);
        }
        if (command == "clear-cache" && (args.size() == 1 || args.size() == 2)) {
            auto target = args.size() == 2 ? args[1] : std::string_view("all");
            if (target != "all" && target != "dns" && target != "rulesets" && target != "fakeip")
                return std::unexpected("invalid-cache-target");
            bool clear_dns = (target == "all" || target == "dns"), clear_rules = (target == "all" || target == "rulesets"), clear_fakeip = (target == "all" || target == "fakeip");
            if (running) {
                auto options = running->state.value_or(config::StateOptions{});
                if (!options.cache_directory.empty()) {
                    auto dir = ::state::ensure_private_directory(options.cache_directory);
                    if (!dir) return std::unexpected(std::string(::state::describe(dir.error().stage)));
                    if (clear_dns) if (auto d = ::state::DnsCache(options.cache_directory, options.dns_cache_max_bytes).clear(); !d) return std::unexpected(std::string(::state::describe(d.error().stage)));
                    if (clear_rules) if (auto d = ::state::RulesetCache(options.cache_directory, {options.ruleset_cache_max_bytes}).clear(); !d) return std::unexpected(std::string(::state::describe(d.error().stage)));
                }
            }
            if (clear_dns) flush_dns_caches();
            std::optional<std::size_t> fakeip_flushed;
            if (clear_fakeip) {
                fakeip_flushed = LiveDnsQueryHub::instance().flush_active_fakeip();
                if (target == "fakeip" && !fakeip_flushed) return std::unexpected("fakeip-unavailable");
            }
            operations.published();
            operations.record(ControlOperations::EventKind::cache_cleared);
            if (fakeip_flushed)
                return std::format("cleared={} fakeip-flushed={}\n",
                    target == "all" ? "dns,rulesets,fakeip" : target, *fakeip_flushed);
            return std::format("cleared={}\n", target == "all" ? "dns,rulesets" : target);
        }
        if (command == "network-change" && (args.size() == 1 || args.size() == 2)) {
            if (!reset_network) return std::unexpected("network-change-unavailable");
            if (health) health->invalidate_network();
            if (prober) prober->invalidate_network();
            (*reset_network)();
            if (reverse_cache) (void)reverse_cache->clear();
            operations.published();
            operations.record(ControlOperations::EventKind::network_changed);
            return std::format("network-changed control-generation={}\n", operations.generation());
        }
        if (command == "close-any" && args.size() == 2) {
            auto id = control_number(args[1]);
            if (!id || !*id) return std::unexpected("invalid-id");
            bool unavailable = false;
            auto try_close = [&](auto& srv) -> std::optional<std::string> {
                auto rc = srv.request_traffic_close(*id);
                if (rc == relay::TrafficCloseRequest::queued) { operations.record(ControlOperations::EventKind::close_queued); return std::string("queued\n"); }
                if (rc == relay::TrafficCloseRequest::unavailable) unavailable = true;
                return std::nullopt;
            };
            for (auto& listener : listeners) if (auto r = try_close(*listener.server)) return *r;
            for (auto const& gen : retired_tcp) if (gen) for (auto& listener : gen->listeners) if (auto r = try_close(*listener.server)) return *r;
            if (endpoint_server) if (auto r = try_close(*endpoint_server)) return *r;
            return std::unexpected(unavailable ? "close-unavailable" : "unknown-connection");
        }
        if (command == "close-all" && args.size() == 1) {
            std::size_t closed = 0;
            auto close_srv = [&](auto& srv) {
                for (auto const& row : srv.traffic_snapshot().active)
                    if (srv.request_traffic_close(row.id) == relay::TrafficCloseRequest::queued) ++closed;
            };
            for (auto& listener : listeners) close_srv(*listener.server);
            for (auto const& gen : retired_tcp) if (gen) for (auto& listener : gen->listeners) close_srv(*listener.server);
            if (endpoint_server) close_srv(*endpoint_server);
            if (closed > 0) operations.record(ControlOperations::EventKind::close_queued);
            return std::format("closed={}\n", closed);
        }
        if (command == "probe-outbound" && args.size() >= 2 && args.size() <= 5) {
            if (!running || !prober) return std::unexpected("probe-unavailable");
            std::string_view url = args.size() >= 3 ? args[2] : std::string_view{};
            if (url == "-") url = {};
            std::optional<std::uint32_t> timeout_ms;
            if (args.size() >= 4 && args[3] != "-") {
                auto parsed = control_number(args[3]);
                if (!parsed || *parsed == 0 || *parsed > 3600000u) return std::unexpected("invalid-timeout");
                timeout_ms = static_cast<std::uint32_t>(*parsed);
            }
            std::string_view mode = args.size() >= 5 ? args[4] : std::string_view{};
            auto res = prober->enqueue(*running, args[1], url, timeout_ms, mode, listeners_support_outbound_probe(listeners));
            if (res) operations.record(ControlOperations::EventKind::probe_triggered);
            return res;
        }
        if (command == "probe-result" && args.size() == 2) {
            if (!prober) return std::unexpected("probe-unavailable");
            auto id = control_number(args[1]);
            if (!id || !*id) return std::unexpected("invalid-id");
            return prober->result(*id);
        }
        if (command == "probe" && args.size() == 2) {
            if (!running) return std::unexpected("unknown-group");
            auto group = std::ranges::find(running->selectors, args[1], [](auto const& x) noexcept -> auto const& { return x.name; });
            if (group == running->selectors.end()) return std::unexpected("unknown-group");
            if (group->mode != config::OutboundGroupMode::url_test && group->mode != config::OutboundGroupMode::fallback &&
                (group->mode != config::OutboundGroupMode::load_balance || group->probe.url.empty()))
                return std::unexpected("not-probe-group");
            auto index = static_cast<std::size_t>(group - running->selectors.begin());
            auto round = health ? health->trigger_probe(index) : nullptr;
            if (!round) return std::unexpected("probe-unavailable");
            return std::format("group={} probe=triggered id={} state=pending\n",
                control_name(group->name), operations.track_probe(std::move(round)));
        }
        if (command == "operation" && args.size() == 2)
            return operations.operation(args[1]);
        if (command == "group-health" && args.size() == 2) {
            if (!running) return std::unexpected("unknown-group");
            auto group = std::ranges::find(running->selectors, args[1], [](auto const& x) noexcept -> auto const& { return x.name; });
            if (group == running->selectors.end()) return std::unexpected("unknown-group");
            auto index = static_cast<std::size_t>(group - running->selectors.begin());
            auto generation = network ? std::optional(network->generation) : std::nullopt;
            auto overridden = health && health->override_member(index).has_value();
            auto result = std::format("group={} mode={} selected={}{}\n",
                control_name(group->name), control_group_mode(group->mode), control_name(group->selected),
                overridden ? " override=1" : "");
            for (auto const& [member, name] : std::views::enumerate(group->members)) {
                auto row = health ? health->observe(*running, index, member, generation) :
                    OutboundGroupHealth::Observation{.outbound = config::configured_outbound_index(*running, name), .state = "not-probed"};
                append_control(result, "member={} state={} probing={}", control_name(name), row.state, row.probing ? 1 : 0);
                if (row.outbound && *row.outbound < outbound_names.size())
                    append_control(result, " outbound={}", control_name(outbound_names[*row.outbound]));
                if (row.latency_ms) append_control(result, " latency-ms={}", *row.latency_ms);
                if (row.ewma_ms) append_control(result, " ewma-ms={}", *row.ewma_ms);
                if (row.last_status) append_control(result, " last-status={}", *row.last_status);
                if (row.breaker_open) result += " breaker=1";
                if (row.age) append_control(result, " sample-age-ms={}", row.age->count());
                result += '\n';
            }
            return result;
        }
        if (command == "user-usage" && args.size() == 2) {
            auto index = control_number(args[1]);
            if (!index || *index >= listeners.size()) return std::unexpected("unknown-listener");
            auto* principals = listeners[*index].server->principal_policy();
            if (!principals) return std::unexpected("no-authenticated-users");
            std::string result;
            for (auto const& budget : principals->entries()) {
                auto usage = budget.usage();
                append_control(result, "user={} connections={} streams={} rejected-connections={} rejected-streams={}",
                    control_name(budget.limits().name), usage.connections, usage.streams, usage.rejected_connections, usage.rejected_streams);
                if (budget.bytes().metered()) {
                    auto bytes = budget.bytes().usage();
                    append_control(result, " upload={} download={} unconfirmed={} byte-limit-denials={}",
                        bytes.uploaded, bytes.downloaded, bytes.unconfirmed, bytes.denied);
                }
                result += '\n';
            }
            return result;
        }
        if (command == "status" && args.size() == 1) {
            std::string result = std::format("state=running workers={} listeners={}\n", workers, listeners.size());
            append_control(result, "control-generation={}\ninstance={}\n", operations.generation(), operations.resolve_instance(control.instance()));
            if (listener_generation) append_control(result, "listener-generation={}\n", *listener_generation);
            if (network) {
                std::size_t ipv4_defaults = 0, ipv6_defaults = 0;
                for (auto const& route : network->routes) {
                    if (!route.default_route()) continue;
                    if (route.family == platform::network::constants::af_inet) ++ipv4_defaults;
                    else if (route.family == platform::network::constants::af_inet6) ++ipv6_defaults;
                }
                append_control(result, "network-generation={} links={} addresses={} default-ipv4-routes={} default-ipv6-routes={}\n",
                    network->generation, network->links.size(), network->addresses.size(), ipv4_defaults, ipv6_defaults);
            } else result += "network-generation=unknown\n";
            struct ListenerTotals { std::uint16_t port; std::size_t active; relay::TrafficBytes bytes; };
            std::vector<ListenerTotals> totals;
            totals.reserve(listeners.size());
            for (auto const& listener : listeners) {
                auto t = listener.server->traffic_totals();
                totals.push_back({listener.port, t.active_sessions, t.bytes});
            }
            bool has_recl = std::ranges::any_of(reclaimed_bytes, [](auto const& b) { return b.upload() || b.download(); });
            if (totals.empty() && (endpoint_server || has_recl ||
                std::ranges::any_of(retired_tcp, [](auto const& g) { return g && !g->listeners.empty(); })))
                totals.push_back({0, 0, {}});
            if (!totals.empty()) {
                for (auto const& gen : retired_tcp) {
                    if (!gen) continue;
                    auto const lim = std::min(gen->bucket_cap, totals.size());
                    for (std::size_t r = 0; r < gen->listeners.size(); ++r) {
                        auto rt = gen->listeners[r].server->traffic_totals();
                        auto& slot = totals[std::min(r, lim - 1)]; slot.active += rt.active_sessions; slot.bytes += rt.bytes;
                    }
                }
                if (endpoint_server) { auto et = endpoint_server->traffic_totals(); totals.front().active += et.active_sessions; totals.front().bytes += et.bytes; }
                for (std::size_t i = 0; i < reclaimed_bytes.size(); ++i) totals[std::min(i, totals.size() - 1)].bytes += reclaimed_bytes[i];
            }
            for (std::size_t index = 0; index < totals.size(); ++index) {
                auto const& t = totals[index];
                append_control(result, "listener={} port={} active={} upload={} download={} direct-upload={} direct-download={} proxy-upload={} proxy-download={}\n",
                    index, t.port, t.active, t.bytes.upload(), t.bytes.download(),
                    t.bytes.direct_upload, t.bytes.direct_download, t.bytes.proxy_upload, t.bytes.proxy_download);
            }
            if (component_health) {
                append_control(result, "component=listeners state={} healthy={} count={}\n"
                    "component=dns state={} healthy={}\ncomponent=tun state={} healthy={}\n",
                    component_health->listeners_state, component_health->listeners_healthy ? 1 : 0, component_health->listeners_count,
                    component_health->dns_state, component_health->dns_healthy ? 1 : 0,
                    component_health->tun_state, component_health->tun_healthy ? 1 : 0);
            }
            if (auto rs = operations.reload_status(); rs.restart_required) {
                append_control(result, "restart-required=1 restart-reasons={}\n", join_restart_reasons(rs.restart_reasons));
            }
            if (running && role == ControlRole::administrator)
                for (std::size_t idx = 0; idx < running->selectors.size(); ++idx) {
                    auto const& group = running->selectors[idx];
                    auto overridden = health && health->override_member(idx).has_value();
                    append_control(result, "group={} selected={}{}\n", control_name(group.name),
                        control_name(group.selected), overridden ? " override=1" : "");
                }
            return result;
        }
        auto mutation = command == "select" || command == "close";
        if (mutation && (args.size() == 4 || args.size() == 5)) {
            auto generation = control_number(args[3]);
            if (!generation || !*generation) return std::unexpected("invalid-generation");
            if (*generation != operations.generation() || (args.size() == 5 && args[4] != operations.resolve_instance(control.instance())))
                return std::unexpected("stale-generation");
        }
        if ((command == "connections" && (args.size() == 2 || args.size() == 3)) ||
            (command == "close" && args.size() >= 3 && args.size() <= 5)) {
            auto index = control_number(args[1]);
            bool has_retired = std::ranges::any_of(retired_tcp, [](auto const& g) { return g && !g->listeners.empty(); });
            bool has_recl = std::ranges::any_of(reclaimed_bytes, [](auto const& b) { return b.upload() || b.download(); });
            bool virtual_zero = listeners.empty() && index && *index == 0 && (endpoint_server || has_retired || (command == "connections" && has_recl));
            if (!index || (*index >= listeners.size() && !virtual_zero)) return std::unexpected("unknown-listener");
            auto cursor = args.size() >= 3 ? control_number(args[2]) : std::optional<std::uint64_t>{0};
            if (!cursor) return std::unexpected("invalid-id");
            relay::Server* primary = !listeners.empty() ? listeners[*index].server.get() : endpoint_server;
            if (command == "close") {
                bool unavailable = false;
                auto try_close_one = [&](auto& srv) -> std::optional<std::string> {
                    auto rc = srv.request_traffic_close(*cursor);
                    if (rc == relay::TrafficCloseRequest::queued) { operations.record(ControlOperations::EventKind::close_queued); return std::string("queued\n"); }
                    if (rc == relay::TrafficCloseRequest::unavailable) unavailable = true;
                    return std::nullopt;
                };
                if (primary) if (auto r = try_close_one(*primary)) return *r;
                for (auto const& gen : retired_tcp) {
                    if (!gen || (listeners.empty() && *index != 0)) continue;
                    auto const lim = listeners.empty() ? std::size_t{1} : std::min(gen->bucket_cap, listeners.size());
                    for (std::size_t r = 0; r < gen->listeners.size(); ++r)
                        if (listeners.empty() || std::min(r, lim - 1) == *index)
                            if (auto res = try_close_one(*gen->listeners[r].server)) return *res;
                }
                if (*index == 0 && endpoint_server && !listeners.empty()) if (auto r = try_close_one(*endpoint_server)) return *r;
                return std::unexpected(unavailable ? "close-unavailable" : "unknown-connection");
            }
            std::vector<relay::ActiveConnection> rows;
            if (primary) rows = primary->traffic_snapshot().active;
            if (*index == 0 && endpoint_server && !listeners.empty()) {
                auto es = endpoint_server->traffic_snapshot();
                rows.insert(rows.end(), std::make_move_iterator(es.active.begin()), std::make_move_iterator(es.active.end()));
            }
            for (auto const& gen : retired_tcp) {
                if (!gen || (listeners.empty() && *index != 0)) continue;
                auto const lim = listeners.empty() ? std::size_t{1} : std::min(gen->bucket_cap, listeners.size());
                for (std::size_t r = 0; r < gen->listeners.size(); ++r) {
                    if (!listeners.empty() && std::min(r, lim - 1) != *index) continue;
                    auto rs = gen->listeners[r].server->traffic_snapshot();
                    rows.insert(rows.end(), std::make_move_iterator(rs.active.begin()), std::make_move_iterator(rs.active.end()));
                }
            }
            std::ranges::sort(rows, {}, [](auto const& x) noexcept { return x.id; });
            auto next = std::ranges::upper_bound(rows, *cursor, {}, [](auto const& x) noexcept { return x.id; });
            std::string result;
            for (std::size_t count = 0; next != rows.end() && count < 96; ++count, ++next) {
                auto const& row = *next;
                auto const start = result.size();
                append_control(result, "id={} protocol={} path={} source-port={} destination-port={} can-close={} upload={} download={} direct-upload={} direct-download={} proxy-upload={} proxy-download={}",
                    row.id, relay::traffic_protocol_name(row.protocol), control_path(row.path),
                    row.source ? row.source->port : 0, row.destination_port, row.can_close ? 1 : 0,
                    row.bytes.upload(), row.bytes.download(),
                    row.bytes.direct_upload, row.bytes.direct_download, row.bytes.proxy_upload, row.bytes.proxy_download);
                if (!row.process_path.empty()) append_control(result, " process-path={:?}", row.process_path);
                if (row.source_uid) append_control(result, " source-uid={}", *row.source_uid);
                if (row.transparent_datagram) {
                    auto const& incoming = *row.transparent_datagram;
                    if (row.source) append_control(result, " transport-source={}", control_endpoint(*row.source));
                    append_control(result, " original-destination={}", control_endpoint(incoming.original_destination));
                    if (incoming.ingress_ifindex) append_control(result, " ingress-ifindex={}", incoming.ingress_ifindex);
                }
                if (row.route_generation) append_control(result, " route-generation={}", row.route_generation);
                if (row.route) {
                    auto const& r = *row.route;
                    append_control(result, " route-mode={} route-target={}", r.mode == relay::TrafficRouteMode::ordered ? "ordered" : "indexed", control_endpoint(r.target));
                    if (r.rule) append_control(result, " route-rule={}", *r.rule + 1);
                    else result += " route-rule=default";
                    if (r.predicate) append_control(result, " route-predicate={}", *r.predicate + 1);
                    if (r.outbound < outbound_names.size()) append_control(result, " outbound={}", control_name(outbound_names[r.outbound]));
                    append_control(result, " outbound-index={}", r.outbound);
                }
                if (result.size() >= 60 * 1024) {
                    if (!start) return std::unexpected("reply-too-large");
                    result.resize(start);
                    break;
                }
                result.push_back('\n');
            }
            if (next != rows.end()) append_control(result, "next={}\n", std::prev(next)->id);
            return result;
        }
        if (command == "select" && args.size() >= 3 && args.size() <= 5) {
            if (!running) return std::unexpected("selection-unavailable");
            auto requested = *running;
            auto group = std::ranges::find(requested.selectors, args[1], [](auto const& x) noexcept -> auto const& { return x.name; });
            if (group == requested.selectors.end()) return std::unexpected("unknown-group");
            auto index = static_cast<std::size_t>(group - requested.selectors.begin());
            if (group->mode == config::OutboundGroupMode::url_test) {
                if (!health) return std::unexpected("selection-unavailable");
                auto generation = network ? std::optional(network->generation) : std::nullopt;
                bool const reset = args[2] == "--auto";
                auto const now = std::chrono::steady_clock::now();
                std::string target_member;
                if (reset) {
                    auto best = health->best_up_member(*running, index, generation, now);
                    target_member = best ? std::string(*best) : group->selected;
                } else {
                    if (std::ranges::find(group->members, args[2]) == group->members.end())
                        return std::unexpected("unknown-group-member");
                    target_member = std::string(args[2]);
                }
                group->selected = target_member;
                // Rebinding preserves an explicit UDP selection. Drop the old one
                // so a manual choice or reset also moves UDP when supported.
                group->selected_udp.clear();
                if (!config::outbound_supports_udp(*running, target_member)) {
                    if (auto udp = health->best_up_member(*running, index, generation, now, true))
                        group->selected_udp = *udp;
                }
                auto candidate = config::reselect_outbounds(*running, requested);
                if (!candidate) return std::unexpected(std::move(candidate.error()));
                auto published = publish(*candidate, args[1], target_member, false);
                if (!published) return std::unexpected(std::move(published.error()));
                if (reset) health->clear_override(index);
                else health->set_override(index, target_member);
                *running = std::move(*candidate);
                if (route_mode) route_mode->sync(*running);
                operations.published(); operations.record(ControlOperations::EventKind::selector_changed);
                return std::format("group={} selected={} override={}\n", control_name(args[1]), control_name(target_member), reset ? 0 : 1);
            }
            if (group->mode != config::OutboundGroupMode::select) return std::unexpected("group-is-automatic");
            if (std::ranges::find(group->members, args[2]) == group->members.end()) return std::unexpected("unknown-group-member");
            group->selected = args[2];
            auto candidate = config::reselect_outbounds(*running, requested);
            if (!candidate) return std::unexpected(std::move(candidate.error()));
            auto response = std::format("group={} selected={}\n", control_name(args[1]), control_name(args[2]));
            auto published = publish(*candidate, args[1], args[2], true);
            if (!published) return std::unexpected(std::move(published.error()));
            *running = std::move(*candidate);
            if (route_mode) route_mode->sync(*running);
            operations.published(); operations.record(ControlOperations::EventKind::selector_changed);
            if (!*published) return std::unexpected("selector-active-persistence-uncertain");
            return response;
        }
        return std::unexpected("invalid-command-or-arguments");
    }
}
