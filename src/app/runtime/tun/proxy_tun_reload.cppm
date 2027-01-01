// Routed TUN live hot-reload for inline routing rules and DNS server/rule snapshots.
export module cli.proxy_tun_reload;
import std;
import cli.control;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_control_operations;
import cli.proxy_dns_reload;
import cli.proxy_group_health;
import cli.proxy_listener;
import cli.proxy_log;
import cli.proxy_mode;
import cli.proxy_run_state;
import cli.proxy_selector_state;
import cli.route_files;
import cli.tun_enabled;
import config;
import dns.policy;
import dns.reverse;
import functional;
import logging.cli;
import platform.network_state;
import relay;
import rules;

export namespace cli::run_detail {
    struct TunReloadRuntime {
        std::vector<Listener>& listeners;
        std::optional<config::Config>& reload_config;
        DnsMessageRuntime& dns_messages;
        std::shared_ptr<relay::RouteSnapshots>& route_snapshots;
        std::optional<route_config::RouteFiles>& group_route_files;
        std::optional<OutboundGroupHealth>& group_health;
        std::string& reload_identity;
        logging::Runtime const& logs;
        std::shared_ptr<dns::ReverseCache>& reverse_cache;
        ReloadFiles& reload_files;
        std::uint64_t config_generation = 0;
        std::shared_ptr<::platform::network::Monitor const> network{};
    };

    struct TunLiveReload {
        struct AppliedRouteSets {
            std::vector<std::string> includes;
            std::vector<std::string> excludes;
            bool unknown = false;
        };
        struct PendingTunUpdate {
            std::size_t index;
            config::TunInbound tun;
            config::TunInbound previous_tun;
            AppliedRouteSets sets;
        };
        std::string tun_live_identity;
        std::vector<AppliedRouteSets> applied_route_sets;

        auto record_initial_route_sets(config::Config const& cfg, route_config::RouteFiles const& files)
            -> std::expected<void, std::string> {
            applied_route_sets.clear();
            applied_route_sets.resize(cfg.inbounds.size());
            for (std::size_t i = 0; i < cfg.inbounds.size(); ++i) {
                auto const& in = cfg.inbounds[i];
                if (!in.tun) continue;
                auto copy = *in.tun;
                if (!copy.route_address_sets.empty() || !copy.route_exclude_address_sets.empty()) {
                    if (auto ok = route_config::apply_tun_route_sets(copy, files); !ok) return ok;
                }
                applied_route_sets[i] = {std::move(copy.route_includes), std::move(copy.route_excludes), false};
            }
            return {};
        }

        auto plan_route_set_updates(config::Config const& cfg, route_config::RouteFiles const& files) const
            -> std::expected<std::vector<PendingTunUpdate>, std::string> {
            std::vector<PendingTunUpdate> pending;
            for (std::size_t i = 0; i < cfg.inbounds.size(); ++i) {
                auto const& in = cfg.inbounds[i];
                if (!in.tun) continue;
                bool has_sets = !in.tun->route_address_sets.empty() || !in.tun->route_exclude_address_sets.empty();
                bool is_unknown = i < applied_route_sets.size() && applied_route_sets[i].unknown;
                bool had_applied = i < applied_route_sets.size() &&
                    (is_unknown || !applied_route_sets[i].includes.empty() || !applied_route_sets[i].excludes.empty());
                if (!has_sets && !had_applied) continue;
                auto copy = *in.tun;
                if (has_sets) {
                    if (auto ok = route_config::apply_tun_route_sets(copy, files); !ok) return std::unexpected(std::move(ok.error()));
                }
                if (i >= applied_route_sets.size() || is_unknown ||
                    copy.route_includes != applied_route_sets[i].includes ||
                    copy.route_excludes != applied_route_sets[i].excludes) {
                    auto prev_tun = *in.tun;
                    if (i < applied_route_sets.size()) {
                        prev_tun.route_includes = applied_route_sets[i].includes;
                        prev_tun.route_excludes = applied_route_sets[i].excludes;
                    }
                    AppliedRouteSets next_sets{copy.route_includes, copy.route_excludes, false};
                    pending.push_back({i, std::move(copy), std::move(prev_tun), std::move(next_sets)});
                }
            }
            return pending;
        }

        auto commit_route_set_updates(std::span<PendingTunUpdate> pending, std::size_t inbound_count, auto&& apply_fn)
            -> std::expected<void, std::string> {
            if (pending.empty()) return {};
            if (applied_route_sets.size() < inbound_count) applied_route_sets.resize(inbound_count);
            std::vector<std::size_t> applied_indices;
            applied_indices.reserve(pending.size());
            bool rolled_back = false;
            auto rollback_applied = [&](std::string* rb_err_out) noexcept -> void {
                if (std::exchange(rolled_back, true)) return;
                for (auto it = applied_indices.rbegin(); it != applied_indices.rend(); ++it) {
                    auto& prev = pending[*it];
                    bool ok = false;
                    std::string detail;
                    try {
                        auto rb = apply_fn(prev.index, prev.previous_tun);
                        ok = rb && *rb;
                        if (!ok) detail = !rb ? rb.error() : "inactive TUN device";
                    } catch (std::exception const& e) {
                        try { detail = e.what(); } catch (...) {}
                    } catch (...) {
                        try { detail = "unexpected rollback exception"; } catch (...) {}
                    }
                    if (!ok) {
                        // Kernel state is unverified after a failed rollback; mark unknown so
                        // retrying the same reload never skips kernel reconciliation.
                        applied_route_sets[prev.index].unknown = true;
                        if (rb_err_out) {
                            try {
                                if (!rb_err_out->empty()) *rb_err_out += "; ";
                                *rb_err_out += std::format("rollback inbound #{} failed: {}", prev.index,
                                    detail.empty() ? "unknown error" : detail);
                            } catch (...) {}
                        }
                    } else {
                        applied_route_sets[prev.index].unknown = false;
                    }
                }
            };
            std::optional<std::size_t> in_flight;
            bool failed = false, inactive = false;
            std::string fail_detail;
            try {
                for (std::size_t k = 0; k < pending.size(); ++k) {
                    in_flight = k;
                    auto applied = apply_fn(pending[k].index, pending[k].tun);
                    in_flight.reset();
                    if (!applied) {
                        failed = true;
                        fail_detail = std::move(applied.error());
                        applied_route_sets[pending[k].index].unknown = true;
                        break;
                    }
                    if (!*applied) { failed = true; inactive = true; break; }
                    applied_indices.push_back(k);
                }
            } catch (...) {
                if (in_flight) applied_indices.push_back(*in_flight);
                rollback_applied(nullptr);
                throw;
            }
            if (failed) {
                std::string rb_err;
                rollback_applied(&rb_err);
                std::string err = inactive
                    ? std::string("changing TUN kernel route address sets requires restart")
                    : ("TUN live route-set update failed: " + fail_detail);
                if (!rb_err.empty()) err += " (" + rb_err + ")";
                return std::unexpected(std::move(err));
            }
            for (auto& upd : pending) { upd.sets.unknown = false; applied_route_sets[upd.index] = std::move(upd.sets); }
            return {};
        }

        auto publish_same_config_routes_with(auto const& listeners, relay::RouteSnapshots& snapshots,
            config::Config const& cfg, route_config::RouteFiles const& files, bool replace_dns_policy,
            OutboundGroupHealth const* health, auto&& apply_fn,
            std::shared_ptr<rules::RuntimeRouteMode const> runtime_mode = {},
            relay::SharedOutboundsHandle fallback_outbounds = {}, ConfigFetchStop stop = {}) -> std::expected<void, std::string> {
            auto pending = plan_route_set_updates(cfg, files);
            if (!pending) return std::unexpected(std::move(pending.error()));
            auto apply_tun = [&]() -> std::expected<void, std::string> {
                if (stop.stop_requested()) return std::unexpected("route reload canceled");
                return commit_route_set_updates(*pending, cfg.inbounds.size(), apply_fn);
            };
            using Hook = functional::function_ref<std::expected<void, std::string>()>;
            return publish_group_routes(listeners, snapshots, cfg, files, replace_dns_policy,
                std::optional<Hook>{apply_tun}, health, std::move(runtime_mode),
                0, {}, std::move(fallback_outbounds));
        }

        auto publish_same_config_routes(auto const& listeners, relay::RouteSnapshots& snapshots,
            config::Config const& cfg, route_config::RouteFiles const& files, bool replace_dns_policy,
            OutboundGroupHealth const* health,
            std::shared_ptr<rules::RuntimeRouteMode const> runtime_mode = {},
            relay::SharedOutboundsHandle fallback_outbounds = {}, ConfigFetchStop stop = {}) -> std::expected<void, std::string> {
            return publish_same_config_routes_with(listeners, snapshots, cfg, files, replace_dns_policy, health,
                [&](std::size_t idx, config::TunInbound const& tun) {
                    return cli::tun_enabled::update_active_tun_route_sets(listeners[idx].server.get(), tun);
                }, std::move(runtime_mode), std::move(fallback_outbounds), std::move(stop));
        }

        auto apply_same_config(TunReloadRuntime rt, config::Config requested,
            RuntimeRouteModeController* route_mode = nullptr) -> std::expected<bool, std::string> {
            if (auto ok = rt.reload_files.prepare(requested); !ok) return std::unexpected(std::move(ok.error()));
            auto& rule_input = rt.reload_files.input;
            std::optional<config::Config> selection;
            if (!rt.reload_config->selectors.empty() || (rt.reload_config->dns && !rt.reload_config->dns->rule_files.empty())) {
                auto selected = config::reselect_outbounds(*rt.reload_config, requested);
                if (!selected) return std::unexpected(std::move(selected.error()));
                if (requested.dns && !requested.dns->rule_files.empty()) {
                    if (auto loaded = route_config::load_dns_rules(*requested.dns, rule_input, requested.state); !loaded)
                        return std::unexpected(std::move(loaded.error()));
                    selected->dns->rules = std::move(requested.dns->rules);
                    selected->dns->cache_rule_fingerprints = std::move(requested.dns->cache_rule_fingerprints);
                }
                selection.emplace(std::move(*selected));
            }
            auto const& cfg = selection ? *selection : *rt.reload_config;
            auto files = route_config::load_route_files(cfg, rule_input);
            if (!files) return std::unexpected(std::move(files.error()));
            std::optional<RuntimeRouteModeController::PreparedSync> staged_mode;
            std::shared_ptr<rules::RuntimeRouteMode const> pub_mode;
            if (route_mode) {
                if (selection) staged_mode.emplace(route_mode->prepare(cfg, false));
                pub_mode = route_mode->shared;
            }
            auto replacing_dns = selection && selection->dns && !selection->dns->rule_files.empty();
            auto published = publish_same_config_routes(rt.listeners, *rt.route_snapshots, cfg, *files,
                replacing_dns, rt.group_health ? &*rt.group_health : nullptr, std::move(pub_mode),
                rt.dns_messages.shared_outbounds_handle(), rt.reload_files.stop);
            if (!published) return std::unexpected(std::move(published.error()));
            if (route_mode && staged_mode) route_mode->commit(std::move(*staged_mode));
            rt.reload_files.commit();
            bool selection_changed = selection.has_value();
            if (selection) rt.reload_config = std::move(selection);
            else rt.reload_config->outbound_display_names = std::move(requested.outbound_display_names);
            if (rt.group_route_files) *rt.group_route_files = std::move(*files);
            return selection_changed;
        }

        auto apply(TunReloadRuntime rt, config::Config requested,
            config::ReloadIdentities& ids,
            RuntimeRouteModeController* route_mode = nullptr)
            -> std::expected<void, std::string> {
            if (!rt.reload_config || !rt.route_snapshots)
                return std::unexpected("configuration change requires restart");
            if (!compact_reload_identity_equals(ids.tun_live, tun_live_identity))
                return std::unexpected("configuration change requires restart");
            auto const& running = *rt.reload_config;
            if (rt.listeners.size() != requested.inbounds.size())
                return std::unexpected("configuration change requires restart");
            if (auto reason = live_reload_error(running, requested); !reason.empty())
                return std::unexpected(std::string(reason));
            if (!system_endpoints_reload_compatible(running, requested))
                return std::unexpected("system endpoint change requires restart");

            requested.direct_tcp_options.binding.network = running.direct_tcp_options.binding.network;
            config::Config next_cfg = std::move(requested);
            if (!next_cfg.selectors.empty()) {
                if (auto stable = config::reselect_outbounds(running, next_cfg); !stable)
                    return std::unexpected(std::move(stable.error()));
            }

            if (auto ok = rt.reload_files.prepare(next_cfg); !ok) return std::unexpected(std::move(ok.error()));
            auto& rule_input = rt.reload_files.input;
            if (next_cfg.dns) {
                if (auto loaded = route_config::load_dns_rules(*next_cfg.dns, rule_input, next_cfg.state); !loaded)
                    return std::unexpected(std::move(loaded.error()));
            }
            if (auto reason = dns_response_restart_reason(running, next_cfg); !reason.empty())
                return std::unexpected(std::string(reason));
            auto files = route_config::load_route_files(next_cfg, rule_input);
            if (!files) return std::unexpected(std::move(files.error()));
            auto pending_tun = plan_route_set_updates(next_cfg, *files);
            if (!pending_tun) return std::unexpected(std::move(pending_tun.error()));

            auto running_outbounds = !rt.listeners.empty()
                ? rt.listeners.front().server->shared_outbounds_handle()
                : rt.dns_messages.shared_outbounds_handle();
            auto protections = cli::prepare_dns_transports(next_cfg, {}, running_outbounds, rt.config_generation);
            if (!protections) return std::unexpected(std::move(protections.error()));
            auto active = rt.route_snapshots->load(std::memory_order_acquire);
            auto generation = active && !active->empty() ? active->front().generation + 1 : std::uint64_t{2};
            auto prev_transports = active && !active->empty() ? active->front().dns_transports : nullptr;
            auto transports = cli::prepare_dns_transport_snapshot(next_cfg, generation, prev_transports, true, running_outbounds, rt.config_generation, *protections);
            if (!transports) return std::unexpected(std::move(transports.error()));

            std::shared_ptr<relay::DnsRuntimeSnapshot const> dns_runtime;
            std::shared_ptr<relay::DnsRuleSnapshot const> dns_rule_snap;
            if (next_cfg.dns) {
                auto relay_dns = cli::build_relay_dns_routing(*next_cfg.dns, *protections, rt.config_generation);
                auto compiled_dns = relay::compile_dns_runtime_snapshot(std::move(relay_dns), generation);
                if (!compiled_dns) return std::unexpected(std::move(compiled_dns.error()));
                dns_runtime = std::move(*compiled_dns);
                auto view = next_cfg.dns->fakeip
                    ? durable_fakeip_view(next_cfg) : generation;
                dns_rule_snap = std::make_shared<relay::DnsRuleSnapshot>(next_cfg.dns->rules, view);
            }

            std::optional<DnsMessageRuntime> candidate_messages;
            if (rt.dns_messages.has_listeners() || (next_cfg.dns && next_cfg.dns->listen)) {
                if (!rt.dns_messages.has_listeners() || !next_cfg.dns || !next_cfg.dns->listen)
                    return std::unexpected("changing DNS listen endpoint requires restart");
                candidate_messages.emplace(rt.logs);
                if (auto prepared = candidate_messages->prepare(next_cfg, *protections,
                        dns_rule_source(rt.route_snapshots, rt.network), &rt.dns_messages, rt.reverse_cache, running_outbounds, rt.config_generation); !prepared)
                    return std::unexpected("DNS listener: " + prepared.error());
                if (!rt.dns_messages.same_binding(*candidate_messages))
                    return std::unexpected("changing DNS listen endpoint requires restart");
            }

            auto routes = route_config::project_routes(next_cfg, files->ordered);
            if (rt.group_health) routes.distribution = rt.group_health->filter_distribution(next_cfg, std::move(routes.distribution));
            auto group_tags = build_group_tag_map(next_cfg);
            std::optional<RuntimeRouteModeController::PreparedSync> staged_mode;
            if (route_mode) staged_mode.emplace(route_mode->prepare(next_cfg, false));
            auto next = std::make_shared<std::vector<relay::RouteSnapshot>>();
            next->reserve(rt.listeners.size());
            for (std::size_t i = 0; i < rt.listeners.size(); ++i) {
                auto candidate = rt.listeners[i].server->compile_route_snapshot({}, routes.default_outbound,
                    next_cfg.inbounds[i].name, cli::route_program(next_cfg,routes), routes.distribution);
                if (!candidate) return std::unexpected(std::move(candidate.error()));
                if (route_mode) candidate->matcher.set_runtime_mode(route_mode->shared);
                candidate->dns = dns_rule_snap; candidate->dns_transports = *transports; candidate->dns_runtime = dns_runtime;
                candidate->dns_disabled = !next_cfg.dns.has_value(); candidate->group_tags = group_tags; candidate->generation = generation;
                next->push_back(std::move(*candidate));
            }
            if (next->empty() && (dns_rule_snap || *transports)) { relay::RouteSnapshot c{}; c.dns = dns_rule_snap; c.dns_transports = *transports; c.dns_runtime = dns_runtime; c.dns_disabled = !next_cfg.dns.has_value(); c.group_tags = group_tags; c.generation = generation; next->push_back(std::move(c)); }
            if (rt.reload_files.stop.stop_requested()) return std::unexpected("route reload canceled");
            if (auto committed = commit_route_set_updates(*pending_tun, next_cfg.inbounds.size(),
                    [&](std::size_t idx, config::TunInbound const& tun) {
                        return cli::tun_enabled::update_active_tun_route_sets(rt.listeners[idx].server.get(), tun);
                    }); !committed) return committed;
            rt.route_snapshots->store(std::move(next), std::memory_order_release);
            if (route_mode && staged_mode) route_mode->commit(std::move(*staged_mode));
            if (candidate_messages) rt.dns_messages.replace_program(*candidate_messages);
            rt.reload_identity = std::move(ids.full);
            rt.reload_config = std::move(next_cfg);
            rt.reload_files.commit();
            if (rt.group_route_files || !rt.reload_config->selectors.empty()) rt.group_route_files = std::move(*files);
            return {};
        }
    };

    inline auto can_live_swap_non_tun(
        config::Config const& running,
        config::Config const& requested,
        config::ReloadIdentities const& ids,
        std::string_view tun_live_identity,
        bool dns_messages_has_listeners) noexcept -> bool {
        if (!compact_reload_identity_equals(ids.tun_live, tun_live_identity)) return false;
        if (!live_reload_error(running, requested).empty()) return false;
        if (running.default_http_client != requested.default_http_client) return false;
        if (running.dns.has_value() != requested.dns.has_value()) return false;
        if (running.dns) {
            auto const& a = *running.dns;
            auto const& b = *requested.dns;
            if (a.unified_cache_root != b.unified_cache_root || a.unified_cache_bytes != b.unified_cache_bytes ||
                a.cache_flush_interval_ms != b.cache_flush_interval_ms) return false;
            if (dns_messages_has_listeners && a.servers != b.servers) return false;
        }
        return dns_response_restart_reason(running, requested).empty();
    }
}
