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
        RemoteRulesetManager& remote_rulesets;
        std::uint64_t config_generation = 0;
        std::string_view system_secrets_id{};
        std::shared_ptr<::platform::network::Monitor const> network{};
        ConfigFetchStop stop{};
    };

    namespace tun_reload_detail {
        inline auto strict_tun_dns_hijack_state(config::Config const& cfg) noexcept
            -> std::tuple<bool, bool, bool> {
            bool has_hijack = cfg.ordered_tcp && std::ranges::any_of(cfg.ordered_tcp->rules,
                [](auto const& rule) { return rule.action == config::OrderedTcpAction::hijack_dns; });
            bool tcp_dns = false;
            for (auto const& in : cfg.inbounds) {
                if (!in.tun || !in.tun->strict_route) continue;
                tcp_dns = in.tun->dns_hijack_tcp || (has_hijack && cfg.dns.has_value());
                break;
            }
            bool udp_dns = cfg.ordered_tcp && cfg.ordered_tcp->udp && has_hijack;
            return {has_hijack, tcp_dns, udp_dns};
        }

        inline auto outbound_bootstraps_match(config::Config const& running, config::Config const& requested) noexcept -> bool {
            auto same_vec = [](auto const& a, auto const& b) noexcept -> bool {
                if (a.size() != b.size()) return false;
                for (std::size_t i = 0; i < a.size(); ++i) {
                    auto const& ca = [&]() -> auto const& {
                        if constexpr (requires { a[i].config.connection; }) return a[i].config.connection;
                        else return a[i].config;
                    }();
                    auto const& cb = [&]() -> auto const& {
                        if constexpr (requires { b[i].config.connection; }) return b[i].config.connection;
                        else return b[i].config;
                    }();
                    if constexpr (requires { ca.bootstrap_index; }) {
                        if (ca.bootstrap_index != cb.bootstrap_index) return false;
                    }
                }
                return true;
            };
            auto all_same = [&](auto const&... pairs) noexcept { return (same_vec(pairs.first.get(), pairs.second.get()) && ...); };
            if (!all_same(
                    std::pair{std::cref(running.vless_outbounds), std::cref(requested.vless_outbounds)},
                    std::pair{std::cref(running.shadowsocks_outbounds), std::cref(requested.shadowsocks_outbounds)},
                    std::pair{std::cref(running.trojan_outbounds), std::cref(requested.trojan_outbounds)},
                    std::pair{std::cref(running.anytls_outbounds), std::cref(requested.anytls_outbounds)},
                    std::pair{std::cref(running.hysteria2_outbounds), std::cref(requested.hysteria2_outbounds)},
                    std::pair{std::cref(running.snell_outbounds), std::cref(requested.snell_outbounds)},
                    std::pair{std::cref(running.shadowtls_outbounds), std::cref(requested.shadowtls_outbounds)},
                    std::pair{std::cref(running.tuic_outbounds), std::cref(requested.tuic_outbounds)},
                    std::pair{std::cref(running.masque_outbounds), std::cref(requested.masque_outbounds)},
                    std::pair{std::cref(running.ssh_outbounds), std::cref(requested.ssh_outbounds)},
                    std::pair{std::cref(running.naive_outbounds), std::cref(requested.naive_outbounds)},
                    std::pair{std::cref(running.tcp_proxy_outbounds), std::cref(requested.tcp_proxy_outbounds)}))
                return false;
            if (running.endpoints.size() != requested.endpoints.size()) return false;
            for (std::size_t i = 0; i < running.endpoints.size(); ++i) {
                if (running.endpoints[i].kind != requested.endpoints[i].kind ||
                    running.endpoints[i].bootstrap_index() != requested.endpoints[i].bootstrap_index())
                    return false;
            }
            if (running.inbounds.size() != requested.inbounds.size()) return false;
            for (std::size_t i = 0; i < running.inbounds.size(); ++i) {
                auto const& ra = running.inbounds[i].vless;
                auto const& rb = requested.inbounds[i].vless;
                if (bool(ra && ra->reality) != bool(rb && rb->reality)) return false;
                if (ra && ra->reality && ra->reality->fallback_resolver_index != rb->reality->fallback_resolver_index)
                    return false;
            }
            return true;
        }
    }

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
        bool identity_initialized = false;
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

        auto apply_same_config(TunReloadRuntime rt, std::string_view config_path, config::Config requested,
            std::span<SelectorChoice const> choices, std::string_view input,
            std::vector<SelectorChoice>* pruned_out = nullptr,
            RuntimeRouteModeController* route_mode = nullptr) -> std::expected<bool, std::string> {
            route_config::RuleFileInput rule_input(config_path);
            auto staged_remote = rt.remote_rulesets.prepare_reload(requested, input, rule_input, rt.stop);
            if (!staged_remote) return std::unexpected(std::move(staged_remote.error()));
            if (!rt.system_secrets_id.empty()) {
                auto next_msec = cli::system_endpoint_secrets_fingerprint(requested, &rule_input);
                if (!next_msec) return std::unexpected(std::move(next_msec.error()));
                if (*next_msec != rt.system_secrets_id) return std::unexpected("system endpoint credential change requires restart");
            }
            std::optional<config::Config> selection;
            if (!rt.reload_config->selectors.empty() || (rt.reload_config->dns && !rt.reload_config->dns->rule_files.empty())) {
                auto reselected = apply_selector_choices_safely(requested, choices, &rt.logs, pruned_out, &*rt.reload_config);
                auto selected = config::reselect_outbounds(*rt.reload_config, reselected);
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
                rt.dns_messages.shared_outbounds_handle(), rt.stop);
            if (!published) return std::unexpected(std::move(published.error()));
            if (route_mode && staged_mode) route_mode->commit(std::move(*staged_mode));
            rt.remote_rulesets.commit_reload(std::move(*staged_remote));
            bool selection_changed = selection.has_value();
            if (selection) rt.reload_config = std::move(selection);
            else rt.reload_config->outbound_display_names = std::move(requested.outbound_display_names);
            if (rt.group_route_files) *rt.group_route_files = std::move(*files);
            return selection_changed;
        }

        auto ensure_identity(std::string_view source) -> std::expected<void, std::string> {
            if (identity_initialized) return {};
            auto id = config::reload_identity(source, config::ReloadIdentity::tun_live);
            if (!id) return std::unexpected(std::move(id.error()));
            tun_live_identity = compact_reload_identity(*id);
            identity_initialized = true;
            return {};
        }

        auto apply(TunReloadRuntime rt, std::string_view config_path, config::Config requested,
            config::ReloadIdentities ids, std::span<SelectorChoice const> choices, std::string_view input = {},
            std::vector<SelectorChoice>* pruned_out = nullptr,
            RuntimeRouteModeController* route_mode = nullptr)
            -> std::expected<void, std::string> {
            if (!rt.reload_config || !rt.route_snapshots)
                return std::unexpected("configuration change requires restart");
            if (!compact_reload_identity_equals(ids.tun_live, tun_live_identity))
                return std::unexpected("configuration change requires restart");
            auto const& running = *rt.reload_config;
            if (running.inbounds.size() != requested.inbounds.size() || rt.listeners.size() != requested.inbounds.size())
                return std::unexpected("configuration change requires restart");
            if (!running.dns && requested.dns)
                return std::unexpected("adding DNS configuration requires restart");
            if (running.defaults != requested.defaults)
                return std::unexpected("changing outbound dial defaults requires restart");

            bool has_strict_tun = std::ranges::any_of(running.inbounds, [](auto const& in) {
                return in.tun && in.tun->strict_route;
            });
            if (has_strict_tun &&
                tun_reload_detail::strict_tun_dns_hijack_state(running) !=
                    tun_reload_detail::strict_tun_dns_hijack_state(requested)) {
                return std::unexpected("changing TUN strict-route DNS hijack requires restart");
            }
            bool had_reverse = running.dns && running.dns->reverse_mapping;
            bool want_reverse = requested.dns && requested.dns->reverse_mapping;
            if (had_reverse != want_reverse)
                return std::unexpected("changing DNS reverse-mapping requires restart");
            if ((running.dns ? running.dns->cache_capacity : std::nullopt) !=
                (requested.dns ? requested.dns->cache_capacity : std::nullopt))
                return std::unexpected("changing DNS cache-capacity requires restart");
            if ((running.dns ? running.dns->cache_max_bytes : std::nullopt) !=
                (requested.dns ? requested.dns->cache_max_bytes : std::nullopt))
                return std::unexpected("changing DNS cache-max-bytes requires restart");
            if (!system_endpoints_reload_compatible(running, requested))
                return std::unexpected("system endpoint change requires restart");
            if (!tun_reload_detail::outbound_bootstraps_match(running, requested))
                return std::unexpected("changing outbound bootstrap resolver requires restart");

            requested.direct_tcp_options.binding.network = running.direct_tcp_options.binding.network;
            config::Config next_cfg = std::move(requested);
            if (!next_cfg.selectors.empty()) {
                next_cfg = apply_selector_choices_safely(next_cfg, choices, &rt.logs, pruned_out, &running);
                if (auto stable = config::reselect_outbounds(running, next_cfg); !stable)
                    return std::unexpected(std::move(stable.error()));
            }

            route_config::RuleFileInput rule_input(config_path);
            auto staged_remote = rt.remote_rulesets.prepare_reload(next_cfg, input, rule_input, rt.stop);
            if (!staged_remote) return std::unexpected(std::move(staged_remote.error()));
            if (!rt.system_secrets_id.empty()) {
                auto next_msec = cli::system_endpoint_secrets_fingerprint(next_cfg, &rule_input);
                if (!next_msec) return std::unexpected(std::move(next_msec.error()));
                if (*next_msec != rt.system_secrets_id) return std::unexpected("system endpoint credential change requires restart");
            }
            if (next_cfg.dns) {
                if (auto loaded = route_config::load_dns_rules(*next_cfg.dns, rule_input, next_cfg.state); !loaded)
                    return std::unexpected(std::move(loaded.error()));
            }
#ifdef NEXUS_DNS_RESPONSE
            bool had_response = running.dns && policy::dns_has_response_program(running.dns->rules);
            bool want_response = next_cfg.dns && policy::dns_has_response_program(next_cfg.dns->rules);
            if (!had_response && want_response)
                return std::unexpected("adding response-phase DNS rules requires restart");
#endif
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
            auto next_full_identity = compact_reload_identity(ids.full);
            if (rt.stop.stop_requested()) return std::unexpected("route reload canceled");
            if (auto committed = commit_route_set_updates(*pending_tun, next_cfg.inbounds.size(),
                    [&](std::size_t idx, config::TunInbound const& tun) {
                        return cli::tun_enabled::update_active_tun_route_sets(rt.listeners[idx].server.get(), tun);
                    }); !committed) return committed;
            rt.route_snapshots->store(std::move(next), std::memory_order_release);
            if (route_mode && staged_mode) route_mode->commit(std::move(*staged_mode));
            if (candidate_messages) rt.dns_messages.replace_program(*candidate_messages);
            rt.reload_identity = std::move(next_full_identity);
            rt.reload_config = std::move(next_cfg);
            rt.remote_rulesets.commit_reload(std::move(*staged_remote));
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
        if (running.inbounds.size() != requested.inbounds.size()) return false;
        if (running.defaults != requested.defaults) return false;
        if (running.default_http_client != requested.default_http_client) return false;
        if (running.dns.has_value() != requested.dns.has_value()) return false;
        if (running.dns) {
            auto const& a = *running.dns;
            auto const& b = *requested.dns;
            if (a.reverse_mapping != b.reverse_mapping || a.optimistic_cache_seconds != b.optimistic_cache_seconds ||
                a.unified_cache_root != b.unified_cache_root || a.unified_cache_bytes != b.unified_cache_bytes ||
                a.cache_flush_interval_ms != b.cache_flush_interval_ms ||
                a.cache_capacity != b.cache_capacity || a.cache_max_bytes != b.cache_max_bytes) return false;
            if (dns_messages_has_listeners && a.servers != b.servers) return false;
        }
        if (!tun_reload_detail::outbound_bootstraps_match(running, requested)) return false;
#ifdef NEXUS_DNS_RESPONSE
        bool had_response = running.dns && policy::dns_has_response_program(running.dns->rules);
        bool want_response = requested.dns && policy::dns_has_response_program(requested.dns->rules);
        if (!had_response && want_response) return false;
#endif
        return true;
    }
}
