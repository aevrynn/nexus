// Staged TCP/DNS listener reload ownership and atomic generation publication.
export module cli.proxy_listener_reload;
export import :options;
import std;
import platform.os_fs;
import cli.cert_reloader;
import cli.control;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_control_operations;
import cli.proxy_dns_reload;
import cli.proxy_group_health;
import cli.proxy_host;
import cli.proxy_listener;
import cli.proxy_log;
import cli.proxy_mode;
import cli.proxy_run_state;
import cli.proxy_selector_state;
import cli.proxy_tun_reload;
import cli.route_files;
import cli.tailscale_outbound;
import cli.vpn_dns_bridge;
import config;
import corosio;
import dns.reverse;
import logging;
import logging.cli;
import platform.network_state;
import relay;
import relay.principal_limits;
import rules;
import utility;

export namespace cli::run_detail {
    struct ListenerReloadRuntime {
        std::vector<Listener>& listeners;
        std::optional<config::Config>& config;
        std::unique_ptr<relay::SharedDnsGeneration>& dns;
        DnsMessageRuntime& messages;
        std::shared_ptr<relay::RouteSnapshots>& routes;
        std::optional<route_config::RouteFiles>& group_files;
        std::optional<OutboundGroupHealth>& group_health;
        std::shared_ptr<relay::SnellReplayRegistry>& replay;
        std::shared_ptr<::platform::network::Monitor>& network;
        std::string& identity;
        logging::Runtime const& log;
        std::shared_ptr<dns::ReverseCache>& reverse_cache;
        ReloadFiles& reload_files;
        std::shared_ptr<rules::RuntimeRouteMode const> runtime_mode{};
        std::shared_ptr<std::atomic_bool const> memory_shed{};
        std::shared_ptr<relay::ShadowsocksUserDirectory> ssmapi_users{};
        corosio::io_context* shared_io = nullptr;
        config::TorServiceConfig const* tor_service = nullptr;
        std::shared_ptr<relay::GroupRuntimeHooks> group_hooks{};
        std::shared_ptr<void> acme_credential{};
        cli::CertReloaderHub* cert_reloaders = nullptr;
        relay::SharedWorkerPool* shared_pool = nullptr;
    };

    struct ListenerReload {
        std::string dns_policy_identity;
        std::shared_ptr<relay::TcpAdmission> tcp_admission;
        relay::PrincipalRegistry principals;
        std::optional<relay::OutboundTraffic> outbound_traffic;
        std::uint64_t listener_generation = 1;
        std::vector<std::unique_ptr<RetiredTcpGeneration>> retired_tcp;
        std::chrono::milliseconds listener_grace{};

        template<class UdpRuntime>
        auto apply(ListenerReloadRuntime running,
            config::Config&& requested, config::ReloadIdentities& ids, bool traffic_stats, std::unique_ptr<UdpRuntime>& udp,
            RuntimeRouteModeController* route_mode = nullptr, bool secrets_changed = false)
            -> std::expected<void, std::string> {
            auto [listeners, reload_config, dns_generation, dns_messages, route_snapshots, group_route_files,
                group_health, snell_replay, network, reload_identity, log, reverse_cache, reload_files, runtime_mode,
                memory_shed, ssmapi_users, shared_io, tor_service, group_hooks, acme_credential, cert_reloaders,
                shared_pool] = running;
            auto const& stop = reload_files.stop;
            if (stop.stop_requested()) return std::unexpected("listener reload canceled");
            auto workers = reload_config->workers;
            auto& dns_key = ids.dns_policy;
            auto* config = &requested;
            auto monitor = network;
            if (!reload_process_options_match(*config, *reload_config))
                return std::unexpected("configuration change requires restart");
            if (!system_endpoints_reload_compatible(*reload_config, *config))
                return std::unexpected("system endpoint change requires restart");
            config->direct_tcp_options.binding.network = reload_config->direct_tcp_options.binding.network;
            if (!reloadable_tcp(*config)) return std::unexpected("listener change requires restart");
            if (snell_replay_change_requires_restart(*reload_config, *config)) return std::unexpected("changing Snell replay window or capacity requires restart");
            if (auto ok = validate_client_only_config(*config); !ok) return std::unexpected(std::move(ok.error()));
            std::optional<RuntimeRouteModeController::PreparedSync> staged_mode;
            auto candidate_mode = runtime_mode;
            if (route_mode) { staged_mode.emplace(route_mode->prepare(*config, true)); candidate_mode = staged_mode->next_shared; }
            bool const has_udp = uses_native_udp(*config);
            auto next_active_groups = active_outbound_groups(*config, has_udp);
            if (!next_active_groups) return std::unexpected(std::string(next_active_groups.error()));
            std::optional<OutboundGroupHealth> candidate_health;
            if (*next_active_groups) {
                auto rebuilt = group_health ? group_health->reconciled(*config, *reload_config) : OutboundGroupHealth::create(*config);
                if (!rebuilt) return std::unexpected(std::move(rebuilt.error()));
                if (secrets_changed) rebuilt->invalidate_network();
                candidate_health.emplace(std::move(*rebuilt));
            }
            if (auto ok = reload_files.prepare(*config); !ok) return ok;
            auto& rule_input = reload_files.input;
            if (config->dns) {
                auto loaded = route_config::load_dns_rules(*config->dns, rule_input, config->state);
                if (!loaded) return std::unexpected(std::move(loaded.error()));
            }
            auto files = route_config::load_route_files(*config, rule_input);
            if (!files) return std::unexpected(std::move(files.error()));
            auto next = listener_generation + 1;
            bool committed = false;
            utility::scope_exit cleanup_vpn_gen([&]() noexcept { if (!committed) cli::retire_vpn_dns_generation(next); });
            cli::tailscale_outbound::ScopedRegistryStaging ts_staging;
            auto shared_outbounds = cli::build_shared_outbounds(*config, {}, tor_service, next);
            if (!shared_outbounds) return std::unexpected(std::move(shared_outbounds.error()));
            auto protections = cli::prepare_dns_transports(*config, {}, *shared_outbounds, next);
            if (!protections) return std::unexpected(std::move(protections.error()));
            TcpGeneration candidate;
            cli::CertReloaderHub candidate_cert_reloaders;
            auto candidate_replay = snell_replay;
            auto candidate_udp = std::make_unique<UdpRuntime>();
            if (ssmapi_users) candidate_udp->set_dynamic_users(ssmapi_users);
            candidate_udp->stage_admission(udp.get(), next);
            candidate_udp->resize(config->inbounds.size(), std::ranges::any_of(config->inbounds, [](auto const& entry) { return entry.shadowsocks.has_value(); }));
            auto const udp_shards = has_udp ? native_udp_shard_count(shared_pool) : 0;
            auto tcp_readers = config->inbounds.size() * workers;
            candidate.listeners.reserve(config->inbounds.size());
            auto shared_dns = create_listener_dns(*config, workers, udp_shards);
            if (!shared_dns) return std::unexpected("DNS shared setup: " + shared_dns.error());
            candidate.dns = std::move(*shared_dns);
            if (!has_udp || route_snapshots || uses_dns_groups(config->dns) || !config->selectors.empty() ||
                (config->dns && (!config->dns->rule_files.empty() || config->dns->fakeip))) {
                candidate.routes = std::make_shared<relay::RouteSnapshots>();
                if (route_snapshots) {
                    if (auto prev = route_snapshots->load(std::memory_order_acquire); prev && !prev->empty()) {
                        auto seed = std::make_shared<std::vector<relay::RouteSnapshot>>();
                        relay::RouteSnapshot s{}; s.generation = prev->front().generation;
                        if (dns_key == dns_policy_identity) s.dns = prev->front().dns;
                        seed->push_back(std::move(s));
                        candidate.routes->store(std::move(seed), std::memory_order_relaxed);
                    }
                }
            }
            bool rev_cap_diff = (reload_config && reload_config->dns ? reload_config->dns->cache_capacity : std::nullopt) !=
                (config->dns ? config->dns->cache_capacity : std::nullopt);
            auto candidate_reverse = config->dns && config->dns->reverse_mapping ?
                ((reverse_cache && !rev_cap_diff) ? reverse_cache : make_reverse_cache(config->dns->cache_capacity))
                : std::shared_ptr<dns::ReverseCache>{};
            auto observe_neighbors = config->dns || config->ordered_tcp || std::ranges::any_of(config->inbounds, uses_transparent_metadata);
            if (!monitor && observe_neighbors) monitor = std::make_shared<::platform::network::Monitor>(true);
            if ((config->dns && config->dns->listen) || dns_messages.has_listeners()) {
                candidate.messages = std::make_unique<cli::DnsMessageRuntime>(log);
                if (config->dns) {
                    auto prepared = candidate.messages->prepare(*config, *protections,
                        dns_rule_source(candidate.routes, monitor), &dns_messages, candidate_reverse, *shared_outbounds, next);
                    if (!prepared) return std::unexpected("DNS listener: " + prepared.error());
                }
            }
            auto const pipes = config->tcp_splice_pipes.value_or(default_tcp_splice_pipes());
            if (pipes && !platform::ignore_sigpipe()) return std::unexpected("cannot configure TCP splice");
            auto counters = outbound_traffic ? outbound_traffic->bind(route_config::outbound_names(*config)) : nullptr;
            bool const need_traffic = traffic_stats || config->defaults.find_process ||
                std::ranges::any_of(config->selectors, [](auto const& g) { return g.interrupt_exist_connections; });
            for (auto const& entry : config->inbounds) {
                if (stop.stop_requested()) return std::unexpected("listener reload canceled");
                auto server = (workers == 1 && shared_io) ? relay::Server::create_shared(*shared_io) : relay::Server::create();
                if (!server) return std::unexpected(server.error().message());
                if (workers > 1 && shared_pool) (*server)->set_shared_worker_pool(shared_pool);
                if (monitor) (*server)->set_network_monitor(monitor);
                if (config->defaults.find_process) (*server)->set_find_process(true);
                if (group_hooks) (*server)->set_group_hooks(group_hooks);
                if (memory_shed) (*server)->set_memory_shed(memory_shed);
                if (ssmapi_users) (*server)->set_shadowsocks_dynamic_users(ssmapi_users);
                auto index = candidate.listeners.size();
                auto remember = [&](std::span<std::uint8_t const> key, std::span<relay::ShadowsocksUserKey const> users) {
                    candidate_udp->remember(index, key, users);
                };
                if (auto result = configure_listener(**server, *config, entry, *protections, *files,
                        candidate_replay, remember, principals, acme_credential, &candidate_cert_reloaders, &log, *shared_outbounds, next); !result) {
                    if (entry.snell && snell_replay && result.error().contains("Snell listeners sharing a PSK require the same replay window and capacity") &&
                        !snell_candidate_has_internal_conflict(*config))
                        return std::unexpected("changing Snell replay window or capacity requires restart");
                    return std::unexpected("invalid TCP listener " + entry.name + ": " + result.error());
                }
                if (tor_service) {
                    if (auto added = (*server)->add_tor(*tor_service); !added)
                        return std::unexpected("tor outbound registration failed: " + added.error());
                }
                if (pipes && !(*server)->set_tcp_splice_pipes(pipes))
                    return std::unexpected("cannot configure TCP splice");
                auto packet_slots = has_udp && entry.shadowsocks ? 64u * udp_shards : 0u;
                if (need_traffic && !(*server)->enable_traffic_stats(packet_slots, counters))
                    return std::unexpected("cannot enable traffic statistics");
                if (auto bound = (*server)->bind_shared_dns(*candidate.dns, index, index * workers); !bound)
                    return std::unexpected("DNS shared setup: " + bound.error().message());
                if (candidate_mode) (*server)->set_runtime_mode(candidate_mode);
                if (candidate.routes && !(*server)->set_route_snapshots(candidate.routes, index))
                    return std::unexpected("cannot initialize traffic route snapshots");
#ifdef NEXUS_ENABLE_FAKEIP
                if (auto owner = candidate.messages ? candidate.messages->fakeip() : nullptr;
                    owner && !(*server)->set_fakeip(std::move(owner), 0)) return std::unexpected("cannot configure FakeIP");
#endif
                if (candidate_reverse && !(*server)->set_reverse_cache(candidate_reverse))
                    return std::unexpected("cannot configure reverse DNS cache");
                auto listener = make_listener(std::move(*server), entry);
                listener.packet_slots = packet_slots;
                candidate.listeners.push_back(std::move(listener));
            }
            wire_listener_detours(*config, candidate.listeners);
            if (auto result = configure_native_udp(*candidate_udp, *config, *files, candidate.listeners, *protections, traffic_stats, shared_pool);
                !result) return result;
            if (has_udp && !candidate_udp->bind_shared_dns(*candidate.dns, candidate.listeners.size(), tcp_readers))
                return std::unexpected("DNS UDP shared setup failed");
            if (candidate.dns) candidate.dns->seal();
            if (candidate.routes) {
                auto compiled = publish_group_routes(candidate.listeners, *candidate.routes, *config, *files,
                    dns_key != dns_policy_identity || (config->dns && !config->dns->rule_files.empty()), {},
                    candidate_health ? &*candidate_health : nullptr, candidate_mode, next, *protections, *shared_outbounds);
                if (!compiled) return compiled;
            }
            if (auto staged = stage_tcp_listeners(candidate.listeners, listeners, tcp_admission, next, workers); !staged)
                return staged;
            auto reuse_dns_binding = candidate.messages && dns_messages.same_binding(*candidate.messages);
            if (candidate.messages && !reuse_dns_binding) {
                auto started = candidate.messages->start(false);
                if (!started) return started;
            }
            if (auto started = candidate_udp->start(); !started) return started;
            utility::scope_exit retain_candidate_udp([&]() noexcept {
                if (committed || !candidate_udp || !candidate_udp->has_listeners() || candidate_udp->drained() || candidate_udp->stop()) return;
                retain_udp_owners(*candidate_udp,candidate.dns,candidate.listeners);
            });
            auto retired = std::make_unique<RetiredTcpGeneration>();
            retired->vpn_dns_generation = listener_generation;
            retired_tcp.reserve(retired_tcp.size() + 1);
            if (auto ts_ready = ts_staging.prepare_commit(); !ts_ready) return ts_ready;
            if (stop.stop_requested() || stopped.load(std::memory_order_acquire) ||
                !candidate_udp->healthy() || (candidate.messages && !candidate.messages->healthy()) ||
                !std::ranges::all_of(candidate.listeners, [](auto const& item) { return item.server->healthy(); }))
                return std::unexpected("TCP publication canceled");
            if (!tcp_admission->publish(next, [&]() noexcept {
                    auto now = std::chrono::steady_clock::now();
                    for (auto const& listener : candidate.listeners) listener.server->publish_principal_bytes(now);
                    ts_staging.commit_prepared();
                })) return std::unexpected("cannot publish TCP listeners");
            committed = true;
            retired->armed = true;
            if (observe_neighbors) monitor->enable_neighbors();
            network = std::move(monitor);
            listener_generation = next;
            candidate_udp->publish_admission();
            static_assert(sizeof(std::unique_ptr<UdpRuntime>) <= 4 * sizeof(void*));
            if (udp && udp->has_listeners()) {
                retired->manage_udp = [previous = std::move(udp)](bool finalize,
                    std::unique_ptr<relay::SharedDnsGeneration>& old_dns,
                    std::vector<Listener>& old_listeners) -> bool {
                    if (!finalize) { previous->poll(); return previous->idle(); }
                    if (previous->stop()) return true;
                    retain_udp_owners(*previous,old_dns,old_listeners);
                    return false;
                };
            }
            udp = std::move(candidate_udp);
            retired->deadline = std::chrono::steady_clock::now() + listener_grace;
            for (auto& listener : listeners) listener.server->begin_drain();
            clear_listener_detours(listeners);
            retired->listeners.swap(listeners);
            retired->dns = std::move(dns_generation);
            dns_generation = std::move(candidate.dns);
            if (reuse_dns_binding) dns_messages.replace_program(*candidate.messages);
            else if (candidate.messages) {
                dns_messages.swap(*candidate.messages);
                dns_messages.admit();
                candidate.messages->begin_drain();
                retired->messages = std::move(candidate.messages);
            }
            auto const cap = std::max<std::size_t>(candidate.listeners.size(), 1);
            for (auto& g : retired_tcp) if (g) g->bucket_cap = std::min(g->bucket_cap, cap);
            retired->bucket_cap = cap;
            retired_tcp.push_back(std::move(retired));
            listeners.swap(candidate.listeners);
            if (cert_reloaders) *cert_reloaders = std::move(candidate_cert_reloaders);
            route_snapshots = std::move(candidate.routes);
            reload_identity = std::move(ids.full); dns_policy_identity = std::move(dns_key);
            snell_replay = std::move(candidate_replay); reverse_cache = std::move(candidate_reverse); reload_config = std::move(*config);
            if (route_mode && staged_mode) route_mode->commit(std::move(*staged_mode));
            group_health = std::move(candidate_health);
            reload_files.commit();
            if (group_route_files || group_health || !reload_config->selectors.empty()) group_route_files = std::move(*files);
            return {};
        }
    };

    template<class UdpRuntime>
    auto dispatch_reload_routes(
        ListenerReload& listener_reload, TunLiveReload& tun_live_reload, ListenerReloadRuntime running,
        std::string_view input, config::Config&& requested, config::ReloadIdentities&& ids,
        std::string& outbound_secrets_id, std::string next_secrets, std::string_view reload_unavailable,
        bool traffic_stats, bool update_outbound_names,
        std::vector<std::string>& route_outbound_names, RuntimeRouteModeController& route_mode,
        cli::SelectorState& selector_state, std::vector<cli::SelectorChoice> pruned, std::unique_ptr<UdpRuntime>& udp) -> std::expected<void, std::string> {
        if (running.reload_files.stop.stop_requested()) return std::unexpected("configuration reload canceled");
        auto const& key = ids.full;
        bool secrets_changed = (next_secrets != outbound_secrets_id);
        if (!running.config || (!running.routes && !listener_reload.tcp_admission)) {
            if (key != running.identity || secrets_changed) return std::unexpected(std::string(reload_unavailable));
            if (auto ok = running.reload_files.check_system(requested); !ok) return ok;
            if (running.config) running.config->outbound_display_names = std::move(requested.outbound_display_names);
            return {};
        }
        auto commit_pruned = [&]() noexcept {
            if (pruned.empty()) return;
            try {
                if (auto ok = selector_state.prune(pruned); !ok)
                    running.log.emit(logging::Level::warn, logging::Domain::core, 103, {},
                        "cannot persist pruned selector state: {}", running.log.private_text(ok.error()));
            } catch (...) {}
        };
        auto next_outbound_names = update_outbound_names ? route_config::outbound_names(requested) : std::vector<std::string>{};
        auto sync_meta = [&]() noexcept {
            if (update_outbound_names && running.config) route_outbound_names.swap(next_outbound_names);
        };
        config::attach_source_monitor(requested, running.network);
        auto make_tun_rt = [&]() -> TunReloadRuntime {
            return {running.listeners, running.config, running.messages, running.routes, running.group_files,
                running.group_health, running.identity, running.log, running.reverse_cache, running.reload_files,
                listener_reload.listener_generation, running.network};
        };
        if (listener_reload.tcp_admission) {
            if (key == running.identity && !secrets_changed && !udp->has_listeners()) {
                if (running.routes) {
                    auto pub = tun_live_reload.apply_same_config(make_tun_rt(), std::move(requested), &route_mode);
                    if (!pub) return std::unexpected(std::move(pub.error()));
                    commit_pruned(); if (*pub) sync_meta();
                    return {};
                }
                if (auto ok = running.reload_files.check_system(requested); !ok) return ok;
                running.config->outbound_display_names = std::move(requested.outbound_display_names);
                return {};
            }
            if (running.routes && !secrets_changed && !udp->has_listeners()) {
                if (can_live_swap_non_tun(*running.config, requested, ids,
                        tun_live_reload.tun_live_identity, running.messages.has_listeners())) {
                    auto r = tun_live_reload.apply(make_tun_rt(), std::move(requested), ids, &route_mode);
                    if (r) {
                        commit_pruned();
                        listener_reload.dns_policy_identity = std::move(ids.dns_policy);
                        sync_meta();
                        return {};
                    }
                    if (!error_implies_restart(r.error())) return r;
                    // Speculative publication consumed the candidate. A listener
                    // rebuild can still succeed, starting from the original source.
                    auto fresh = config::parse_kdl(input);
                    if (!fresh) return std::unexpected(std::move(fresh.error()));
                    requested = std::move(*fresh);
                    restore_selector_choices(requested, selector_state.choices(), nullptr, nullptr, &*running.config);
                    config::attach_source_monitor(requested, running.network);
                }
            }
            auto r = listener_reload.apply(running, std::move(requested), ids,
                traffic_stats, udp, &route_mode, secrets_changed);
            if (r) {
                commit_pruned();
                tun_live_reload.tun_live_identity = std::move(ids.tun_live);
                outbound_secrets_id = std::move(next_secrets);
                sync_meta();
            }
            return r;
        }
        if (secrets_changed) return std::unexpected("changing outbound credentials requires restart");
        if (key != running.identity) {
            if (running.routes && std::ranges::any_of(running.listeners, [](auto const& item) { return item.routed_tun; })) {
                auto r = tun_live_reload.apply(make_tun_rt(), std::move(requested), ids, &route_mode);
                if (r) { commit_pruned(); sync_meta(); }
                return r;
            }
            return std::unexpected("configuration change requires restart");
        }
        auto pub = tun_live_reload.apply_same_config(make_tun_rt(), std::move(requested), &route_mode);
        if (!pub) return std::unexpected(std::move(pub.error()));
        commit_pruned(); if (*pub) sync_meta();
        return {};
    }
}
