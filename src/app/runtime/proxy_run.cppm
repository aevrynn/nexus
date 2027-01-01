export module cli.proxy_run;
import std;
import cli.protocol_requirements;
import utility;
import functional;
import corosio;
import state.core;
import state.file;
import logging;
import logging.cli;
import relay;
import relay.plugin;
import relay.host;
import relay.principal_limits;
import platform.network_state;
import platform.socket_options;
import rules;
import state.maintenance;
import config;
import cli.dns_transports;
import dns.reverse;
import dns.local_config;
import cli.dns_message_runtime;
import dns.message_program;
import cli.control;
import control_api;
import control_api.types;
import cli.outbounds;
import cli.endpoint_system_tun;
import cli.mesh_outbound;
import cli.ip_listener;
import cli.vpn_dns_bridge;
import cli.route_files;
import cli.proxy_ntp;
import cli.proxy_services;
import cli.cert_reloader;
import cli.ruleset_watcher;
export import cli.proxy_run_state;
export import cli.proxy_group_health;
export import cli.proxy_outbound_probe;
export import cli.proxy_listener;
export import cli.proxy_log;
export import cli.proxy_host;
export import cli.proxy_control_wake;
export import cli.proxy_dns_reload;
export import cli.proxy_selector_state;
export import cli.proxy_listener_reload;
export import cli.proxy_tun_reload;
export import cli.proxy_control_operations;
export import cli.proxy_mode;
export import cli.proxy_control;
export import cli.proxy_http_control;
using namespace cli::run_detail;
export template<class UdpRuntime,class QuicRuntime,class MasqueRuntime,class TunRuntime>
auto nexus_run_proxy(int argc, char** argv, bool install_signals = true, void (*ready)(void*) = nullptr, void* ctx = nullptr) -> int {
    cli::ensure_vpn_dns_bridge_registered();
    auto parsed_args = parse_run_args(argc, argv);
    if (!parsed_args) return parsed_args.error();
    if (parsed_args->help) return 0;
    auto const& run_args = *parsed_args;
    bool traffic_stats = run_args.traffic_stats, config_is_dir = run_args.config_is_dir;
    SignalGuard signal_guard;
    if (install_signals) if (auto ok = signal_guard.install(true, traffic_stats); !ok) {
        std::cerr << ok.error() << '\n';
        return 1;
    }
    WinStopEventGuard win_stop;
    ProxyRunStop run_stop;
    auto const stop = run_stop.fetch_stop(install_signals);
    utility::scope_exit stop_local_dns([]() noexcept { dns::stop_system_local_snapshots(); });
    unsigned workers = 1, host_parallelism = 1; std::optional<unsigned> workers_clamped_from;
    std::chrono::milliseconds shutdown_grace{}; logging::Runtime logs;
    std::unique_ptr<corosio::io_context> shared_io; std::unique_ptr<relay::SharedWorkerPool> shared_pool;
    utility::scope_exit retain_shared_io([&]() noexcept { release_retained_udp_contexts<UdpRuntime>(shared_io, shared_pool); });
    std::unique_ptr<relay::SharedDnsGeneration> dns_generation; relay::plugin::Resources listener_resources;
    std::vector<Listener> listeners; std::shared_ptr<relay::Server> endpoint_server; std::vector<std::string> route_outbound_names{"direct","block"};
    std::optional<config::Config> reload_config; std::string reload_identity, outbound_secrets_id, masque_secrets_id;
    ListenerReload listener_reload; TunLiveReload tun_live_reload; AdHocOutboundProber outbound_prober;
    utility::scope_exit retire_active_vpn_dns([&]() noexcept { cli::retire_vpn_dns_generation(listener_reload.listener_generation); });
    std::shared_ptr<relay::RouteSnapshots> route_snapshots; std::shared_ptr<dns::ReverseCache> reverse_cache;
    RemoteRulesetManager remote_rulesets; LocalRulesetWatcher local_rulesets{std::chrono::milliseconds(200), std::chrono::milliseconds(1000), &notify_proxy_control_wakeup};
    std::optional<OutboundGroupHealth> group_health; std::optional<route_config::RouteFiles> group_route_files;
    std::string_view reload_unavailable="no traffic rule files configured"; cli::DnsMessageRuntime dns_messages(logs);
    cli::LocalControl control; control_api::HttpControlServer http_control; std::optional<config::ControlHttpConfig> control_http_config;
    std::optional<config::NtpConfig> ntp_config; std::optional<cli::StartupServices> startup_services;
    std::vector<config::CertificateProviderConfig> cert_provider_configs; cli::CertificateProviderScope cert_providers;
    cli::NtpRuntime ntp_runtime; cli::CertReloaderHub cert_reloaders; std::shared_ptr<void> acme_credential;
    std::shared_ptr<relay::ListenerUserDirectory> listener_users; cli::SelectorState selector_state;
    std::vector<cli::mesh_outbound::ActivityPin> selected_mesh;
    std::shared_ptr<::platform::network::Monitor> network; std::shared_ptr<relay::GroupRuntimeHooks> group_hooks;
    ::platform::network::EgressResetTracker network_reset; bool need_interrupt_traffic = false;
    std::string control_socket; std::optional<std::uint32_t> control_read_uid; ControlOperations control_operations; RuntimeRouteModeController route_mode;
    auto udp = std::make_unique<UdpRuntime>();
    utility::scope_exit retain_on_exit([&]() noexcept {
        if (udp && udp->has_listeners() && !udp->drained() && !udp->stop())
            retain_udp_owners(*udp,dns_generation,listeners);
    });
    QuicRuntime quic_app; TunRuntime tun{&logs}; MasqueRuntime masque{corosio::should_use_uring()}; cli::IpListenerRuntime ip_listeners; cli::EndpointSystemTunRuntime system_endpoints;
    {
        auto input = cli::read_config_source(run_args.config_path, config_is_dir, run_args.host_override_path);
        if (!input) { std::cerr << "configuration: " << input.error() << '\n'; return 1; }
        if (stop.stop_requested() || win_stop.signaled()) return 0;
        config::ReloadIdentities ids;
        auto config = config::parse_kdl(*input, &ids);
        std::string{}.swap(*input);
        if (!config) { std::cerr << "configuration: " << config.error() << '\n'; return 1; }
        if (auto ok = cli::require_protocols(*config); !ok) { std::cerr << "configuration: " << ok.error() << '\n'; return 1; }
        ids = compact_reload_identities(std::move(ids));
        reload_identity = std::move(ids.full);
        tun_live_reload.tun_live_identity = std::move(ids.tun_live);
        listener_reload.dns_policy_identity = std::move(ids.dns_policy);
        ::platform::reclaim_thread_buffers();
        if (auto ok = protect_host_override_path(config->log_protected_paths, run_args.host_override_path); !ok) { std::cerr << "configuration: " << ok.error() << '\n'; return 1; }
        if (auto log_start=logs.start(config->log.value_or(logging::Config{}),run_args.config_path,config->log_protected_paths); !log_start) { std::cerr << "configuration: " << log_start.error() << '\n'; return 1; }
        if (config->state) for (auto const* root:{&config->state->directory,&config->state->cache_directory}) {
            if (root->empty()) continue;
            if (auto created=::state::ensure_private_directory(*root); !created) return log_failure(logs,logging::Domain::core,"state directory",::state::describe(created.error().stage));
        }
        auto restored=initialize_selector_state(selector_state,*config,&logs);
        if (!restored) return log_failure(logs,logging::Domain::core,"proxy configuration failed",restored.error());
        if (reloadable_tcp(*config)) {
            listener_reload.tcp_admission=std::make_shared<relay::TcpAdmission>();
            udp->stage_admission(nullptr,1);
            listener_reload.listener_grace=std::chrono::milliseconds(config->shutdown_grace_ms.value_or(5000));
        }
        workers=config->workers; host_parallelism=config->host_parallelism; workers_clamped_from=config->workers_clamped_from;
        control_socket=config->control_socket; control_read_uid=config->control_read_uid; control_http_config=config->control_http;
        if (control_http_config) {
            auto mounted=http_control.mount_services(config->services);
            if (!mounted) return log_failure(logs,logging::Domain::control,"control service startup failed",mounted.error());
            listener_users=std::move(*mounted);
            if (listener_users) udp->set_dynamic_users(listener_users);
        }
        ntp_config=config->ntp; if (config->services.acme) acme_credential=cli::make_atomic_credential_erased();
        cert_provider_configs=config->certificate_providers;
        if (auto ok=cert_providers.prepare(cert_provider_configs); !ok) return log_failure(logs,logging::Domain::core,"certificate-provider",ok.error());
        network = configure_network_monitor(*config);
        if (!config->selectors.empty() || listener_reload.tcp_admission) group_hooks=std::make_shared<relay::GroupRuntimeHooks>(&notify_proxy_control_wakeup);
        need_interrupt_traffic = config->defaults.find_process || std::ranges::any_of(config->selectors, [](auto const& g) { return g.interrupt_exist_connections; });
        shutdown_grace=std::chrono::milliseconds(config->shutdown_grace_ms.value_or(0));
        route_config::RuleFileInput rule_input(run_args.config_path);
        auto fetched = remote_rulesets.fetch_initial(*config, rule_input, stop);
        if (stop.stop_requested() || win_stop.signaled()) return 0;
        if (!fetched) return log_failure(logs,logging::Domain::route,"remote rule-set failed",fetched.error());
        if (config->dns) {
            if (auto loaded=route_config::load_dns_rules(*config->dns, rule_input, config->state); !loaded) return log_failure(logs,logging::Domain::core,"proxy configuration failed",loaded.error());
            if (config->dns->reverse_mapping) reverse_cache=make_reverse_cache(config->dns->cache_capacity);
        }
        auto shared_outbounds=cli::build_shared_outbounds(*config,{},1);
        if (!shared_outbounds) return log_failure(logs,logging::Domain::proxy,"listener configuration failed",shared_outbounds.error());
        selected_mesh=cli::mesh_outbound::pin_selected(*config);
        auto dns_transports=cli::prepare_dns_transports(*config,{},*shared_outbounds,1);
        if(!dns_transports) {return log_failure(logs,logging::Domain::core,"proxy configuration failed",dns_transports.error());}
        quic_app.resize(config->inbounds.size());masque.resize(config->inbounds.size());tun.resize(config->inbounds.size());
        if (auto ok = init_run_listeners(*config, workers, listeners, shared_io, &shared_pool); !ok) return log_failure(logs,logging::Domain::core,"cannot initialize proxy",ok.error());
        if (auto pipes=config->tcp_splice_pipes.value_or(default_tcp_splice_pipes()); pipes && !configure_splice(listeners,pipes)) return log_failure(logs,logging::Domain::core,"cannot configure TCP splice");
        auto route_files=route_config::load_route_files(*config,rule_input);
        if(!route_files) {return log_failure(logs,logging::Domain::core,"routing rules",route_files.error());}
        if (uses_native_udp(*config)) udp->resize(listeners.size());
        auto configure=[&](relay::Server& server, std::size_t index) -> int {
            auto const& entry=config->inbounds[index];
            if (network) server.set_network_monitor(network);
            if (config->defaults.find_process) server.set_find_process(true);
            if (group_hooks) server.set_group_hooks(group_hooks);
            if (listener_users) server.set_listener_users(listener_users);
            auto remember=[&](std::unique_ptr<relay::ListenerKeys> keys) { udp->remember(index,std::move(keys)); };
            if (auto result=configure_listener(server,*config,entry,*dns_transports,*route_files,listener_resources,remember,listener_reload.principals,acme_credential,&cert_reloaders,&logs,*shared_outbounds,1); !result)
                return log_failure(logs,logging::Domain::proxy,"listener configuration failed",result.error());
            if (entry.quic_app) {
                if (auto ok=quic_app.configure(index,entry,acme_credential,&cert_reloaders,&logs); !ok)
                    return log_failure(logs,logging::Domain::core,"QUIC application configuration",ok.error());
            }
            if (entry.masque) {
                if (auto ok=masque.configure(index,entry,acme_credential,&cert_reloaders,&logs); !ok)
                    return log_failure(logs,logging::Domain::core,"MASQUE configuration",ok.error());
            }
            if (!entry.tun) return 0;
            auto expanded=entry;
            if (auto ok=route_config::apply_tun_route_sets(*expanded.tun,*route_files); !ok)
                return log_failure(logs,logging::Domain::core,"TUN route-set",ok.error());
            if (auto ok=tun.configure(index,expanded,*config); !ok)
                return log_failure(logs,logging::Domain::core,"TUN configuration",ok.error());
            // Retain the exact CIDRs given to the device for later rollback.
            auto& initial=tun_live_reload.applied_route_sets;
            if (initial.empty()) initial.resize(config->inbounds.size());
            initial[index]={std::move(expanded.tun->route_includes),std::move(expanded.tun->route_excludes),false};
            if(entry.tun->socket_mark && !config->direct_tcp_options.binding.routing_mark) {
                auto opts=config->direct_tcp_options;opts.binding.routing_mark=entry.tun->socket_mark;
                if(auto ok=server.set_direct_tcp_options(opts);!ok) return log_failure(logs,logging::Domain::core,"configuration",ok.error());
            }
            return 0;
        };
        for (std::size_t i=0; i<listeners.size(); ++i) if (configure(*listeners[i].server,i)) return 1;
        if (auto ok = configure_proxy_endpoints(*config, masque, tun, ip_listeners, system_endpoints,
                acme_credential, &cert_reloaders, &logs); !ok)
            return log_failure(logs, logging::Domain::core, "endpoint configuration", ok.error());
        if (auto ep_srv = init_endpoint_server(*config, *dns_transports, *shared_outbounds, network, group_hooks, 1); !ep_srv)
            return log_failure(logs, logging::Domain::proxy, "endpoint configuration failed", ep_srv.error());
        else endpoint_server = std::move(*ep_srv);
        route_mode.restore(selector_state, *config); route_mode.attach(listeners); if (endpoint_server) endpoint_server->set_runtime_mode(route_mode.shared);
        auto has_udp=uses_native_udp(*config);
        auto const udp_shards = has_udp ? native_udp_shard_count(shared_pool.get()) : 0;
        if (has_udp && (traffic_stats || !control_socket.empty() || control_http_config))
            for (std::size_t index=0;index<listeners.size();++index)
                if (config->inbounds[index].native_listener()) listeners[index].packet_slots=64 * udp_shards;
        if (auto result=configure_native_udp(*udp,*config,*route_files,listeners,*dns_transports,
                traffic_stats || !control_socket.empty() || control_http_config, shared_pool.get()); !result)
            return log_failure(logs,logging::Domain::proxy,"UDP listener configuration failed",result.error());
        auto shared_dns=create_listener_dns(*config,workers,udp_shards);
        if (!shared_dns) {
            if (shared_dns.error()=="out of memory") return log_failure(logs,logging::Domain::core,"DNS shared setup: out of memory");
            return log_failure(logs,logging::Domain::core,"DNS shared setup",shared_dns.error());
        }
        dns_generation=std::move(*shared_dns);
        if (dns_generation) {
            try {
                for (std::size_t i=0;i<listeners.size();++i) {
                    auto bound=listeners[i].server->bind_shared_dns(*dns_generation,i,i*workers);
                    if (!bound) { return log_failure(logs,logging::Domain::core,"DNS shared setup",bound.error().message()); }
                }
                if (has_udp && !udp->bind_shared_dns(*dns_generation,listeners.size(),listeners.size()*workers)) {
                    return log_failure(logs,logging::Domain::core,"DNS UDP shared setup failed");
                }
                dns_generation->seal();
            } catch (std::bad_alloc const&) { return log_failure(logs,logging::Domain::core,"DNS shared setup: out of memory"); } catch (std::logic_error const& e) { return log_failure(logs,logging::Domain::core,"DNS shared setup",e.what()); }
        }
        bool has_route_files=!config->route_sets.empty();
        bool has_dns_rule_files=config->dns && !config->dns->rule_files.empty();
        bool specialized_listener=has_udp || std::ranges::any_of(listeners,[](auto const& item) {
            return item.masque || (item.tun && !item.routed_tun);
        });
        auto active_groups=active_outbound_groups(*config,specialized_listener);
        if (!active_groups) return log_failure(logs,logging::Domain::core,active_groups.error());
        if (*active_groups) {
            auto configured=OutboundGroupHealth::create(*config);
            if(!configured) return log_failure(logs,logging::Domain::core,"outbound probe",configured.error());
            group_health.emplace(std::move(*configured)); group_route_files.emplace(std::move(*route_files));
        } else if ((!control_socket.empty() || control_http_config) && !specialized_listener && !config->selectors.empty()) {
            group_route_files.emplace(std::move(*route_files));
        }
        bool has_routed_tun = std::ranges::any_of(listeners, [](auto const& item) { return item.routed_tun; });
        auto supports_route_reload=!specialized_listener && (has_route_files || has_dns_rule_files || has_routed_tun ||
            !config->selectors.empty() || remote_rulesets.has_remote() || listener_reload.tcp_admission);
        if (specialized_listener) reload_unavailable="configured inbound has an independent packet routing context";
        if (supports_route_reload) {
            route_snapshots=std::make_shared<relay::RouteSnapshots>();
            for(std::size_t index=0;index<listeners.size();++index)
                if(!listeners[index].server->set_route_snapshots(route_snapshots,index)) return log_failure(logs,logging::Domain::core,"cannot initialize traffic route snapshots");
            auto const& files=group_route_files ? *group_route_files : *route_files;
            if(auto result=publish_group_routes(listeners,*route_snapshots,*config,files,false,{},nullptr,{},0,*dns_transports,*shared_outbounds); !result) return log_failure(logs,logging::Domain::core,"traffic routes",result.error());
        }
        if (config->dns) if (auto prepared=dns_messages.prepare(*config,*dns_transports,dns_rule_source(route_snapshots,network),nullptr,reverse_cache,*shared_outbounds,1); !prepared)
            return log_failure(logs,logging::Domain::core,"DNS listener",prepared.error());
        if (reverse_cache) for (auto& listener : listeners)
            if (!listener.server->set_reverse_cache(reverse_cache))
                return log_failure(logs,logging::Domain::core,"cannot configure reverse DNS cache");
#ifdef NEXUS_ENABLE_FAKEIP
        if (auto owner=dns_messages.fakeip()) {
            for (auto& listener : listeners)
                if (!listener.server->set_fakeip(owner,0)) {
                    return log_failure(logs,logging::Domain::core,"cannot configure FakeIP on proxy listener");
                }
        }
#endif
        if (!control_socket.empty() || control_http_config) route_outbound_names=route_config::outbound_names(*config);
        if (auto sec=cli::outbound_secrets_fingerprint(*config); !sec) return log_failure(logs,logging::Domain::core,"outbound credentials",sec.error());
        else outbound_secrets_id=std::move(*sec);
        auto hosts_hash_fn = [&](std::size_t idx) { return idx < dns_transports->size() ? cli::dns_protection_hosts_hash((*dns_transports)[idx].get()) : std::nullopt; };
        if (auto msec=cli::system_endpoint_secrets_fingerprint(*config, &rule_input, functional::function_ref<std::optional<std::string>(std::size_t)>(hosts_hash_fn)); !msec) return log_failure(logs,logging::Domain::core,"outbound credentials",msec.error());
        else masque_secrets_id=std::move(*msec);
        if (route_snapshots || listener_reload.tcp_admission || !control_socket.empty() || control_http_config ||
            masque.has_endpoints() || tun.has_endpoints() || ip_listeners.endpoint_count() > 0 || system_endpoints.has_endpoints())
            reload_config.emplace(std::move(*config));
        else startup_services.emplace(std::move(config->services));
    }
    if (stop.stop_requested() || win_stop.signaled()) return 0;
    ControlEventBridge control_wake;
    ProxyHost host{listeners,dns_messages,udp,quic_app,masque,tun,listener_reload.retired_tcp,{},tun.owns_dns_listener(),{},shared_io.get(),&control_wake,&ip_listeners,&system_endpoints,endpoint_server,
        control_http_config ? listener_reload.outbound_traffic.emplace().bind(route_outbound_names) : nullptr};
    // Service callbacks borrow host hooks and the owner executor. Drain
    // them before either disappears, including failed startup paths.
    cli::OptionalServicesRuntime services_runtime;
    if (!control_socket.empty()) {
        auto started=control.start(control_socket,control_read_uid);
        if (!started) return log_failure(logs,logging::Domain::control,"control startup failed",started.error());
    }
    {
        // Borrow the retained generation when available. Service factories
        // finish consuming their options before start returns.
        auto const& services_config = reload_config ? reload_config->services : startup_services->settings;
        if (control_http_config) {
            if (auto started=http_control.start(*control_http_config); !started) return log_failure(logs,logging::Domain::control,"http control startup failed",started.error());
        }
        control_wake.attach(shared_io.get(), control.listen_native_fd(), http_control.listen_native_fd());
        if (auto started=ntp_runtime.start(ntp_config,logs); !started) return log_failure(logs,logging::Domain::core,"ntp startup failed",started.error());
        if (auto started=services_runtime.start(services_config,logs,host.make_watchdog_hooks(acme_credential)); !started) return log_failure(logs,logging::Domain::core,"optional services startup failed",started.error());
    }
    startup_services.reset();
    host.service_io = services_runtime.listener_executor();
    if (auto started=services_runtime.start_certificate_providers(cert_provider_configs,cert_providers,logs); !started) return log_failure(logs,logging::Domain::core,"certificate-provider startup failed",started.error());
    NetworkRefresh refresh_network{network};
    refresh_network(); auto admission_now=std::chrono::steady_clock::now();
    for (auto const& listener:listeners) listener.server->publish_principal_bytes(admission_now);
    if (auto started=host.start(workers,traffic_stats || control.active() || http_control.active() || need_interrupt_traffic,listener_reload.tcp_admission); !started) {
        if (stopped.load(std::memory_order_relaxed)) return 0;
        return log_failure(logs,logging::Domain::proxy,"proxy startup failed",started.error());
    }
    if (stop.stop_requested() || win_stop.signaled()) return 0;
    services_runtime.publish_listeners();
    report_ready(logs,listeners,workers,traffic_stats,workers_clamped_from,host_parallelism);
    ::platform::reclaim_thread_buffers();
    utility::scope_exit clear_health([]() noexcept { clear_runtime_health(); });
    auto sync_health = [&] { return sync_runtime_health(listeners, reload_config, dns_messages, *udp, quic_app, masque, tun, control_operations, &ip_listeners, &system_endpoints, host.endpoint_server.get()); };
    (void)sync_health();
    if (reload_config) remote_rulesets.start_background(*reload_config, logs);
    if (reload_config && route_snapshots) local_rulesets.start(*reload_config,run_args.config_path,&logs);
    auto reload_routes=[&](std::string_view input, config::Config&& requested, config::ReloadIdentities&& ids)
        -> std::expected<void,std::string> {
        if (stop.stop_requested()) return std::unexpected("configuration reload canceled");
        // The credential set spans all physical outbounds, independent of selector state.
        auto next_sec = cli::outbound_secrets_fingerprint(requested);
        if (!next_sec) return std::unexpected(std::move(next_sec.error()));
        bool const secrets_changed = (*next_sec != outbound_secrets_id);
        if (secrets_changed && !listener_reload.tcp_admission)
            return std::unexpected("changing outbound credentials requires restart");
        std::vector<cli::SelectorChoice> pruned;
        restore_selector_choices(requested, selector_state.choices(), &logs, &pruned, reload_config ? &*reload_config : nullptr);
        if (reload_config && !cli::system_endpoints_reload_compatible(*reload_config, requested))
            return std::unexpected("system endpoint change requires restart");
        ReloadFiles reload_files(remote_rulesets, run_args.config_path, masque_secrets_id, stop);
        if (auto ok = reload_files.check_system(requested); !ok) return ok;
        auto next_mesh=cli::mesh_outbound::pin_selected(requested);
        auto staged_listeners = ip_listeners.prepare_reload(requested, &logs, secrets_changed);
        if (!staged_listeners) return std::unexpected(std::move(staged_listeners.error()));
        auto res = dispatch_reload_routes(listener_reload, tun_live_reload,
            {listeners, reload_config, dns_generation, dns_messages, route_snapshots, group_route_files,
             group_health, listener_resources, network, reload_identity, logs, reverse_cache, reload_files,
             route_mode.shared, host.memory_shed, listener_users, shared_io.get(),
             group_hooks, acme_credential, &cert_reloaders,
             shared_pool.get()},
            input, std::move(requested), std::move(ids),
            outbound_secrets_id, std::move(*next_sec), reload_unavailable,
            traffic_stats || control.active() || http_control.active() || need_interrupt_traffic,
            control.active() || http_control.active(), route_outbound_names, route_mode, selector_state, std::move(pruned), udp);
        if (!res) { ip_listeners.rollback_reload(std::move(*staged_listeners)); return res; }
        selected_mesh=std::move(next_mesh);
        ip_listeners.commit_reload(std::move(*staged_listeners));
        if (!ip_listeners.healthy())
            return std::unexpected(ip_listeners.failure().value_or("IP listener reload failed"));
        return res;
    };
    auto select=[&](config::Config const& candidate,std::string_view group,std::string_view member,bool persist)
        -> std::expected<bool,std::string> {
        if (!route_snapshots || !group_route_files || udp->has_listeners()) return std::unexpected("selection-unavailable");
        bool durable=true;
        auto save=[&]() -> std::expected<void,std::string> {
            auto persisted=selector_state.select(group,member);
            if (!persisted) return std::unexpected(std::move(persisted.error()));
            durable=*persisted; return {};
        };
        auto staged_mode = route_mode.prepare(candidate, false);
        auto next_mesh=cli::mesh_outbound::pin_selected(candidate);
        auto published=persist ? publish_group_routes(listeners,*route_snapshots,candidate,*group_route_files,false,
            functional::function_ref<std::expected<void,std::string>()>{save},group_health ? &*group_health : nullptr,route_mode.shared,0,{},dns_messages.shared_outbounds_handle()) :
            publish_group_routes(listeners,*route_snapshots,candidate,*group_route_files,false,{},group_health ? &*group_health : nullptr,route_mode.shared,0,{},dns_messages.shared_outbounds_handle());
        if (!published) return std::unexpected(std::move(published.error()));
        selected_mesh=std::move(next_mesh);
        route_mode.commit(std::move(staged_mode));
        if (reload_config) (void)interrupt_group_sessions(listeners, *reload_config, candidate);
        return persist ? durable : true;
    };
    auto notify_network = make_network_notifier(listeners, listener_reload.retired_tcp, host.endpoint_server,
                                                tun, dns_messages, system_endpoints, services_runtime);
    auto manage=[&](cli::ControlRole role,std::span<std::string_view const> command,bool http_mode=false) -> std::expected<std::string,std::string> {
        if (command.front()=="endpoint-action") return endpoint_action(command, role == cli::ControlRole::administrator,
            control_operations, control.instance(), active_endpoint_table(listeners, dns_messages, host.endpoint_server.get()));
        if (command.front()=="log-level") return logs.control(role==cli::ControlRole::administrator,command.subspan(1));
        if (command.front()=="logs") return role==cli::ControlRole::administrator ? logs.control_logs(command.subspan(1),http_mode) : std::unexpected("permission-denied");
        auto generation=listener_reload.tcp_admission ? std::optional(listener_reload.listener_generation) : std::nullopt;
        auto snapshot=network ? network->get() : nullptr;
        auto preflight = [&]() -> ReloadOutcome {
            if (!reload_config) return {};
            auto has_rtun = std::ranges::any_of(listeners, [](auto const& item) { return item.routed_tun; });
            return preflight_reload_outcome(logs, run_args.config_path, config_is_dir, run_args.host_override_path, *reload_config,
                bool(listener_reload.tcp_admission), has_rtun, outbound_secrets_id,
                [](config::Config const& c) { return cli::outbound_secrets_fingerprint(c); },
                reload_identity, tun_live_reload.tun_live_identity,
                [&](config::Config& cfg) {
                    restore_selector_choices(cfg, selector_state.choices(), nullptr, nullptr, &*reload_config);
                },
                [&](config::Config const& cfg) -> std::expected<bool, std::string> {
                    ReloadFiles files(remote_rulesets, run_args.config_path, masque_secrets_id, stop);
                    return files.system_changed(cfg);
                });
        };
        std::optional<CoreComponentHealthState> cur_health;
        if (command.front() == "status") { (void)sync_health(); cur_health = read_runtime_health(); }
        auto reset = [&] {
            if (::platform::network::Monitor::notify_host_change()) {
                refresh_network.retry = {};
                refresh_network();
                snapshot = network ? network->get() : nullptr;
                // This request already resets sessions. Rebase the automatic detector.
                network_reset = {};
            }
            if (!snapshot) snapshot = std::make_shared<platform::network::Snapshot>();
            notify_network({}, snapshot);
        };
        return control_request(listeners,reload_config,workers,route_outbound_names,command,select,generation,snapshot.get(),
            group_health ? &*group_health : nullptr,role,control_operations,control,reverse_cache.get(),&route_mode,&outbound_prober,
            bool(route_snapshots || listener_reload.tcp_admission),listener_reload.retired_tcp,host.reclaimed_traffic(),
            http_mode ? std::optional<functional::function_ref<ReloadOutcome()>>{preflight} : std::nullopt, http_mode, cur_health ? &*cur_health : nullptr, host.endpoint_server.get(), functional::function_ref<void()>{reset});
    };
    std::vector<relay::GroupDialFailure> dial_failures;
    if (ready && host.healthy() && !stop.stop_requested() && !win_stop.signaled()) ready(ctx);
    while (!stopped.load(std::memory_order_relaxed) && !win_stop.signaled() && host.healthy()) {
        refresh_network();
        handle_network_generation_change(notify_network, reverse_cache, group_health, outbound_prober, control_operations, network, network_reset, reload_config);
        constexpr std::array<std::string_view, 1> change{"network-change"};
        if (network_change_requested.exchange(false, std::memory_order_relaxed))
            (void)manage(cli::ControlRole::administrator, change);
        control.poll([&](cli::ControlRole r, std::span<std::string_view const> a) -> std::expected<std::string,std::string> {
            if (!a.empty() && a.front()=="acme") {
                if (r!=cli::ControlRole::administrator) return std::unexpected("permission-denied");
                return services_runtime.acme_control(a.subspan(1),control_socket);
            }
            return manage(r,a,false);
        });
        if (http_control.active()) {
            http_control.poll(
                [&](control_api::SnapshotFields fields, std::optional<std::uint64_t> cid) {
                    auto snapshot = network ? network->get() : nullptr;
                    auto comp = control_api::has_field(fields, control_api::SnapshotFields::meta) ? std::optional(sync_health()) : std::nullopt;
                    auto ep_health = control_api::has_field(fields, control_api::SnapshotFields::endpoints)
                        ? std::optional(capture_endpoint_runtime_health(masque, tun, &ip_listeners, &system_endpoints,
                            active_endpoint_table(listeners, dns_messages, host.endpoint_server.get()))) : std::nullopt;
                    return build_control_api_snapshot(listeners, reload_config, workers, route_outbound_names, snapshot.get(),
                        group_health ? &*group_health : nullptr, control_operations, control, &route_mode, fields, cid, listener_reload.retired_tcp,
                        host.reclaimed_traffic(), comp, &ip_listeners, ep_health ? &*ep_health : nullptr, host.endpoint_server.get(), listener_reload.outbound_traffic);
                },
                [&](std::span<std::string_view const> args) { return manage(cli::ControlRole::administrator, args, true); });
        }
        if (traffic_requested.exchange(false,std::memory_order_relaxed)) emit_traffic_snapshot(listeners, host.endpoint_server.get());
        bool sig_reload = reload_requested.exchange(false,std::memory_order_relaxed) || control_operations.pending();
        if (sig_reload || remote_rulesets.consume_updated() || local_rulesets.consume_updated()) {
            auto previous = listener_reload.listener_generation;
            bool has_rtun = std::ranges::any_of(listeners, [](auto const& item) { return item.routed_tun; });
            auto outcome = reload_logging_and_routes(logs, run_args.config_path, config_is_dir, previous,
                listener_reload.listener_generation, reload_routes, run_args.host_override_path,
                reload_config ? &*reload_config : nullptr, bool(listener_reload.tcp_admission), has_rtun,
                control_operations.required_source());
            if (stop.stop_requested() || win_stop.signaled()) break;
            // A failed health check after publication must not trigger file rollback.
            if (outcome.rejected && (!ip_listeners.healthy() || previous != listener_reload.listener_generation ||
                    std::ranges::any_of(tun_live_reload.applied_route_sets, [](auto const& sets) { return sets.unknown; })))
                outcome.rejected = false;
            control_operations.finish_reload(outcome);
            (void)sync_health();
            if (outcome.ok && reload_config) {
                remote_rulesets.start_background(*reload_config, logs);
                if (route_snapshots) local_rulesets.start(*reload_config, run_args.config_path, &logs);
            }
            ::platform::reclaim_thread_buffers();
        }
        if(group_health) {
            try {
                if (group_hooks) group_health->sync_activity(*group_hooks);
                auto snapshot = network ? network->get() : nullptr;
                auto net_gen = snapshot ? std::optional(snapshot->generation) : std::nullopt;
                auto publish_sel = [&](OutboundGroupHealth::Selection const& sel) {
                    auto ok = apply_group_health_selection(listeners, *route_snapshots, *reload_config, *group_route_files, *group_health, sel, &route_mode, dns_messages.shared_outbounds_handle());
                    if (ok) {
                        selected_mesh=cli::mesh_outbound::pin_selected(*reload_config);
                        control_operations.published();
                        control_operations.record(ControlOperations::EventKind::selector_changed);
                    }
                    else log_failure(logs,logging::Domain::route,"outbound probe selection failed",ok.error());
                };
                if (group_hooks) {
                    dial_failures.clear(); group_hooks->drain_dial_failures(dial_failures);
                    for (auto const& f : dial_failures)
                        if (auto sel = group_health->record_dial_failure_by_index(*reload_config, f.group_tag, f.outbound, net_gen)) publish_sel(*sel);
                }
                if (auto picked = group_health->poll([&](std::shared_ptr<relay::OutboundProbe> probe) { return queue_probe_on_listeners(listeners, tun, quic_app, masque, std::move(probe)); }, *reload_config, net_gen)) publish_sel(*picked);
            } catch(std::bad_alloc const&) { logs.emit(logging::Level::error,logging::Domain::route,108,{},"outbound probe selection: out of memory"); }
        }
        if (outbound_prober.has_pending()) outbound_prober.poll([&](std::shared_ptr<relay::OutboundProbe> probe) { return queue_probe_on_listeners(listeners, tun, quic_app, masque, std::move(probe)); });
        auto wait = compute_host_poll_wait(shared_io != nullptr, control_wake.has_events(), !shared_io && workers == 1, listeners.size(),
            control.next_poll_delay(), http_control.next_poll_delay(), !listener_reload.retired_tcp.empty(), group_health.has_value() || outbound_prober.has_pending() || services_runtime.active_count() > 0);
        host.poll(wait);
        if (services_runtime.active_count() > 0) services_runtime.poll(static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()), logs);
    }
    control_wake.detach();
    remote_rulesets.stop(); local_rulesets.stop();
    host.service_io = nullptr;
    services_runtime.stop(); cert_reloaders.stop(); ntp_runtime.stop();
    http_control.stop_accepting(); control.stop();
    logs.emit(logging::Level::info,logging::Domain::core,104,{.generation=listener_reload.listener_generation},"proxy draining");
    auto failed=!host.healthy(), udp_failed=udp->failed();
    if (!failed) { host.drain(shutdown_grace); dns_messages.checkpoint(); }
    host.stop();
    http_control.stop(); // Include the traffic completed during listener drain in the final cache write.
    if (network) network->stop();
    failed|=!quic_app.healthy() || !masque.healthy() || !tun.healthy() || !ip_listeners.healthy() || !system_endpoints.healthy() || host.udp_undrained();
    auto status=report_exit(logs,failed,udp_failed || host.udp_undrained(),listener_reload.listener_generation,listeners,masque,quic_app,tun);
    host.retain_undrained_if_needed(dns_generation);
    logs.shutdown();
    return status;
}
