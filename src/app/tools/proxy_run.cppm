export module cli.proxy_run;
import std;
import utility;
import functional;
import corosio;
import state.core;
import state.file;
import logging;
import logging.cli;
import relay;
import relay.host;
import relay.principal_limits;
import platform.network_state;
import platform.network_selection;
import platform.socket_options;
import rules;
import rules.rule_input;
import state.dns_cache;
import state.ruleset_cache;
import state.maintenance;
import config;
import cli.dns_transports;
import dns.corosio_query;
import dns.corosio_local;
import dns.local_config;
import cli.dns_message_runtime;
import dns.message_program;
import cli.control;
import control_api;
import control_api.types;
import cli.outbounds;
import cli.endpoint_system_tun;
import cli.openvpn_server;
import cli.vpn_dns_bridge;
import cli.route_files;
import cli.proxy_ntp;
import cli.proxy_providers;
import cli.proxy_services;
import cli.cert_reloader;
import cli.ruleset_watcher;
import http.connect;
import socks5;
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
export namespace cli {
    inline auto request_proxy_stop() noexcept -> void { run_detail::stopped.store(true, std::memory_order_relaxed); run_detail::notify_proxy_control_wakeup(); }
    inline auto request_proxy_reload() noexcept -> void { run_detail::reload_requested.store(true, std::memory_order_relaxed); run_detail::notify_proxy_control_wakeup(); }
    inline auto request_proxy_network_change() noexcept -> void { run_detail::network_change_requested.store(true, std::memory_order_relaxed); run_detail::notify_proxy_control_wakeup(); }
    inline auto reset_proxy_signals() noexcept -> void { run_detail::stopped.store(false, std::memory_order_relaxed); run_detail::reload_requested.store(false, std::memory_order_relaxed); run_detail::traffic_requested.store(false, std::memory_order_relaxed); run_detail::network_change_requested.store(false, std::memory_order_relaxed); }
}
using namespace cli::run_detail;
export template<class UdpRuntime,class Hy2Runtime,class MasqueRuntime,class TuicRuntime,class TunRuntime>
auto nexus_run_proxy(int argc, char** argv, bool install_signals = true, void (*ready)(void*) = nullptr, void* ctx = nullptr) -> int {
    cli::ensure_http_fetchers_registered();
    cli::ensure_vpn_dns_bridge_registered();
    auto parsed_args = parse_run_args(argc, argv);
    if (!parsed_args) return parsed_args.error();
    if (parsed_args->help) return 0;
    auto const& run_args = *parsed_args;
    bool traffic_stats = run_args.traffic_stats, config_is_dir = run_args.config_is_dir;
    unsigned workers = 1, host_parallelism = 1; std::optional<unsigned> workers_clamped_from;
    std::chrono::milliseconds shutdown_grace{}; logging::Runtime logs;
    std::unique_ptr<corosio::io_context> shared_io; std::unique_ptr<relay::SharedWorkerPool> shared_pool;
    utility::scope_exit retain_shared_io([&]() noexcept { release_retained_udp_contexts<UdpRuntime>(shared_io, shared_pool); });
    std::unique_ptr<relay::SharedDnsGeneration> dns_generation; std::shared_ptr<relay::SnellReplayRegistry> snell_replay;
    std::vector<Listener> listeners; std::shared_ptr<relay::Server> endpoint_server; std::vector<std::string> route_outbound_names{"direct","block"};
    std::optional<config::Config> reload_config; std::string reload_identity, reload_source, outbound_secrets_id, masque_secrets_id;
    ListenerReload listener_reload; TunLiveReload tun_live_reload; AdHocOutboundProber outbound_prober;
    utility::scope_exit retire_active_vpn_dns([&]() noexcept { cli::retire_vpn_dns_generation(listener_reload.listener_generation); });
    std::shared_ptr<relay::RouteSnapshots> route_snapshots; std::shared_ptr<dns::ReverseCache> reverse_cache;
    RemoteRulesetManager remote_rulesets; LocalRulesetWatcher local_rulesets{std::chrono::milliseconds(200), std::chrono::milliseconds(1000), &notify_proxy_control_wakeup};
    cli::ProxyProviderManager proxy_providers; std::optional<cli::ProxyProviderManager::StagedReload> initial_providers;
    std::optional<OutboundGroupHealth> group_health; std::optional<cli::RouteFiles> group_route_files;
    std::string_view reload_unavailable="no traffic rule files configured"; cli::DnsMessageRuntime dns_messages(logs);
    cli::LocalControl control; control_api::HttpControlServer http_control; std::optional<config::ControlHttpConfig> control_http_config;
    std::optional<config::NtpConfig> ntp_config; config::ServicesConfig services_config{};
    std::vector<config::CertificateProviderConfig> cert_provider_configs; cli::CertificateProviderScope cert_providers;
    cli::NtpRuntime ntp_runtime; cli::OptionalServicesRuntime services_runtime; cli::CertReloaderHub cert_reloaders; std::shared_ptr<void> acme_credential;
    std::shared_ptr<relay::ShadowsocksUserDirectory> ssmapi_users; cli::SelectorState selector_state;
    std::shared_ptr<::platform::network::Monitor> network; std::shared_ptr<relay::GroupRuntimeHooks> group_hooks;
    ::platform::network::EgressResetTracker network_reset; bool need_interrupt_traffic = false;
    std::string control_socket; std::optional<std::uint32_t> control_read_uid; ControlOperations control_operations; RuntimeRouteModeController route_mode;
    auto udp = std::make_unique<UdpRuntime>();
    utility::scope_exit retain_udp_owners([&]() noexcept { if (udp && udp->has_listeners() && !udp->drained() && !udp->stop()) { udp->retain_dns_owner(std::move(dns_generation)); for (auto& l : listeners) if (l.server) { l.server->set_detour_target(nullptr); udp->retain_server_owner(std::move(l.server)); } } });
    Hy2Runtime hy2; TuicRuntime tuic; TunRuntime tun; MasqueRuntime masque{corosio::should_use_uring()}; cli::OpenVpnServerRuntime openvpn_servers; cli::EndpointSystemTunRuntime system_endpoints;
    {
        auto input = cli::read_config_source(run_args.config_path, config_is_dir, run_args.host_override_path);
        if (!input) { std::cerr << "configuration: " << input.error() << '\n'; return 1; }
        auto staged_init = proxy_providers.prepare_candidate(*input, run_args.config_path, true);
        if (!staged_init) { std::cerr << "configuration: " << staged_init.error() << '\n'; return 1; }
        initial_providers.emplace(std::move(*staged_init));
        reload_source = std::move(initial_providers->expanded_kdl);
        std::string{}.swap(*input);
        auto config = config::parse_kdl(reload_source);
        if (!config) { std::cerr << "configuration: " << config.error() << '\n'; return 1; }
        ::platform::reclaim_allocator_memory(true);
        if (auto ok = validate_client_only_config(*config); !ok) { std::cerr << "configuration: " << ok.error() << '\n'; return 1; }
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
        ntp_config=config->ntp; services_config=config->services; if (services_config.acme) acme_credential=cli::make_atomic_credential_erased();
        cert_provider_configs=config->certificate_providers;
        if (auto ok=cert_providers.prepare(cert_provider_configs); !ok) return log_failure(logs,logging::Domain::core,"certificate-provider",ok.error());
        auto observe_neighbors=config->dns || config->ordered_tcp || std::ranges::any_of(config->inbounds,uses_transparent_metadata);
        if (config->direct_network || config->defaults.auto_detect_interface || config->defaults.default_network_strategy ||
            !control_socket.empty() || control_http_config || observe_neighbors || !config->selectors.empty())
            network=std::make_shared<::platform::network::Monitor>(observe_neighbors);
        config::attach_source_monitor(*config,network);
        if (!config->selectors.empty() || listener_reload.tcp_admission) group_hooks=std::make_shared<relay::GroupRuntimeHooks>(&notify_proxy_control_wakeup);
        need_interrupt_traffic = config->defaults.find_process || std::ranges::any_of(config->selectors, [](auto const& g) { return g.interrupt_exist_connections; });
        if (config->direct_network) {
            auto& binding=config->direct_tcp_options.binding;
            binding.network=std::make_shared<::platform::network::InterfaceSelection>(
                ::platform::network::SystemInterfaceSelection(network,*config->direct_network,binding));
        }
        shutdown_grace=std::chrono::milliseconds(config->shutdown_grace_ms.value_or(0));
        cli::RuleFileInput rule_input(run_args.config_path);
        if (auto fetched=remote_rulesets.fetch_initial(*config,reload_source,rule_input); !fetched) return log_failure(logs,logging::Domain::route,"remote rule-set failed",fetched.error());
        if (config->dns) {
            if (auto loaded=load_dns_rules(*config->dns, rule_input, config->state); !loaded) return log_failure(logs,logging::Domain::core,"proxy configuration failed",loaded.error());
            if (config->dns->reverse_mapping) reverse_cache=make_reverse_cache(config->dns->cache_capacity);
        }
        auto shared_outbounds=cli::build_shared_outbounds(*config,{},config->services.tor ? &*config->services.tor : nullptr,1);
        if (!shared_outbounds) return log_failure(logs,logging::Domain::proxy,"listener configuration failed",shared_outbounds.error());
        auto dns_transports=cli::prepare_dns_transports(*config,{},*shared_outbounds,1);
        if(!dns_transports) {return log_failure(logs,logging::Domain::core,"proxy configuration failed",dns_transports.error());}
        if(auto supported=hy2.configure_outbound(*config);!supported){return log_failure(logs,logging::Domain::core,"proxy configuration failed",supported.error());}
        hy2.resize(config->inbounds.size());masque.resize(config->inbounds.size());tuic.resize(config->inbounds.size());tun.resize(config->inbounds.size());
        if (auto ok = init_run_listeners(*config, workers, listeners, shared_io, &shared_pool); !ok) return log_failure(logs,logging::Domain::core,"cannot initialize proxy",ok.error());
        if (auto pipes=config->tcp_splice_pipes.value_or(default_tcp_splice_pipes()); pipes && !configure_splice(listeners,pipes)) return log_failure(logs,logging::Domain::core,"cannot configure TCP splice");
        auto route_files=cli::load_route_files(*config,rule_input);
        if(!route_files) {return log_failure(logs,logging::Domain::core,"routing rules",route_files.error());}
        udp->resize(listeners.size(),std::ranges::any_of(config->inbounds,[](auto const& entry) { return entry.shadowsocks.has_value(); }));
        auto configure=[&](relay::Server& server, std::size_t index) -> int {
            auto const& entry=config->inbounds[index];
            if (network) server.set_network_monitor(network);
            if (config->defaults.find_process) server.set_find_process(true);
            if (group_hooks) server.set_group_hooks(group_hooks);
            auto remember=[&](std::span<std::uint8_t const> key,std::span<relay::ShadowsocksUserKey const> users) { udp->remember(index,key,users); };
            if (auto result=configure_listener(server,*config,entry,*dns_transports,*route_files,snell_replay,remember,listener_reload.principals,acme_credential,&cert_reloaders,&logs,*shared_outbounds,1); !result)
                return log_failure(logs,logging::Domain::proxy,"listener configuration failed",result.error());
            if(auto configured=hy2.configure(index,entry,acme_credential,&cert_reloaders,&logs);!configured) return log_failure(logs,logging::Domain::core,"Hysteria2 configuration",configured.error());
            if(auto configured=masque.configure(index,entry,acme_credential,&cert_reloaders,&logs);!configured) return log_failure(logs,logging::Domain::core,"MASQUE configuration",configured.error());
            if(auto configured=tuic.configure(index,entry,acme_credential,&cert_reloaders,&logs);!configured) return log_failure(logs,logging::Domain::core,"TUIC configuration",configured.error());
            auto entry_cfg=entry;
            if (entry_cfg.tun) if (auto ok=cli::apply_tun_route_sets(*entry_cfg.tun,*route_files); !ok) return log_failure(logs,logging::Domain::core,"TUN route-set",ok.error());
            if(auto configured=tun.configure(index,entry_cfg,*config);!configured) return log_failure(logs,logging::Domain::core,"TUN configuration",configured.error());
            if(entry.tun && entry.tun->socket_mark && !config->direct_tcp_options.binding.routing_mark) {
                auto opts=config->direct_tcp_options;opts.binding.routing_mark=entry.tun->socket_mark;
                if(auto ok=server.set_direct_tcp_options(opts);!ok) return log_failure(logs,logging::Domain::core,"configuration",ok.error());
            }
            return 0;
        };
        for (std::size_t i=0; i<listeners.size(); ++i) if (configure(*listeners[i].server,i)) return 1;
        if (auto ok = configure_proxy_endpoints(*config, masque, tun, openvpn_servers, system_endpoints,
                acme_credential, &cert_reloaders, &logs); !ok)
            return log_failure(logs, logging::Domain::core, "endpoint configuration", ok.error());
        if (auto ep_srv = init_endpoint_server(*config, *dns_transports, *shared_outbounds, network, group_hooks, 1); !ep_srv)
            return log_failure(logs, logging::Domain::proxy, "endpoint configuration failed", ep_srv.error());
        else endpoint_server = std::move(*ep_srv);
        route_mode.restore(selector_state, *config); route_mode.attach(listeners); if (endpoint_server) endpoint_server->set_runtime_mode(route_mode.shared);
        auto has_udp=uses_native_udp(*config);
        auto const udp_shards = native_udp_shard_count(shared_pool.get());
        if (has_udp && (traffic_stats || !control_socket.empty() || control_http_config))
            for (std::size_t index=0;index<listeners.size();++index)
                if (config->inbounds[index].shadowsocks) listeners[index].packet_slots=64 * udp_shards;
        if (services_config.ssmapi && services_config.ssmapi->enabled) {
            ssmapi_users=std::make_shared<relay::ShadowsocksUserDirectory>(); udp->set_dynamic_users(ssmapi_users);
            for (auto& l:listeners) l.server->set_shadowsocks_dynamic_users(ssmapi_users);
        }
        if (auto result=configure_native_udp(*udp,*config,*route_files,listeners,*dns_transports,
                traffic_stats || !control_socket.empty() || control_http_config, shared_pool.get()); !result)
            return log_failure(logs,logging::Domain::proxy,"Shadowsocks UDP configuration failed",result.error());
        if (listeners.size()+has_udp>0) {
            auto readers=listeners.size()*workers+native_udp_dns_readers(*config, shared_pool.get());
            try {
                auto optimistic_seconds=config->dns ? config->dns->optimistic_cache_seconds : 0;
                dns_generation=std::make_unique<relay::SharedDnsGeneration>(
                    listeners.size()+has_udp,readers,optimistic_seconds,config->dns ? config->dns->cache_capacity.value_or(0) : 0,config->dns ? config->dns->cache_max_bytes : std::nullopt);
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
        bool has_route_files=config->ordered_tcp && !config->ordered_tcp->sets.empty();
        bool has_dns_rule_files=config->dns && !config->dns->rule_files.empty();
        bool specialized_listener=has_udp || std::ranges::any_of(listeners,[](auto const& item) {
            return item.masque || (item.tun && !item.routed_tun);
        });
        bool active_groups=std::ranges::any_of(config->selectors,[](auto const& group) {
            return group.mode==config::OutboundGroupMode::fallback || group.mode==config::OutboundGroupMode::url_test || !group.probe.url.empty();
        });
        if(active_groups && specialized_listener) {
            return log_failure(logs,logging::Domain::core,"automatic outbound groups require ordinary Server, routed TUN, Hysteria2 or TUIC listeners");
        }
        if (active_groups) {
            auto configured=OutboundGroupHealth::create(*config);
            if(!configured) return log_failure(logs,logging::Domain::core,"outbound probe",configured.error());
            group_health.emplace(std::move(*configured)); group_route_files.emplace(std::move(*route_files));
        } else if ((!control_socket.empty() || control_http_config) && !specialized_listener && !config->selectors.empty()) {
            group_route_files.emplace(*route_files);
        }
        bool has_routed_tun = std::ranges::any_of(listeners, [](auto const& item) { return item.routed_tun; });
        auto supports_route_reload=!specialized_listener && (has_route_files || has_dns_rule_files || has_routed_tun ||
            !config->selectors.empty() || remote_rulesets.has_remote() || (initial_providers && initial_providers->has_providers()) || listener_reload.tcp_admission);
        if (specialized_listener) reload_unavailable="configured inbound has an independent packet routing context";
        if (supports_route_reload) {
            route_snapshots=std::make_shared<relay::RouteSnapshots>();
            for(std::size_t index=0;index<listeners.size();++index)
                if(!listeners[index].server->set_route_snapshots(route_snapshots,index)) return log_failure(logs,logging::Domain::core,"cannot initialize traffic route snapshots");
            auto const& files=active_groups ? *group_route_files : *route_files;
            if (has_routed_tun) if (auto rec = tun_live_reload.record_initial_route_sets(*config, files); !rec)
                return log_failure(logs, logging::Domain::core, "TUN route-set", rec.error());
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
        if (!control_socket.empty() || control_http_config) route_outbound_names=cli::outbound_names(*config);
        if (auto sec=cli::outbound_secrets_fingerprint(*config); !sec) return log_failure(logs,logging::Domain::core,"outbound credentials",sec.error());
        else outbound_secrets_id=std::move(*sec);
        auto hosts_hash_fn = [&](std::size_t idx) { return idx < dns_transports->size() ? cli::dns_protection_hosts_hash((*dns_transports)[idx].get()) : std::nullopt; };
        if (auto msec=cli::system_endpoint_secrets_fingerprint(*config, &rule_input, functional::function_ref<std::optional<std::string>(std::size_t)>(hosts_hash_fn)); !msec) return log_failure(logs,logging::Domain::core,"outbound credentials",msec.error());
        else masque_secrets_id=std::move(*msec);
        if (route_snapshots || listener_reload.tcp_admission || !control_socket.empty() || control_http_config ||
            masque.has_endpoints() || tun.has_endpoints() || openvpn_servers.endpoint_count() > 0 || system_endpoints.has_endpoints())
            reload_config.emplace(std::move(*config));
    }
    SignalGuard signal_guard;
    utility::scope_exit stop_local_dns([]() noexcept { dns::stop_system_local_snapshots(); });
    if (install_signals) if (auto ok = signal_guard.install(true, traffic_stats); !ok)
        return log_failure(logs, logging::Domain::core, ok.error());
    ControlEventBridge control_wake;
    ProxyHost host{listeners,dns_messages,udp,hy2,masque,tuic,tun,listener_reload.retired_tcp,{},tun.owns_dns_listener(),{},shared_io.get(),&control_wake,&openvpn_servers,&system_endpoints,endpoint_server,
        control_http_config ? listener_reload.outbound_traffic.emplace().bind(route_outbound_names) : nullptr};
    if (!control_socket.empty()) {
        auto started=control.start(control_socket,control_read_uid);
        if (!started) return log_failure(logs,logging::Domain::control,"control startup failed",started.error());
    }
    if (control_http_config) {
        if (auto started=http_control.start(*control_http_config); !started) return log_failure(logs,logging::Domain::control,"http control startup failed",started.error());
        if (services_config.ssmapi && services_config.ssmapi->enabled) {
            if (auto ok=http_control.configure_ssmapi(true,services_config.ssmapi->prefix,services_config.ssmapi->cache_path,services_config.ssmapi->cache_save_interval_ms); !ok) return log_failure(logs,logging::Domain::control,"ssmapi startup failed",ok.error());
            http_control.attach_ssmapi_users(ssmapi_users); }
    } else if (services_config.ssmapi && services_config.ssmapi->enabled)
        return log_failure(logs,logging::Domain::control,"ssmapi requires control-http listener");
    control_wake.attach(shared_io.get(), control.listen_native_fd(), http_control.listen_native_fd());
    if (auto started=ntp_runtime.start(ntp_config,logs); !started) return log_failure(logs,logging::Domain::core,"ntp startup failed",started.error());
    if (auto started=services_runtime.start(services_config,logs,host.make_watchdog_hooks(acme_credential)); !started) return log_failure(logs,logging::Domain::core,"optional services startup failed",started.error());
    if (auto started=services_runtime.start_certificate_providers(cert_provider_configs,cert_providers,logs); !started) return log_failure(logs,logging::Domain::core,"certificate-provider startup failed",started.error());
    using NetworkClock=::platform::network::Clock;
    NetworkClock::time_point retry_network{};
    auto refresh_network=[&] {
        if (!network) return;
        auto now=NetworkClock::now();
        if (now<retry_network) return;
        try {
            if (!network->started()) { if (!network->start(now+std::chrono::milliseconds(20))) retry_network=now+std::chrono::seconds(1); }
            else if (!network->poll(now+std::chrono::milliseconds(5))) retry_network=now+std::chrono::milliseconds(100);
        } catch (std::bad_alloc const&) { network->stop(); retry_network=now+std::chrono::seconds(1); }
    };
    refresh_network(); auto admission_now=std::chrono::steady_clock::now();
    for (auto const& listener:listeners) listener.server->publish_principal_bytes(admission_now);
    if (auto started=host.start(workers,traffic_stats || control.active() || http_control.active() || need_interrupt_traffic,listener_reload.tcp_admission); !started) {
        if (stopped.load(std::memory_order_relaxed)) return 0;
        return log_failure(logs,logging::Domain::proxy,"proxy startup failed",started.error());
    }
    if (initial_providers) { proxy_providers.commit_candidate(std::move(*initial_providers)); initial_providers.reset(); }
    report_ready(logs,listeners,workers,traffic_stats,workers_clamped_from,host_parallelism);
    if (!remote_rulesets.has_remote() && !reload_source.empty()) {
        if (listener_reload.ensure_identities(reload_source, reload_identity,
                &tun_live_reload.tun_live_identity, &tun_live_reload.identity_initialized))
            std::string{}.swap(reload_source);
    }
    ::platform::reclaim_allocator_memory(true);
    utility::scope_exit clear_health([]() noexcept { clear_runtime_health(); });
    auto sync_health = [&] { return sync_runtime_health(listeners, reload_config, dns_messages, *udp, hy2, masque, tuic, tun, control_operations, &openvpn_servers, &system_endpoints); };
    (void)sync_health();
    if (reload_config && remote_rulesets.has_remote()) remote_rulesets.start_background(*reload_config,reload_source,logs);
    if (reload_config && route_snapshots) local_rulesets.start(*reload_config,run_args.config_path,&logs);
    if (proxy_providers.has_providers()) proxy_providers.start_background(logs);
    bool provider_sync_trigger = false; std::optional<cli::ProxyProviderManager::StagedReload> staged_providers;
    auto reload_routes=[&](std::string_view input,config::Config requested) -> std::expected<void,std::string> {
        auto checked = cli::run_detail::apply_selector_choices_safely(
            requested, selector_state.choices(), nullptr, nullptr, reload_config ? &*reload_config : nullptr);
        auto next_sec = cli::outbound_secrets_fingerprint(checked);
        if (!next_sec) return std::unexpected(std::move(next_sec.error()));
        bool const secrets_changed = (*next_sec != outbound_secrets_id);
        if (secrets_changed && !listener_reload.tcp_admission)
            return std::unexpected("changing outbound credentials requires restart");
        if (reload_config && !cli::system_endpoints_reload_compatible(*reload_config, checked))
            return std::unexpected("system endpoint change requires restart");
        if (!masque_secrets_id.empty()) {
            cli::RuleFileInput pre_input(run_args.config_path);
            if (checked.dns && !checked.dns->rule_files.empty()) {
                if (auto staged = remote_rulesets.prepare_reload(checked, input, pre_input); !staged)
                    return std::unexpected(std::move(staged.error()));
            }
            auto next_msec = cli::system_endpoint_secrets_fingerprint(checked, &pre_input);
            if (!next_msec) return std::unexpected(std::move(next_msec.error()));
            if (*next_msec != masque_secrets_id)
                return std::unexpected("system endpoint credential change requires restart");
        }
        auto staged_ovpn = openvpn_servers.prepare_reload(requested, &logs, secrets_changed);
        if (!staged_ovpn) return std::unexpected(std::move(staged_ovpn.error()));
        auto staged_secrets = outbound_secrets_id;
        auto res = dispatch_reload_routes(listener_reload, tun_live_reload,
            {listeners, reload_config, dns_generation, dns_messages, route_snapshots, group_route_files,
             group_health, snell_replay, network, reload_identity, logs, reverse_cache, remote_rulesets,
             route_mode.shared, host.memory_shed, ssmapi_users, shared_io.get(),
             host.tor_service ? &*host.tor_service : nullptr, group_hooks, acme_credential, &cert_reloaders,
             masque_secrets_id, shared_pool.get()},
            run_args.config_path, input, std::move(requested), reload_source, staged_secrets, reload_unavailable,
            traffic_stats || control.active() || http_control.active() || need_interrupt_traffic,
            provider_sync_trigger || proxy_providers.has_providers() || (staged_providers && staged_providers->has_providers()),
            control.active() || http_control.active(), route_outbound_names, route_mode, selector_state, udp);
        if (!res) { openvpn_servers.rollback_reload(std::move(*staged_ovpn)); return res; }
        outbound_secrets_id = std::move(staged_secrets);
        openvpn_servers.commit_reload(std::move(*staged_ovpn));
        if (!openvpn_servers.healthy())
            return std::unexpected(openvpn_servers.failure().value_or("OpenVPN server reload failed"));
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
        auto published=persist ? publish_group_routes(listeners,*route_snapshots,candidate,*group_route_files,false,
            functional::function_ref<std::expected<void,std::string>()>{save},group_health ? &*group_health : nullptr,route_mode.shared,0,{},dns_messages.shared_outbounds_handle()) :
            publish_group_routes(listeners,*route_snapshots,candidate,*group_route_files,false,{},group_health ? &*group_health : nullptr,route_mode.shared,0,{},dns_messages.shared_outbounds_handle());
        if (!published) return std::unexpected(std::move(published.error()));
        route_mode.commit(std::move(staged_mode));
        if (reload_config) (void)interrupt_group_sessions(listeners, *reload_config, candidate);
        return persist ? durable : true;
    };
    auto manage=[&](cli::ControlRole role,std::span<std::string_view const> command,bool http_mode=false) -> std::expected<std::string,std::string> {
        if (command.front()=="log-level") return logs.control(role==cli::ControlRole::administrator,command.subspan(1));
        if (command.front()=="logs") return role==cli::ControlRole::administrator ? logs.control_logs(command.subspan(1)) : std::unexpected("permission-denied");
        auto generation=listener_reload.tcp_admission ? std::optional(listener_reload.listener_generation) : std::nullopt;
        auto snapshot=network ? network->get() : nullptr;
        auto has_rtun = std::ranges::any_of(listeners, [](auto const& item) { return item.routed_tun; });
        auto preflight = [&]() -> ReloadOutcome {
            if (!reload_config) return {};
            return preflight_reload_outcome(logs, run_args.config_path, config_is_dir, run_args.host_override_path, *reload_config, reload_source,
                bool(listener_reload.tcp_admission), has_rtun, proxy_providers.has_providers(), outbound_secrets_id,
                [&](std::string_view raw) { return proxy_providers.expand_kdl(raw); },
                [](config::Config const& c) { return cli::outbound_secrets_fingerprint(c); },
                reload_identity, tun_live_reload.tun_live_identity,
                [&](config::Config& cfg) { cfg = cli::run_detail::apply_selector_choices_safely(cfg, selector_state.choices(), nullptr, nullptr, &*reload_config); },
                [&](config::Config const& cfg, std::string_view expanded_kdl) -> std::expected<bool, std::string> {
                    if (masque_secrets_id.empty()) return false;
                    cli::RuleFileInput pre_input(run_args.config_path);
                    if (cfg.dns && !cfg.dns->rule_files.empty())
                        if (auto staged = remote_rulesets.prepare_reload(cfg, expanded_kdl, pre_input); !staged) return std::unexpected(std::move(staged.error()));
                    auto next_msec = cli::system_endpoint_secrets_fingerprint(cfg, &pre_input);
                    if (!next_msec) return std::unexpected(std::move(next_msec.error()));
                    return *next_msec != masque_secrets_id;
                });
        };
        std::optional<CoreComponentHealthState> cur_health;
        if (command.front() == "status") { (void)sync_health(); cur_health = read_runtime_health(); }
        return control_request(listeners,reload_config,workers,route_outbound_names,command,select,generation,snapshot.get(),
            group_health ? &*group_health : nullptr,role,control_operations,control,reverse_cache.get(),&route_mode,&outbound_prober,
            bool(route_snapshots || listener_reload.tcp_admission),listener_reload.retired_tcp,host.reclaimed_traffic(),
            http_mode ? std::optional<functional::function_ref<ReloadOutcome()>>{preflight} : std::nullopt, http_mode, cur_health ? &*cur_health : nullptr, host.endpoint_server.get());
    };
    WinStopEventGuard win_stop; std::vector<relay::GroupDialFailure> dial_failures;
    if (ready && host.healthy()) ready(ctx);
    while (!stopped.load(std::memory_order_relaxed) && !win_stop.signaled() && host.healthy()) {
        refresh_network();
        handle_network_generation_change(listeners, dns_messages, reverse_cache, group_health, outbound_prober, control_operations, network, network_reset, reload_config);
        if (network_change_requested.exchange(false, std::memory_order_relaxed)) {
            auto snap = network ? network->get() : nullptr;
            outbound_prober.invalidate_network();
            if (group_health) group_health->invalidate_network();
            if (reverse_cache) (void)reverse_cache->clear();
            notify_manual_network_change(listeners, listener_reload.retired_tcp, host.endpoint_server.get(), snap.get());
            control_operations.published(); control_operations.record(cli::run_detail::ControlOperations::EventKind::network_changed);
        }
        control.poll([&](cli::ControlRole r, std::span<std::string_view const> a) { return manage(r, a, false); });
        if (http_control.active()) {
            http_control.poll(
                [&](control_api::SnapshotFields fields, std::optional<std::uint64_t> cid) {
                    auto snapshot = network ? network->get() : nullptr;
                    auto comp = control_api::has_field(fields, control_api::SnapshotFields::meta) ? std::optional(sync_health()) : std::nullopt;
                    auto ep_health = control_api::has_field(fields, control_api::SnapshotFields::endpoints)
                        ? std::optional(capture_endpoint_runtime_health(masque, tun, &openvpn_servers, &system_endpoints)) : std::nullopt;
                    return build_control_api_snapshot(listeners, reload_config, workers, route_outbound_names, snapshot.get(),
                        group_health ? &*group_health : nullptr, control_operations, control, &route_mode, fields, cid, listener_reload.retired_tcp,
                        host.reclaimed_traffic(), comp, &openvpn_servers, ep_health ? &*ep_health : nullptr, host.endpoint_server.get(), listener_reload.outbound_traffic);
                },
                [&](std::span<std::string_view const> args) { return manage(cli::ControlRole::administrator, args, true); });
        }
        if (traffic_requested.exchange(false,std::memory_order_relaxed)) emit_traffic_snapshot(listeners, host.endpoint_server.get());
        provider_sync_trigger = proxy_providers.consume_updated();
        bool sig_reload = reload_requested.exchange(false,std::memory_order_relaxed) || control_operations.pending();
        if(sig_reload || remote_rulesets.consume_updated() || local_rulesets.consume_updated() || provider_sync_trigger) {
            auto previous=listener_reload.listener_generation; staged_providers.reset();
            auto prep=[&](std::string_view raw) -> std::expected<std::string,std::string> {
                if (!sig_reload) return proxy_providers.expand_kdl(raw);
                auto st = proxy_providers.prepare_candidate(raw, run_args.config_path, true);
                if (!st) return std::unexpected(std::move(st.error()));
                staged_providers.emplace(std::move(*st)); return staged_providers->expanded_kdl;
            };
            bool has_rtun = std::ranges::any_of(listeners, [](auto const& item) { return item.routed_tun; });
            auto outcome=reload_logging_and_routes(logs,run_args.config_path,config_is_dir,previous,listener_reload.listener_generation,reload_routes,prep,run_args.host_override_path,reload_config ? &*reload_config : nullptr,bool(listener_reload.tcp_admission),has_rtun);
            provider_sync_trigger = false; control_operations.finish_reload(outcome); (void)sync_health();
            if (outcome.ok) {
                if (staged_providers) proxy_providers.commit_candidate(std::move(*staged_providers));
                if (proxy_providers.has_providers()) proxy_providers.start_background(logs);
                if (reload_config) { remote_rulesets.start_background(*reload_config, reload_source, logs); if (route_snapshots) local_rulesets.start(*reload_config, run_args.config_path, &logs); }
            }
            staged_providers.reset();
            ::platform::reclaim_allocator_memory(true);
        }
        if(group_health) {
            try {
                if (group_hooks) group_health->sync_activity(*group_hooks);
                auto snapshot = network ? network->get() : nullptr;
                auto net_gen = snapshot ? std::optional(snapshot->generation) : std::nullopt;
                auto publish_sel = [&](OutboundGroupHealth::Selection const& sel) {
                    auto ok = apply_group_health_selection(listeners, *route_snapshots, *reload_config, *group_route_files, *group_health, sel, &route_mode, dns_messages.shared_outbounds_handle());
                    if (ok) { control_operations.published(); control_operations.record(ControlOperations::EventKind::selector_changed); }
                    else log_failure(logs,logging::Domain::route,"outbound probe selection failed",ok.error());
                };
                if (group_hooks) {
                    dial_failures.clear(); group_hooks->drain_dial_failures(dial_failures);
                    for (auto const& f : dial_failures)
                        if (auto sel = group_health->record_dial_failure_by_index(*reload_config, f.group_tag, f.outbound, net_gen)) publish_sel(*sel);
                }
                if (auto picked = group_health->poll([&](std::shared_ptr<relay::OutboundProbe> probe) { return queue_probe_on_listeners(listeners, tun, hy2, tuic, masque, std::move(probe)); }, *reload_config, net_gen)) publish_sel(*picked);
            } catch(std::bad_alloc const&) { logs.emit(logging::Level::error,logging::Domain::route,108,{},"outbound probe selection: out of memory"); }
        }
        if (outbound_prober.has_pending()) outbound_prober.poll([&](std::shared_ptr<relay::OutboundProbe> probe) { return queue_probe_on_listeners(listeners, tun, hy2, tuic, masque, std::move(probe)); });
        auto wait = compute_host_poll_wait(shared_io != nullptr, control_wake.has_events(), !shared_io && workers == 1, listeners.size(),
            control.next_poll_delay(), http_control.next_poll_delay(), !listener_reload.retired_tcp.empty(), group_health.has_value() || outbound_prober.has_pending() || services_runtime.active_count() > 0);
        host.poll(wait);
        if (services_runtime.active_count() > 0) services_runtime.poll(static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()), logs);
    }
    control_wake.detach();
    proxy_providers.stop(); remote_rulesets.stop(); local_rulesets.stop();
    services_runtime.stop(); cert_reloaders.stop(); ntp_runtime.stop();
    http_control.stop(); control.stop();
    logs.emit(logging::Level::info,logging::Domain::core,104,{.generation=listener_reload.listener_generation},"proxy draining");
    auto failed=!host.healthy(), udp_failed=udp->failed();
    if (!failed) { host.drain(shutdown_grace); dns_messages.checkpoint(); }
    host.stop();
    if (network) network->stop();
    failed|=!hy2.healthy() || !masque.healthy() || !tuic.healthy() || !tun.healthy() || !openvpn_servers.healthy() || !system_endpoints.healthy() || host.udp_undrained();
    auto status=report_exit(logs,failed,udp_failed || host.udp_undrained(),listener_reload.listener_generation,listeners,masque,hy2,tuic,tun);
    host.retain_undrained_if_needed(dns_generation);
    logs.shutdown();
    return status;
}
