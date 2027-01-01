// Adapts the CLI runtimes to the shared proxy host lifecycle.
export module cli.proxy_host;
import std;
import platform.os_fs;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.endpoint_system_tun;
import cli.control;
import cli.host_platform;
import cli.ip_listener;
import cli.outbounds;
import cli.proxy_control_wake;
import cli.proxy_listener;
import cli.proxy_log;
import cli.proxy_run_state;
import cli.proxy_services;
import cli.cert_reloader;
import config;
import control_api;
import corosio;
import dns.tls_query;
import logging.cli;
import logging.options;
import platform.network_state;
import platform.network_selection;
import platform.socket_options;
import relay;
import relay.host;

export namespace cli::run_detail {
    [[gnu::cold]] auto start_runtime_controls(cli::LocalControl& control, std::string const& socket,
        std::optional<std::uint32_t> read_uid, control_api::HttpControlServer& http_control,
        std::optional<config::ControlHttpConfig> const& http_config, ControlEventBridge& wake,
        corosio::io_context* shared_io, logging::Runtime const& logs) -> int {
        if (!socket.empty()) {
            auto started = control.start(socket, read_uid);
            if (!started) return log_failure(logs, logging::Domain::control, "control startup failed", started.error());
        }
        if (http_config) {
            auto started = http_control.start(*http_config);
            if (!started) return log_failure(logs, logging::Domain::control, "http control startup failed", started.error());
        }
        wake.attach(shared_io, control.listen_native_fd(), http_control.listen_native_fd());
        return 0;
    }

    [[gnu::cold]] auto configure_network_monitor(config::Config& cfg)
        -> std::shared_ptr<::platform::network::Monitor> {
        std::shared_ptr<::platform::network::Monitor> monitor;
        auto neighbors = cfg.dns || cfg.ordered_tcp || std::ranges::any_of(cfg.inbounds, uses_transparent_metadata);
        if (cfg.direct_network || cfg.defaults.auto_detect_interface || cfg.defaults.default_network_strategy ||
            !cfg.control_socket.empty() || cfg.control_http || neighbors || !cfg.selectors.empty())
            monitor = std::make_shared<::platform::network::Monitor>(neighbors);
        config::attach_source_monitor(cfg, monitor);
        if (cfg.direct_network) {
            auto& binding = cfg.direct_tcp_options.binding;
            binding.network = std::make_shared<::platform::network::InterfaceSelection>(
                ::platform::network::SystemInterfaceSelection(monitor, *cfg.direct_network, binding));
        }
        return monitor;
    }

    struct NetworkRefresh {
        using Clock = ::platform::network::Clock;
        // A listener reload can enable monitoring after initial startup.
        std::shared_ptr<::platform::network::Monitor> const& network;
        Clock::time_point retry{};

        auto operator()() -> void {
            if (!network) return;
            auto now = Clock::now();
            if (now < retry) return;
            try {
                if (!network->started()) {
                    if (!network->start(now + std::chrono::milliseconds(20))) retry = now + std::chrono::seconds(1);
                } else if (!network->poll(now + std::chrono::milliseconds(5))) {
                    retry = now + std::chrono::milliseconds(100);
                }
            } catch (std::bad_alloc const&) {
                network->stop();
                retry = now + std::chrono::seconds(1);
            }
        }
    };

    inline auto default_tcp_splice_pipes() noexcept -> std::size_t {
        return cli::default_tcp_splice_pipe_count();
    }

    inline auto configure_splice(std::span<Listener const> listeners, std::size_t maximum) -> bool {
        if (!platform::ignore_sigpipe()) return false;
        return std::ranges::all_of(listeners, [maximum](auto& listener) {
            return listener.server->set_tcp_splice_pipes(maximum);
        });
    }

    // Startup and listener replacement must reserve the same reader slots for
    // the native UDP coordinator and its optional routing server on each shard.
    [[gnu::cold]] auto create_listener_dns(config::Config const& cfg, unsigned workers,
        std::size_t udp_shards) -> std::expected<std::unique_ptr<relay::SharedDnsGeneration>, std::string> {
        auto groups = cfg.inbounds.size() + std::size_t{udp_shards != 0};
        if (!groups) return std::unique_ptr<relay::SharedDnsGeneration>{};
        auto readers = cfg.inbounds.size() * workers;
        if (udp_shards) {
            bool routed = cfg.ordered_tcp || uses_proxy_dns(cfg.dns) ||
                std::ranges::any_of(cfg.tcp_proxy_outbounds, [](auto const& entry) {
                    return entry.config.plugin && entry.config.plugin->native_datagrams;
                });
            readers += udp_shards * (routed ? 2u : 1u);
        }
        try {
            return std::make_unique<relay::SharedDnsGeneration>(groups, readers,
                cfg.dns ? cfg.dns->optimistic_cache_seconds : 0,
                cfg.dns ? cfg.dns->cache_capacity.value_or(0) : 0,
                cfg.dns ? cfg.dns->cache_max_bytes : std::nullopt);
        } catch (std::bad_alloc const&) {
            return std::unexpected("out of memory");
        } catch (std::logic_error const& e) {
            return std::unexpected(std::string(e.what()));
        }
    }

    [[gnu::cold]] auto stage_tcp_listeners(std::span<Listener> next, std::span<Listener const> current,
        std::shared_ptr<relay::TcpAdmission> const& admission, std::uint64_t generation, unsigned workers)
        -> std::expected<void, std::string> {
        for (std::size_t i = 0; i < next.size(); ++i) {
            auto& listener = next[i];
            // Most reloads preserve declaration order. Retain the binding
            // search when listeners have moved, appeared or disappeared.
            relay::Server* previous = nullptr;
            if (i < current.size() && same_tcp_binding(listener, current[i]))
                previous = current[i].server.get();
            else if (auto found = std::ranges::find_if(current, [&](auto const& item) {
                return same_tcp_binding(listener, item);
            }); found != current.end()) previous = found->server.get();
            auto staged = listener.server->stage_tcp(admission, generation, listener.port, listener.inbound,
                workers, listener.ipv6, listener.address, previous);
            if (!staged)
                return std::unexpected(std::format("cannot stage TCP port {}: {}", listener.port, staged.error().message()));
            listener.port = *staged;
        }
        return {};
    }

    inline auto init_endpoint_server(config::Config const& cfg, std::span<cli::DnsProtection const> dns_transports,
        relay::SharedOutboundsHandle const& shared_outbounds, std::shared_ptr<::platform::network::Monitor> const& network,
        std::shared_ptr<relay::GroupRuntimeHooks> const& group_hooks, std::uint64_t config_generation = 0)
        -> std::expected<std::shared_ptr<relay::Server>, std::string> {
        bool needed = std::ranges::any_of(cfg.endpoints, [](auto const& ep) {
            return ep.kind() == config::EndpointKind::http3_server || ep.is_system();
        });
        if (!needed) return std::shared_ptr<relay::Server>{};
        auto created = relay::Server::create_routing_only();
        if (!created) return std::unexpected("cannot initialize endpoint accounting context");
        auto srv = std::shared_ptr<relay::Server>(std::move(*created));
        if (network) srv->set_network_monitor(network);
        if (group_hooks) srv->set_group_hooks(group_hooks);
        if (auto ok = cli::configure_outbounds(*srv, cfg, dns_transports, shared_outbounds, config_generation); !ok)
            return std::unexpected("endpoint routing configuration failed: " + ok.error());
        return srv;
    }

    template<class Masque, class Tun>
    inline auto configure_proxy_endpoints(config::Config const& cfg, Masque& masque, Tun& tun,
        cli::IpListenerRuntime& ip_listeners, cli::EndpointSystemTunRuntime& system_endpoints,
        std::shared_ptr<void> const& acme_credential, cli::CertReloaderHub* cert_reloaders, logging::Runtime const* logs)
        -> std::expected<void, std::string> {
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind() == config::EndpointKind::http3_server) {
                auto const& srv = std::get<config::Http3ServerEndpoint>(ep.config);
                if (auto ok = masque.configure_endpoint(ep.name, srv, acme_credential, cert_reloaders, logs); !ok)
                    return std::unexpected("MASQUE server endpoint configuration: " + ok.error());
            } else if (ep.kind() == config::EndpointKind::http3_client && ep.is_system()) {
                if (auto ok = tun.configure_endpoint(ep, cfg); !ok)
                    return std::unexpected("MASQUE TUN endpoint configuration: " + ok.error());
            } else if (ep.kind() == config::EndpointKind::ip_listener) {
                auto const& srv = std::get<config::IpListenerEndpoint>(ep.config);
                if (auto ok = ip_listeners.configure_endpoint(ep.name, srv, logs); !ok)
                    return std::unexpected("IP listener configuration: " + ok.error());
            } else if (ep.is_system()) {
                if (auto ok = system_endpoints.configure_endpoint(ep, cfg, 1); !ok)
                    return std::unexpected("system TUN endpoint configuration: " + ok.error());
            }
        }
        return {};
    }

    inline auto reclaim_retired_generations(std::vector<std::unique_ptr<RetiredTcpGeneration>>& retired,
        bool shared_driven, std::vector<relay::TrafficBytes>& reclaimed, std::size_t active_count) -> bool {
        auto const keep = std::max<std::size_t>(active_count, 1);
        if (retired.empty() && reclaimed.size() <= keep) return true;
        if (reclaimed.size() > keep) {
            for (std::size_t i = keep; i < reclaimed.size(); ++i) reclaimed[keep - 1] += reclaimed[i];
            reclaimed.resize(keep);
        }
        std::erase_if(retired, [&](auto const& generation) {
            if (generation) generation->bucket_cap = std::min(generation->bucket_cap, keep);
            if (!generation || !generation->poll(shared_driven)) return false;
            auto const lim = std::min(generation->bucket_cap, keep);
            for (std::size_t r = 0; r < generation->listeners.size(); ++r) {
                auto const& l = generation->listeners[r];
                if (!l.server) continue;
                auto const dst = std::min(r, lim - 1);
                if (reclaimed.size() <= dst) reclaimed.resize(dst + 1);
                reclaimed[dst] += l.server->traffic_totals().bytes;
            }
            return true;
        });
        return retired.empty();
    }

    template<class Udp, class QuicRuntime, class Masque, class Tun>
    struct ProxyHost {
        std::vector<Listener>& listeners;
        DnsMessageRuntime& dns;
        std::unique_ptr<Udp>& udp;
        QuicRuntime& quic_app;
        Masque& masque;
        Tun& tun;
        std::vector<std::unique_ptr<RetiredTcpGeneration>>& retired;
        relay::Host lifecycle{};
        bool dns_after_listeners = false;
        std::shared_ptr<std::atomic_bool> memory_shed{};
        corosio::io_context* shared_io = nullptr;
        ControlEventBridge* control_wake = nullptr;
        cli::IpListenerRuntime* ip_listeners = nullptr;
        cli::EndpointSystemTunRuntime* system_endpoints = nullptr;
        std::shared_ptr<relay::Server> endpoint_server{};
        relay::OutboundTraffic::Binding outbound_counters{};
        dns::TlsQueryMaintenance shared_dns_maint{};
        std::vector<relay::TrafficBytes> reclaimed_bytes{};
        bool udp_drain_incomplete = false;
        corosio::io_context* service_io = nullptr;

        [[nodiscard]] auto udp_undrained() const noexcept -> bool { return udp_drain_incomplete || (udp && !udp->drained()); }
        [[nodiscard]] auto reclaimed_traffic() const noexcept -> std::span<relay::TrafficBytes const> { return reclaimed_bytes; }

        auto attach_memory_shed(std::shared_ptr<std::atomic_bool> flag) noexcept -> void {
            memory_shed = std::move(flag);
            for (auto& listener : listeners) listener.server->set_memory_shed(memory_shed);
            if (endpoint_server) endpoint_server->set_memory_shed(memory_shed);
        }
        auto make_watchdog_hooks(std::shared_ptr<void> acme_credential = {}) -> ServiceHooks {
            auto shed = std::make_shared<std::atomic_bool>(false);
            attach_memory_shed(shed);
            return {
                .watchdog = {std::move(shed), [this](std::uint8_t lvl) noexcept {
                    for (auto& listener : listeners) listener.server->request_memory_reclaim(lvl);
                    tun.request_memory_reclaim(lvl);
                    dns.reclaim_memory(lvl >= 2);
                }},
                .acme = {{}, std::move(acme_credential)},
                .executor = shared_io, .defer_admission = true,
            };
        }

        auto start(unsigned workers, bool traffic_stats, std::shared_ptr<relay::TcpAdmission> const& admission = {})
            -> std::expected<void, std::string> {
            auto add_dns = [&] {
                return lifecycle.add({
                    [this, admission] { return dns.start(!admission); },
                    [this]() noexcept { dns.stop(); },
                    [this] { return dns.healthy(); },
                    [this] { dns.begin_drain(); },
                    [this] { return dns.drained(); }
                });
            };
            if ((!dns_after_listeners && !add_dns()) ||
                !lifecycle.add({
                    [this, workers, traffic_stats, admission] { return start_listeners(workers, traffic_stats, admission); },
                    [this]() noexcept { stop_listeners(); },
                    [this] { return listeners_healthy(); },
                    [this] { begin_drain(); },
                    [this] { return poll_drain(); },
                    [this](std::chrono::milliseconds wait) { poll_listeners(wait); }
                }) || (dns_after_listeners && !add_dns()) || !lifecycle.add({
                    [this]() -> std::expected<void, std::string> {
                        if (auto started = udp->start(); !started) return started;
                        return {};
                    },
                    [this]() noexcept { if (!udp->stop()) udp_drain_incomplete = true; },
                    [this] { return udp->healthy(); },
                    {}, {},
                    [this](std::chrono::milliseconds wait) {
                        if (udp->uses_shared_context()) udp->poll(std::chrono::milliseconds(0));
                        else if (udp_owns_wait()) udp->poll(wait);
                        else udp->poll(std::chrono::milliseconds(1));
                    }
                })) return std::unexpected("cannot register proxy host services");
            auto canceled = [] { return stopped.load(std::memory_order_relaxed); };
            auto started = lifecycle.start(canceled);
            if (started && admission) {
                if (!admission->publish(1)) {
                    lifecycle.stop();
                    return std::unexpected("cannot publish TCP listeners");
                }
                dns.admit();
            }
            if (started) udp->publish_admission();
            return started;
        }

        auto healthy() const -> bool { return lifecycle.healthy(); }
        auto poll(std::chrono::milliseconds wait) -> void {
            auto slice = udp_owns_wait() ? std::min(wait, std::chrono::milliseconds(20)) : udp->wait(wait);
            lifecycle.poll(slice);
            poll_retired();
        }
        auto drain(std::chrono::milliseconds grace) -> void { lifecycle.drain(grace); }
        auto stop() noexcept -> void {
            lifecycle.stop();
            retired.clear();
        }

        auto retain_undrained_if_needed(std::unique_ptr<relay::SharedDnsGeneration>& dns_gen) noexcept -> void {
            if (!udp || !udp_undrained()) return;
            if (udp->stop()) { udp_drain_incomplete = false; return; }
            udp_drain_incomplete = true;
            retain_udp_owners(*udp,dns_gen,listeners);
        }

    private:
        static auto ordinary(Listener const& listener) noexcept -> bool {
            return !listener.quic_app && !listener.masque && !listener.tun;
        }

        [[nodiscard]] auto udp_owns_wait() const noexcept -> bool {
            if (shared_io || service_io || !udp->has_listeners() || udp->uses_shared_context()) return false;
            return std::ranges::all_of(listeners, [](auto const& item) {
                return !ordinary(item) || item.server->has_workers();
            });
        }

        [[gnu::cold]] auto start_listeners(unsigned workers, bool traffic_stats, std::shared_ptr<relay::TcpAdmission> const& admission)
            -> std::expected<void, std::string> {
            for (std::size_t index = 0; index < listeners.size(); ++index) {
                if (stopped.load(std::memory_order_relaxed)) return std::unexpected("startup canceled");
                auto& listener = listeners[index];
                if (traffic_stats && !listener.server->enable_traffic_stats(listener.packet_slots, outbound_counters))
                    return std::unexpected("cannot enable traffic statistics");
                if (listener.tun) {
                    auto name = tun.start(index, *listener.server);
                    if (!name) return std::unexpected("cannot start TUN: " + name.error());
                    listener.host = *name;
                    continue;
                }
                auto bound = [&]() -> std::expected<std::uint16_t, std::string> {
                    if (!listener.unix_path.empty()) {
                        auto started = listener.server->start_unix(listener.unix_path, workers);
                        if (!started) return std::unexpected(started.error().message());
                        return 0;
                    }
                    if (listener.masque) return masque.start(index, *listener.server, listener.port, workers);
                    if (listener.quic_app) return quic_app.start(index, *listener.server, listener.port, listener.ipv6, workers);
                    if (admission) {
                        auto staged = listener.server->stage_tcp(admission, 1, listener.port, listener.inbound, workers,
                            listener.ipv6, listener.address);
                        if (!staged) return std::unexpected(staged.error().message());
                        return *staged;
                    }
                    return relay::start_host_tcp(*listener.server,
                        {listener.port, listener.inbound, workers, listener.ipv6, listener.address});
                }();
                if (!bound) {
                    std::string_view name = listener.masque ? "MASQUE" : listener.quic_app ? listener.plugin_label : "proxy";
                    return std::unexpected(std::format("cannot listen {}: {}", name, bound.error()));
                }
                listener.port = *bound;
            }
            if (!endpoint_server && (masque.has_endpoints() || tun.has_endpoints() ||
                                      (system_endpoints && system_endpoints->has_endpoints()))) {
                auto created = relay::Server::create_routing_only();
                if (!created) return std::unexpected("cannot create endpoint accounting context");
                endpoint_server = std::shared_ptr<relay::Server>(std::move(*created));
                if (memory_shed) endpoint_server->set_memory_shed(memory_shed);
            }
            if (endpoint_server && traffic_stats && !endpoint_server->enable_traffic_stats(64, outbound_counters))
                return std::unexpected("cannot enable endpoint traffic statistics");
            if (auto ok = masque.start_endpoints(endpoint_server, workers); !ok)
                return std::unexpected("cannot listen MASQUE server endpoint: " + ok.error());
            if (auto ok = tun.start_endpoints(endpoint_server); !ok)
                return std::unexpected("cannot start MASQUE TUN endpoint: " + ok.error());
            if (system_endpoints) {
                if (auto ok = system_endpoints->start(endpoint_server); !ok)
                    return std::unexpected("cannot start system TUN endpoint: " + ok.error());
            }
            if (ip_listeners) {
                if (auto ok = ip_listeners->start(); !ok)
                    return std::unexpected("cannot listen IP listener: " + ok.error());
            }
            return {};
        }

        auto stop_listeners() noexcept -> void {
            if (system_endpoints) system_endpoints->stop();
            if (ip_listeners) ip_listeners->stop();
            quic_app.stop();
            masque.stop();
            tun.stop();
            for (auto& listener : listeners) listener.server->stop();
        }

        auto listeners_healthy() const -> bool {
            return (!system_endpoints || system_endpoints->healthy()) &&
                (!ip_listeners || ip_listeners->healthy()) &&
                quic_app.healthy() && masque.healthy() && tun.healthy() &&
                std::ranges::all_of(listeners, [](auto const& item) {
                    return !ordinary(item) || item.server->healthy();
                });
        }

        auto poll_listeners(std::chrono::milliseconds wait) -> void {
            if (shared_io) {
                bool has_shared = false;
                for (auto& l : listeners) if (ordinary(l)) { has_shared = true; wait = std::min(wait, l.server->prepare_poll()); }
                for (auto& g : retired) if (g) for (auto& l : g->listeners) if (l.server->uses_shared_context() && !l.server->drained()) {
                    has_shared = true; wait = std::min(wait, l.server->prepare_poll());
                }
                if (!has_shared && (!control_wake || !control_wake->has_events())) {
                    shared_io->restart();
                    (void)shared_io->poll();
                    if (control_wake) control_wake->wait_idle(wait);
                    else wait_proxy_wakeup(wait);
                    shared_dns_maint.poll(*shared_io, std::chrono::steady_clock::now());
                    return;
                }
                wait = std::max(wait, std::chrono::milliseconds(0));
                if (control_wake) control_wake->arm();
                shared_io->restart();
                if (wait <= std::chrono::milliseconds(0)) (void)shared_io->poll();
                else (void)shared_io->run_for(wait);
                if (control_wake) control_wake->drain_wake_pipe();
                auto now = std::chrono::steady_clock::now();
                for (auto& l : listeners) if (ordinary(l)) l.server->finish_poll(now, false);
                for (auto& g : retired) if (g) for (auto& l : g->listeners) if (l.server->uses_shared_context() && !l.server->drained()) l.server->finish_poll(now, false);
                shared_dns_maint.poll(*shared_io, now);
                return;
            }
            if (udp_owns_wait()) return;
            bool polled = false;
            if (service_io) {
                service_io->restart();
                if (wait <= std::chrono::milliseconds::zero()) (void)service_io->poll();
                else (void)service_io->run_for(wait);
                polled = true;
                wait = {};
            }
            for (auto& listener : listeners) if (ordinary(listener)) {
                listener.server->poll(wait);
                polled = true;
            }
            if (!polled) {
                if (control_wake) control_wake->wait_idle(wait);
                else wait_proxy_wakeup(wait);
            }
        }

        auto begin_drain() -> void {
            if (system_endpoints) system_endpoints->begin_drain();
            if (ip_listeners) ip_listeners->begin_drain();
            tun.begin_drain();
            for (auto& listener : listeners) if (ordinary(listener)) listener.server->begin_drain();
        }

        auto poll_retired() -> bool {
            return reclaim_retired_generations(retired, shared_io != nullptr, reclaimed_bytes, listeners.size());
        }

        auto poll_drain() -> bool {
            if (shared_io) {
                for (auto& l : listeners) if (ordinary(l) && !l.server->drained()) (void)l.server->prepare_poll();
                for (auto& g : retired) for (auto& l : g->listeners) if (l.server->uses_shared_context() && !l.server->drained()) (void)l.server->prepare_poll();
                shared_io->restart();
                (void)shared_io->poll();
                auto now = std::chrono::steady_clock::now();
                for (auto& l : listeners) if (ordinary(l) && !l.server->drained()) l.server->finish_poll(now, false);
                for (auto& g : retired) for (auto& l : g->listeners) if (l.server->uses_shared_context() && !l.server->drained()) l.server->finish_poll(now, false);
            }
            bool complete = poll_retired() && tun.drained() &&
                (!ip_listeners || ip_listeners->drained()) &&
                (!system_endpoints || system_endpoints->drained());
            for (auto& listener : listeners) {
                if (!ordinary(listener) || listener.server->drained()) continue;
                if (!shared_io) listener.server->poll(std::chrono::milliseconds(0));
                complete &= listener.server->drained();
            }
            return complete;
        }
    };
}
