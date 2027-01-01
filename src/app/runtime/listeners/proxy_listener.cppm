// Listener configuration shared by initial startup and staged TCP reloads.
export module cli.proxy_listener;
import std;
import cli.cert_reloader;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_run_state;
import cli.proxy_services;
import cli.route_files;
import cli.vpn_dns_bridge;
import config;
import corosio;
import functional;
import logging;
import logging.cli;
import platform.socket_options;
import relay;
import relay.plugin;
import relay.principal_limits;
import rulefile;
import utility;

export namespace cli::run_detail {
    struct Listener {
        std::unique_ptr<relay::Server> server;
        std::uint16_t port;
        relay::Inbound inbound;
        bool ipv6 = false, quic_app = false, masque = false, tun = false;
        std::string host, unix_path;
        std::optional<std::array<std::uint8_t, 16>> address;
        bool routed_tun = false;
        std::string_view plugin_label = "Plugin";
        std::size_t packet_slots = 0;
        config::ListenOptions listen{};
    };

    inline auto convert_inbound(config::Inbound type) -> relay::Inbound {
        switch (type) {
        case config::Inbound::tproxy: return relay::Inbound::tproxy;
        case config::Inbound::redirect: return relay::Inbound::redirect;
        case config::Inbound::mixed: return relay::Inbound::mixed;
        case config::Inbound::http: return relay::Inbound::http;
        case config::Inbound::plugin: return relay::Inbound::plugin;
        case config::Inbound::fixed_tcp: return relay::Inbound::fixed_tcp;
        case config::Inbound::fixed_udp: return relay::Inbound::fixed_udp;
        case config::Inbound::admission: return relay::Inbound::admission;
        default: return relay::Inbound::socks5;
        }
    }

    inline auto uses_transparent_metadata(config::InboundConfig const& entry) noexcept -> bool {
        return entry.type == config::Inbound::redirect || entry.type == config::Inbound::tproxy ||
            entry.tun.has_value();
    }

    inline auto make_listener(std::unique_ptr<relay::Server> server, config::InboundConfig const& entry) -> Listener {
        Listener listener{std::move(server), entry.port, convert_inbound(entry.type), entry.listen_ipv6};
        if (entry.keyed && entry.plugin && entry.plugin->library == "builtin:shadowsocks")
            listener.plugin_label = "SS-2022";
        listener.host = entry.listen_host;
        listener.address = entry.listen_address;
        listener.unix_path = entry.unix_path;
        listener.quic_app = entry.quic_app.has_value();
        listener.masque = entry.masque.has_value();
        listener.tun = entry.tun.has_value();
        if (entry.quic_app) {
            listener.host = entry.quic_app->listen_host;
            listener.plugin_label = entry.quic_app->display_name();
        }
        if (entry.masque) listener.host = entry.masque->listen_host;
        if (entry.http && entry.http->has_tls) {
            listener.host = entry.http->listen_host;
            listener.address = entry.http->listen_address;
        }
        if (entry.redirect_address) {
            listener.address = entry.redirect_address;
            listener.host = entry.redirect_host;
        }
        if (entry.fixed_udp) {
            listener.address = entry.fixed_udp->listen_address;
            listener.host = entry.fixed_udp->listen_host;
        }
        listener.routed_tun = entry.tun.has_value();
        if (listener.routed_tun) listener.packet_slots = 2 * entry.tun->tcp_flows;
        listener.listen = entry.listen;
        return listener;
    }

    inline auto reloadable_tcp(config::Config const& config) -> bool {
        if (std::ranges::any_of(config.endpoints, [](auto const& ep) {
                return ep.is_system() &&
                    (ep.kind == config::EndpointKind::ip_listener || ep.kind == config::EndpointKind::masque_server);
            })) return false;
        return std::ranges::none_of(config.inbounds, [](auto const& entry) {
            return !entry.unix_path.empty() || (entry.fixed_tcp && !entry.fixed_tcp->unix_path.empty()) || entry.fixed_udp || entry.quic_app || entry.masque || entry.tun ||
                entry.transparent_udp || (entry.admission && entry.admission->http_channel &&
                    entry.admission->http_channel->endpoint.version == xhttp::HttpVersion::http3) ||
                (entry.http && entry.http->http3);
        });
    }

    inline auto uses_native_udp(config::Config const& config) -> bool {
        return (!config.ordered_tcp || config.ordered_tcp->udp) &&
            std::ranges::any_of(config.inbounds, [](auto const& entry) { return entry.native_listener(); });
    }

    inline auto native_udp_shard_count(relay::SharedWorkerPool const* shared_pool = nullptr) noexcept -> std::size_t {
        return (shared_pool && shared_pool->worker_count() > 1 && platform::supports_reuse_port())
            ? static_cast<std::size_t>(shared_pool->worker_count())
            : std::size_t{1};
    }

    inline auto configure_native_udp(auto& udp, config::Config const& config, route_config::RouteFiles const& files,
        std::vector<Listener> const& listeners, std::span<DnsProtection const> protections, bool traffic_stats,
        relay::SharedWorkerPool* shared_pool = nullptr) -> std::expected<void, std::string> {
        auto parent = std::ranges::find_if(config.inbounds, [](auto const& entry) { return entry.native_listener(); });
        if (parent == config.inbounds.end()) return {};
        auto* server = listeners[parent - config.inbounds.begin()].server.get();
        std::vector<relay::Server*> traffic;
        if ((!config.ordered_tcp || config.ordered_tcp->udp) &&
            (traffic_stats || std::any_of(parent, config.inbounds.end(), [](auto const& entry) {
                return entry.native_listener() && !entry.user_limits.empty();
            }))) {
            traffic.reserve(listeners.size());
            for (std::size_t index = 0; index < listeners.size(); ++index)
                traffic.push_back(config.inbounds[index].native_listener() ? listeners[index].server.get() : nullptr);
        }
        return udp.configure(config, files.ordered, server, traffic, protections, shared_pool);
    }

    inline auto same_tcp_binding(Listener const& first, Listener const& second) noexcept -> bool {
        if (first.port != second.port || first.ipv6 != second.ipv6 || first.listen != second.listen) return false;
        std::array<std::uint8_t, 16> loopback{};
        if (first.ipv6) loopback.back() = 1;
        else { loopback.front() = 127; loopback[3] = 1; }
        return first.address.value_or(loopback) == second.address.value_or(loopback);
    }

    struct TcpGeneration {
        std::unique_ptr<relay::SharedDnsGeneration> dns; std::vector<Listener> listeners;
        std::shared_ptr<relay::RouteSnapshots> routes; std::unique_ptr<DnsMessageRuntime> messages;
        TcpGeneration() = default; TcpGeneration(TcpGeneration&&) noexcept = default;
        auto operator=(TcpGeneration&&) noexcept -> TcpGeneration& = default;
        ~TcpGeneration() { for (auto& l : listeners) if (l.server) l.server->set_detour_target(nullptr); }
    };

    struct RetiredTcpGeneration {
        std::unique_ptr<relay::SharedDnsGeneration> dns; std::vector<Listener> listeners;
        std::unique_ptr<DnsMessageRuntime> messages;
        functional::move_only_function<bool(bool, std::unique_ptr<relay::SharedDnsGeneration>&, std::vector<Listener>&)> manage_udp;
        std::uint64_t vpn_dns_generation = 0;
        std::size_t bucket_cap = std::numeric_limits<std::size_t>::max();
        bool armed = false;
        std::chrono::steady_clock::time_point deadline;
        ~RetiredTcpGeneration() {
            for (auto& l : listeners) if (l.server) l.server->set_detour_target(nullptr);
            if (armed) {
                if (manage_udp) { try { (void)manage_udp(true, dns, listeners); } catch (...) {} }
                if (vpn_dns_generation != 0) cli::retire_vpn_dns_generation(vpn_dns_generation);
            }
        }

        auto poll(bool shared_driven = false) -> bool {
            if (std::chrono::steady_clock::now() >= deadline) return true;
            bool complete = true;
            for (auto& listener : listeners) {
                if (!shared_driven && !listener.server->drained()) listener.server->poll(std::chrono::milliseconds(0));
                complete &= listener.server->drained();
            }
            if (messages) complete &= messages->drained();
            if (manage_udp) complete &= manage_udp(false, dns, listeners);
            return complete;
        }
    };

    inline auto prepare_inbound_tls(relay::Server& server, std::string_view cert_file, std::string_view key_file,
        std::string_view provider, std::vector<std::string> const& alpn, std::string_view ech_key_file,
        bool cert_hot_reload, std::shared_ptr<void> const& acme_credential,
        cli::CertReloaderHub* cert_reloaders, logging::Runtime const* logs) -> std::expected<void, std::string> {
        relay::InboundTlsRuntime rt{};
        rt.alpn = alpn;
        rt.ech_key_file.assign(ech_key_file);
        if (!provider.empty()) {
            auto resolved = cli::resolve_certificate_provider(provider, acme_credential);
            if (!resolved)
                return std::unexpected("TLS certificate-provider '" + std::string(provider) + "' is unavailable");
            rt.atomic_credential = std::move(resolved);
        } else if (cert_hot_reload) {
            if (!cert_reloaders) return std::unexpected("TLS cert-hot-reload runtime unavailable");
            auto watched = cert_reloaders->watch(std::string(cert_file), std::string(key_file), logs);
            if (!watched) return std::unexpected("TLS cert-hot-reload: " + watched.error());
            rt.atomic_credential = std::move(*watched);
        }
        server.set_inbound_tls_runtime(std::move(rt));
        return {};
    }

    [[gnu::cold, clang::minsize]] auto configure_listener(relay::Server& server, config::Config const& config, config::InboundConfig const& entry,
        std::vector<DnsProtection> const& dns_transports, route_config::RouteFiles const& route_files,
        relay::plugin::Resources& listener_resources,
        functional::function_ref<void(std::unique_ptr<relay::ListenerKeys>)> stage_keys,
        relay::PrincipalRegistry& principals, std::shared_ptr<void> const& acme_credential = {},
        cli::CertReloaderHub* cert_reloaders = nullptr, logging::Runtime const* logs = nullptr,
        relay::SharedOutboundsHandle shared_outbounds = {}, std::uint64_t config_generation = 0) -> std::expected<void, std::string> {
        if (!entry.user_limits.empty()) {
            constexpr auto unlimited = std::numeric_limits<std::size_t>::max();
            std::vector<relay::PrincipalLimits> limits;
            limits.reserve(entry.user_limits.size());
            for (auto const& user : entry.user_limits) {
                auto rate = user.bytes_per_second.value_or(0);
                auto burst = user.burst_bytes.value_or(rate ? std::clamp(rate, 16384u, 16u * 1024 * 1024) : 0u);
                limits.push_back({user.name, user.connections.value_or(unlimited), user.streams.value_or(unlimited),
                    {user.byte_quota, rate, burst}});
            }
            if (!server.set_principal_policy(principals.prepare(entry.name, limits)))
                return std::unexpected("cannot set principal policy");
        }
        if (entry.listen.configured())
            if (auto ok = server.set_listen_options(entry.listen); !ok)
                return std::unexpected("listen options: " + ok.error());
        if (config.sessions_per_listener && !server.set_session_limit(*config.sessions_per_listener))
            return std::unexpected("cannot set session limit");
        if (entry.plugin && !entry.keyed && !listener_resources)
            listener_resources = std::make_shared<relay::plugin::ListenerResources>();
        if (entry.plugin && !entry.admission && !entry.keyed) {
            using Traffic = relay::TrafficProtocol;
            auto [tcp, udp] = entry.plugin->library == "builtin:snell"
                ? std::pair{Traffic::snell, Traffic::snell_udp} : std::pair{Traffic::plugin, Traffic::plugin_udp};
            if (auto ok = server.set_plugin(*entry.plugin, listener_resources.get(), tcp, udp); !ok)
                return std::unexpected(entry.name + " inbound: " + ok.error());
        }
        if (entry.fixed_tcp && !(entry.fixed_tcp->unix_path.empty() ?
            server.set_fixed_tcp_target(entry.fixed_tcp->host, entry.fixed_tcp->port) :
            server.set_fixed_unix_target(entry.fixed_tcp->unix_path))) {
            return std::unexpected("invalid fixed-tcp target");
        }
        if (entry.fixed_udp && !server.set_fixed_udp_target(entry.fixed_udp->target_host, entry.fixed_udp->target_port, entry.fixed_udp->idle_timeout_ms)) {
            return std::unexpected("invalid fixed-udp target");
        }
        if (auto outbounds = cli::configure_outbounds(server, config, dns_transports, std::move(shared_outbounds), config_generation); !outbounds) return outbounds;
        if (entry.transparent_udp && !server.enable_transparent_udp()) {
            return std::unexpected("TPROXY UDP is unavailable in this build");
        }
        if (entry.keyed) {
            if (!entry.plugin) return std::unexpected(entry.name + " missing listener descriptor");
            using Traffic = relay::TrafficProtocol;
            auto bundled = entry.plugin->library == "builtin:shadowsocks";
            auto prepared = server.prepare_keyed_inbound(*entry.plugin, *entry.keyed,
                bundled ? Traffic::shadowsocks : Traffic::plugin,
                bundled ? Traffic::shadowsocks_uot : Traffic::plugin_udp);
            if (!prepared) return std::unexpected(entry.name + " inbound: " + prepared.error());
            if (entry.native_listener() && (!config.ordered_tcp || config.ordered_tcp->udp))
                stage_keys(std::move(*prepared));
        }
        if (auto const& ip = entry.udp_advertise_ip) {
            if (ip->size == 16) server.set_udp_advertise({corosio::ipv6_address(ip->bytes), 1});
            else {
                corosio::ipv4_address::bytes_type ipv4{};
                std::ranges::copy(ip->view(), ipv4.begin());
                server.set_udp_advertise({corosio::ipv4_address(ipv4), 1});
            }
        }
        if (entry.password_auth) {
            auto password = ::rulefile::read_password_file(entry.password_auth->password_file);
            if (!password) { return std::unexpected("authentication: " + password.error()); }
            auto wipe = utility::scope_exit([&]() noexcept { utility::secure_zero(std::span{*password}); });
            auto result = server.set_socks5_credentials(entry.password_auth->username, *password);
            if (!result) { return std::unexpected("authentication: " + result.error()); }
        }
        if (entry.http && entry.http->has_tls) {
            if (auto tls_ok = prepare_inbound_tls(server, entry.http->certificate_file, entry.http->private_key_file,
                    entry.http->certificate_provider, entry.http->alpn, entry.http->ech_key_file,
                    entry.http->cert_hot_reload, acme_credential, cert_reloaders, logs); !tls_ok)
                return std::unexpected("HTTP TLS inbound: " + tls_ok.error());
            auto prepared = server.prepare_http_modern_inbound(*entry.http);
            if (!prepared) { return std::unexpected(entry.name + " HTTP inbound: " + prepared.error()); }
        }
        if (entry.admission) {
            if (!entry.plugin) return std::unexpected(entry.name + " missing stream plugin");
            auto const& library = entry.plugin->library;
            auto const& cfg = *entry.admission;
            if (cfg.http_channel && config.workers != 1)
                return std::unexpected("HTTP channel listener requires one worker");
            if (auto tls_ok = prepare_inbound_tls(server, cfg.certificate_file, cfg.private_key_file,
                    cfg.certificate_provider, cfg.alpn, cfg.ech_key_file,
                    cfg.cert_hot_reload, acme_credential, cert_reloaders, logs); !tls_ok)
                return std::unexpected(entry.name + ": " + tls_ok.error());
            // Traffic labels are presentation metadata. The module and role
            // determine the factory for bundled and explicit declarations.
            using Traffic = relay::TrafficProtocol;
            auto labels = library == "builtin:anytls" ? std::pair{Traffic::anytls, Traffic::anytls_uot}
                        : library == "builtin:trojan" ? std::pair{Traffic::trojan, Traffic::trojan_udp}
                        : library == "builtin:vless" ? std::pair{cfg.grpc ? Traffic::grpc_vless : Traffic::vless, Traffic::xudp}
                                                : std::pair{Traffic::plugin, Traffic::plugin_udp};
            auto prepared = server.prepare_admission(*entry.plugin, cfg,
                                                      labels.first, labels.second, listener_resources.get());
            if (!prepared) return std::unexpected(entry.name + ": " + prepared.error());
        }
        auto result = server.set_indexed_routes({}, config.default_outbound, entry.name);
        if (!result) { return std::unexpected("invalid routing: " + result.error()); }
        if (config.ordered_tcp) {
            auto const& program = *config.ordered_tcp;
            auto configured = server.set_ordered_tcp(route_files.ordered, config.default_outbound, program.sniff_timeout_ms,
                program.skip_unknown, program.udp, program.sniff_max_packets, program.sniff_max_bytes,
                program.sniff_max_flows, program.sniff_skip_ports);
            if (!configured) { return std::unexpected("invalid routing rules: " + configured.error()); }
        }
        return {};
    }

    inline auto wire_listener_detours(config::Config const& cfg, std::vector<Listener>& listeners) noexcept -> void {
        for (std::size_t i = 0; i < cfg.inbounds.size() && i < listeners.size(); ++i) {
            if (cfg.inbounds[i].detour_index && *cfg.inbounds[i].detour_index < listeners.size())
                listeners[i].server->set_detour_target(listeners[*cfg.inbounds[i].detour_index].server.get());
        }
    }

    inline auto clear_listener_detours(std::vector<Listener>& listeners) noexcept -> void {
        for (auto& l : listeners) if (l.server) l.server->set_detour_target(nullptr);
    }

    inline auto retain_udp_owners(auto& udp, std::unique_ptr<relay::SharedDnsGeneration>& dns,
        std::vector<Listener>& listeners) noexcept -> void {
        udp.retain_dns_owner(std::move(dns));
        clear_listener_detours(listeners);
        for (auto& listener : listeners) if (listener.server) udp.retain_server_owner(std::move(listener.server));
    }

    template<class UdpRuntime>
    inline auto release_retained_udp_contexts(std::unique_ptr<corosio::io_context>& shared_io,
        std::unique_ptr<relay::SharedWorkerPool>& shared_pool) noexcept -> void {
        if (shared_io && UdpRuntime::has_retained_shared_context(shared_io.get())) (void)shared_io.release();
        if (!shared_pool) return;
        for (unsigned i = 0; i < shared_pool->worker_count(); ++i)
            if (UdpRuntime::has_retained_shared_context(&shared_pool->context(i))) { (void)shared_pool.release(); break; }
    }

    inline auto init_run_listeners(config::Config const& cfg, unsigned workers, std::vector<Listener>& listeners,
        std::unique_ptr<corosio::io_context>& shared_io,
        std::unique_ptr<relay::SharedWorkerPool>* shared_pool = nullptr) -> std::expected<void, std::string> {
        auto is_ord = [](config::InboundConfig const& e) { return !e.quic_app && !e.masque && !e.tun; };
        bool const has_ord = std::ranges::any_of(cfg.inbounds, is_ord);
        if (workers == 1 && has_ord) {
            auto sio = relay::make_shared_io_context();
            if (!sio) return std::unexpected(sio.error().message());
            shared_io = std::move(*sio);
        } else if (workers > 1 && shared_pool && has_ord) {
            auto sp = relay::SharedWorkerPool::create(workers);
            if (!sp) return std::unexpected(sp.error().message());
            *shared_pool = std::move(*sp);
        }
        listeners.clear();
        listeners.reserve(cfg.inbounds.size());
        for (auto const& entry : cfg.inbounds) {
            auto next = (workers == 1 && shared_io && is_ord(entry))
                ? relay::Server::create_shared(*shared_io)
                : relay::Server::create();
            if (!next) return std::unexpected(next.error().message());
            if (workers > 1 && shared_pool && *shared_pool && is_ord(entry))
                (*next)->set_shared_worker_pool(shared_pool->get());
            listeners.push_back(make_listener(std::move(*next), entry));
        }
        wire_listener_detours(cfg, listeners);
        return {};
    }
}
