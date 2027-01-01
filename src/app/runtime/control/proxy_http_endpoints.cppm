// Endpoint runtime health snapshot & component status helpers for HTTP control API.
export module cli.proxy_http_endpoints;
import std;
import cli.endpoint_system_tun;
import cli.proxy_control_operations;
import cli.ip_listener;
import cli.tailscale_outbound;
import config;
import platform.ip_address;
import relay;
import control_api;
import control_api.types;

export namespace cli::run_detail {
    inline auto endpoint_action(std::span<std::string_view const> args, bool admin,
        ControlOperations& operations, std::string_view instance, relay::SharedOutboundsHandle table)
        -> std::expected<std::string, std::string> {
        if (!admin) return std::unexpected("permission-denied");
        if (args.size() != 6 && args.size() != 7) return std::unexpected("invalid-action");
        if (operations.pending()) return std::unexpected("reload-busy");
        if (args[3] != operations.resolve_instance(instance)) return std::unexpected("stale-instance");
        if (args[4] != std::to_string(operations.generation())) return std::unexpected("stale-generation");
        std::uint64_t revision{};
        auto text = args[5];
        if (text.empty()) return std::unexpected("invalid-revision");
        auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), revision);
        if (ec != std::errc{} || end != text.data() + text.size()) return std::unexpected("invalid-revision");
        if (table) for (auto const& monitor : table->endpoint_monitors()) {
            if (monitor.name != args[1]) continue;
            if (!monitor.command) return std::unexpected("action-unavailable");
            auto result = monitor.command(args[2], revision, args.size() == 7 ? args[6] : std::string_view{});
            if (!result) return std::unexpected(std::move(result.error()));
            operations.published();
            operations.record(ControlOperations::EventKind::endpoint_action);
            return "accepted";
        }
        return std::unexpected("unknown-endpoint");
    }

    struct EndpointRuntimeHealth {
        std::vector<bool> masque_server_healthy;
        std::vector<std::uint16_t> masque_server_ports;
        std::vector<std::string> masque_server_devices;
        std::vector<bool> masque_tun_healthy;
        std::vector<std::string> masque_tun_devices;
        bool masque_runtime_healthy = true;
        bool tun_runtime_healthy = true;
        cli::IpListenerRuntime const* ip_listeners = nullptr;
        cli::EndpointSystemTunRuntime const* system_endpoints = nullptr;
        relay::SharedOutboundsHandle outbounds;

    };

    template<class Masque, class Tun>
    inline auto capture_endpoint_runtime_health(Masque const& masque, Tun const& tun,
        cli::IpListenerRuntime const* ip_listeners = nullptr,
        cli::EndpointSystemTunRuntime const* system_endpoints = nullptr,
        relay::SharedOutboundsHandle outbounds = {}) -> EndpointRuntimeHealth {
        EndpointRuntimeHealth h{.masque_runtime_healthy = masque.healthy(), .tun_runtime_healthy = tun.healthy(),
                                .ip_listeners = ip_listeners, .system_endpoints = system_endpoints, .outbounds = std::move(outbounds)};
        for (std::size_t i = 0, n = masque.endpoint_count(); i < n; ++i) {
            h.masque_server_healthy.push_back(masque.endpoint_healthy(i));
            h.masque_server_ports.push_back(masque.endpoint_bound_port(i));
            h.masque_server_devices.push_back(masque.endpoint_device_name(i));
        }
        for (std::size_t i = 0, n = tun.endpoint_count(); i < n; ++i) {
            h.masque_tun_healthy.push_back(tun.endpoint_healthy(i));
            h.masque_tun_devices.push_back(tun.endpoint_device_name(i));
        }
        return h;
    }

    auto build_endpoints_snapshot(
        config::Config const& cfg,
        EndpointRuntimeHealth const& rt_health) -> std::vector<control_api::EndpointStatusMetric>;

    auto build_endpoints_snapshot(
        config::Config const& cfg, bool masque_ok = true, bool tun_ok = true,
        cli::IpListenerRuntime const* ip_listeners = nullptr,
        cli::EndpointSystemTunRuntime const* system_endpoints = nullptr)
        -> std::vector<control_api::EndpointStatusMetric>;
}

module :private;

namespace cli::run_detail {
    auto build_endpoints_snapshot(
        config::Config const& cfg,
        EndpointRuntimeHealth const& rt_health) -> std::vector<control_api::EndpointStatusMetric> {
        std::vector<control_api::EndpointStatusMetric> out;
        out.reserve(cfg.endpoints.size());
        std::size_t listener_idx = 0, masque_srv_idx = 0, masque_tun_idx = 0;
        auto apply_system_status = [&](control_api::EndpointStatusMetric& item, std::string_view name) {
            if (!item.system || !rt_health.system_endpoints) return;
            auto st = rt_health.system_endpoints->endpoint_status(name);
            if (!st) return;
            if (!st->interface_name.empty()) item.interface_name = st->interface_name;
            if (st->revision) {
                item.network_revision = st->revision;
                item.addresses = std::move(st->addresses);
                item.state = "running";
            }
            if (!st->healthy) {
                item.state = "degraded";
                if (!st->detail.empty())
                    item.detail = item.detail.empty() ? st->detail : (item.detail + " (" + st->detail + ")");
            }
        };
        auto monitors = rt_health.outbounds ? rt_health.outbounds->endpoint_monitors() : std::span<relay::EndpointMonitor const>{};
        for (auto const& ep : cfg.endpoints) {
            control_api::EndpointStatusMetric item{};
            item.name = ep.name; item.display_name = std::string(cfg.outbound_display_name(ep.name));
            item.type = std::string(ep.type_name());
            item.role = (ep.kind == config::EndpointKind::ip_listener || ep.kind == config::EndpointKind::masque_server)
                ? "server" : "client";
            item.system = ep.is_system(); item.interface_name = ep.l3().interface_name; item.state = "running";
            switch (ep.kind) {
            case config::EndpointKind::plugin: {
                // Registration follows configuration order. Never resolve a
                // missing instance against an older generation or another name.
                if (monitors.empty() || monitors.front().name != ep.name) {
                    item.state = "stopped";
                    apply_system_status(item, ep.name);
                    break;
                }
                auto status = monitors.front().snapshot();
                if (!status.failed)
                    for (auto action : monitors.front().actions) item.actions.emplace_back(action);
                item.pending = status.pending;
                item.exits = std::move(status.exits);
                item.selected_exit = std::move(status.selected_exit);
                monitors = monitors.subspan(1);
                item.needs_login = status.needs_login;
                item.state = status.failed ? "failed" : status.reporting_error ? "degraded" :
                    status.needs_login ? "needs_login" : status.network ? "running" : "disconnected";
                item.peers = status.peers;
                item.latency_ms = status.latency_ms;
                if (auto const& n = status.network) {
                    item.network_revision = n->revision;
                    if (n->ipv4) item.addresses.push_back(platform::format_ipv4(*n->ipv4));
                    if (n->ipv6) item.addresses.push_back(platform::format_ipv6(*n->ipv6));
                }
                apply_system_status(item, ep.name);
                break;
            }
            case config::EndpointKind::wireguard: {
                auto const& w = std::get<config::WireGuardEndpoint>(ep.config);
                item.addresses = w.addresses;
                item.peers = static_cast<std::uint32_t>(w.peers.empty() ? 1u : w.peers.size());
                apply_system_status(item, ep.name);
                break;
            }
            case config::EndpointKind::tailscale: {
                auto const& t = std::get<config::TailscaleEndpoint>(ep.config);
                auto ts = cli::tailscale_outbound::endpoint_status(t.exit_parent.empty() ? ep.name : t.exit_parent);
                item.state = !ts.registered ? "stopped" : (ts.needs_login ? "needs_login" : (ts.control_connected ? "running" : "disconnected"));
                item.needs_login = ts.needs_login;
                item.auth_url = std::move(ts.auth_url);
                auto base = t.exit_parent.empty() ? (t.hostname.empty() ? t.control_url : t.hostname)
                    : std::format("{} exit={}", t.exit_parent, t.exit_node);
                item.detail = ts.home_derp ? std::format("{} derp={}", base, ts.home_derp) : std::move(base);
                apply_system_status(item, ep.name);
                break;
            }
            case config::EndpointKind::openvpn_client: {
                auto const& c = std::get<config::OpenVpnClientEndpoint>(ep.config);
                if (!c.host.empty()) item.detail = std::format("{}:{}", c.host, c.port);
                apply_system_status(item, ep.name);
                break;
            }
            case config::EndpointKind::ip_listener: {
                auto const& s = std::get<config::IpListenerEndpoint>(ep.config);
                item.addresses = s.addresses;
                if (rt_health.ip_listeners) {
                    bool const ok = listener_idx < rt_health.ip_listeners->endpoint_count()
                        ? rt_health.ip_listeners->endpoint_healthy(listener_idx)
                        : rt_health.ip_listeners->healthy();
                    if (!ok) item.state = "degraded";
                    if (listener_idx < rt_health.ip_listeners->endpoint_count()) {
                        auto st = rt_health.ip_listeners->stats(listener_idx);
                        item.peers = static_cast<std::uint32_t>(st.active_clients);
                        if (auto dn = rt_health.ip_listeners->device_name(listener_idx); !dn.empty())
                            item.interface_name = std::move(dn);
                        auto port = rt_health.ip_listeners->bound_port(listener_idx);
                        item.detail = std::format("port={}", port ? port : s.listen_port);
                    } else item.detail = std::format("port={}", s.listen_port);
                } else item.detail = std::format("port={}", s.listen_port);
                ++listener_idx;
                break;
            }
            case config::EndpointKind::openconnect: {
                auto const& c = std::get<config::OpenConnectEndpoint>(ep.config);
                if (!c.host.empty()) item.detail = std::format("{}:{}", c.host, c.port);
                apply_system_status(item, ep.name);
                break;
            }
            case config::EndpointKind::masque_client: {
                auto const& m = std::get<config::Http3ClientEndpoint>(ep.config);
                item.addresses = m.local_addresses;
                if (item.system) {
                    bool const ok = masque_tun_idx < rt_health.masque_tun_healthy.size()
                        ? rt_health.masque_tun_healthy[masque_tun_idx]
                        : rt_health.tun_runtime_healthy;
                    if (!ok) item.state = "degraded";
                    if (masque_tun_idx < rt_health.masque_tun_devices.size() &&
                        !rt_health.masque_tun_devices[masque_tun_idx].empty())
                        item.interface_name = rt_health.masque_tun_devices[masque_tun_idx];
                    ++masque_tun_idx;
                }
                if (!m.host.empty()) item.detail = std::format("{}:{}", m.host, m.port);
                break;
            }
            case config::EndpointKind::masque_server: {
                auto const& s = std::get<config::Http3ServerEndpoint>(ep.config);
                item.addresses = s.addresses;
                bool const ok = masque_srv_idx < rt_health.masque_server_healthy.size()
                    ? rt_health.masque_server_healthy[masque_srv_idx]
                    : rt_health.masque_runtime_healthy;
                if (!ok) item.state = "degraded";
                if (item.system && masque_srv_idx < rt_health.masque_server_devices.size() &&
                    !rt_health.masque_server_devices[masque_srv_idx].empty())
                    item.interface_name = rt_health.masque_server_devices[masque_srv_idx];
                auto port = (masque_srv_idx < rt_health.masque_server_ports.size() && rt_health.masque_server_ports[masque_srv_idx])
                    ? rt_health.masque_server_ports[masque_srv_idx] : s.listen_port;
                item.detail = std::format("port={}", port);
                ++masque_srv_idx;
                break;
            }
            }
            out.push_back(std::move(item));
        }
        return out;
    }

    auto build_endpoints_snapshot(
        config::Config const& cfg, bool masque_ok, bool tun_ok,
        cli::IpListenerRuntime const* ip_listeners,
        cli::EndpointSystemTunRuntime const* system_endpoints)
        -> std::vector<control_api::EndpointStatusMetric> {
        return build_endpoints_snapshot(cfg, EndpointRuntimeHealth{
            .masque_runtime_healthy = masque_ok, .tun_runtime_healthy = tun_ok,
            .ip_listeners = ip_listeners, .system_endpoints = system_endpoints});
    }
}
