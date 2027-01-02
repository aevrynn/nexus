// Endpoint runtime health snapshot & component status helpers for HTTP control API.
export module cli.proxy_http_endpoints;
import std;
import cli.endpoint_system_tun;
import cli.proxy_control_operations;
import cli.ip_listener;
import cli.mesh_outbound;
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
        struct Listener {
            bool healthy;
            std::uint16_t port;
            std::string device;
        };
        struct Tunnel {
            bool healthy;
            std::string device;
        };
        std::vector<Listener> http3_listeners;
        std::vector<Tunnel> http3_tunnels;
        bool quic_runtime_healthy = true;
        bool tun_runtime_healthy = true;
        cli::IpListenerRuntime const* ip_listeners = nullptr;
        cli::EndpointSystemTunRuntime const* system_endpoints = nullptr;
        relay::SharedOutboundsHandle outbounds;

    };

    template<class QuicRuntime, class Tun>
    inline auto capture_endpoint_runtime_health(QuicRuntime const& quic_app, Tun const& tun,
        cli::IpListenerRuntime const* ip_listeners = nullptr,
        cli::EndpointSystemTunRuntime const* system_endpoints = nullptr,
        relay::SharedOutboundsHandle outbounds = {}) -> EndpointRuntimeHealth {
        EndpointRuntimeHealth h{.quic_runtime_healthy = quic_app.healthy(), .tun_runtime_healthy = tun.healthy(),
                                .ip_listeners = ip_listeners, .system_endpoints = system_endpoints, .outbounds = std::move(outbounds)};
        auto const listeners = quic_app.endpoint_count();
        h.http3_listeners.reserve(listeners);
        for (std::size_t i = 0; i < listeners; ++i)
            h.http3_listeners.push_back({quic_app.endpoint_healthy(i), quic_app.endpoint_bound_port(i),
                                         quic_app.endpoint_device_name(i)});
        auto const tunnels = tun.endpoint_count();
        h.http3_tunnels.reserve(tunnels);
        for (std::size_t i = 0; i < tunnels; ++i)
            h.http3_tunnels.push_back({tun.endpoint_healthy(i), tun.endpoint_device_name(i)});
        return h;
    }

    auto build_endpoints_snapshot(
        config::Config const& cfg,
        EndpointRuntimeHealth const& rt_health = {}) -> std::vector<control_api::EndpointStatusMetric>;
}

module :private;

namespace cli::run_detail {
    auto build_endpoints_snapshot(
        config::Config const& cfg,
        EndpointRuntimeHealth const& rt_health) -> std::vector<control_api::EndpointStatusMetric> {
        std::vector<control_api::EndpointStatusMetric> out;
        out.reserve(cfg.endpoints.size());
        std::size_t listener_idx = 0, http3_listener_idx = 0, http3_tunnel_idx = 0;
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
            item.role = ep.is_listener() ? "server" : "client";
            item.system = ep.is_system(); item.interface_name = ep.l3().interface_name; item.state = "running";
            switch (ep.kind()) {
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
            case config::EndpointKind::datagram_ip: {
                auto const& w = std::get<config::WireGuardEndpoint>(ep.config);
                item.addresses = w.addresses;
                item.peers = static_cast<std::uint32_t>(w.peers.empty() ? 1u : w.peers.size());
                apply_system_status(item, ep.name);
                break;
            }
            case config::EndpointKind::mesh: {
                auto const& t = std::get<config::MeshEndpoint>(ep.config);
                item.detail = t.exit_parent.empty() ? (t.hostname.empty() ? t.control_url : t.hostname)
                    : std::format("{} exit={}", t.exit_parent, t.exit_node);
                auto mesh = cli::mesh_outbound::endpoint_status(t.exit_parent.empty() ? ep.name : t.exit_parent,
                    item.detail.empty() ? &item.detail : nullptr);
                if (!mesh.registered) item.state = "stopped";
                else if (mesh.suspended) item.state = "suspended";
                else if (mesh.needs_login) item.state = "needs_login";
                else item.state = mesh.control_connected ? "running" : "disconnected";
                item.needs_login = mesh.needs_login;
                item.auth_url = std::move(mesh.auth_url);
                item.paths = mesh.paths;
                if (item.detail.empty()) item.detail = ep.name;
                if (mesh.home_derp) item.detail += std::format(" derp={}", mesh.home_derp);
                apply_system_status(item, ep.name);
                break;
            }
            case config::EndpointKind::tls_ip: {
                auto const& c = std::get<config::TlsIpEndpoint>(ep.config);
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
            case config::EndpointKind::http3_client: {
                auto const& m = std::get<config::Http3ClientEndpoint>(ep.config);
                item.addresses = m.local_addresses;
                if (item.system) {
                    auto const* status = http3_tunnel_idx < rt_health.http3_tunnels.size()
                        ? &rt_health.http3_tunnels[http3_tunnel_idx] : nullptr;
                    if (!(status ? status->healthy : rt_health.tun_runtime_healthy)) item.state = "degraded";
                    if (status && !status->device.empty()) item.interface_name = status->device;
                    ++http3_tunnel_idx;
                }
                if (!m.host.empty()) item.detail = std::format("{}:{}", m.host, m.port);
                break;
            }
            case config::EndpointKind::http3_server: {
                auto const& s = std::get<config::Http3ServerEndpoint>(ep.config);
                item.addresses = s.addresses;
                auto const* status = http3_listener_idx < rt_health.http3_listeners.size()
                    ? &rt_health.http3_listeners[http3_listener_idx] : nullptr;
                if (!(status ? status->healthy : rt_health.quic_runtime_healthy)) item.state = "degraded";
                if (item.system && status && !status->device.empty()) item.interface_name = status->device;
                auto const port = status && status->port ? status->port : s.listen_port;
                item.detail = std::format("port={}", port);
                ++http3_listener_idx;
                break;
            }
            }
            out.push_back(std::move(item));
        }
        return out;
    }

}
