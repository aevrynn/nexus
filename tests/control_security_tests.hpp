// Round-2 Pass B2 regression tests for L-3 (/v1/endpoints runtime health & components.endpoints aggregation).
#pragma once

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

namespace control_r2_b2_detail {
    struct MockHealthRuntime {
        bool ok = true;
        [[nodiscard]] auto healthy() const noexcept -> bool { return ok; }
    };
    struct MockMasqueHealthRuntime {
        bool ok = true;
        std::vector<bool> ep_ok;
        std::vector<std::uint16_t> ep_ports;
        [[nodiscard]] auto healthy() const noexcept -> bool { return ok; }
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t { return ep_ok.size(); }
        [[nodiscard]] auto endpoint_healthy(std::size_t i) const noexcept -> bool { return i < ep_ok.size() ? ep_ok[i] : ok; }
        [[nodiscard]] auto endpoint_bound_port(std::size_t i) const noexcept -> std::uint16_t { return i < ep_ports.size() ? ep_ports[i] : 0; }
        [[nodiscard]] auto endpoint_device_name(std::size_t) const -> std::string { return {}; }
    };
    struct MockTunHealthRuntime {
        bool ok = true;
        std::vector<bool> ep_ok;
        [[nodiscard]] auto healthy() const noexcept -> bool { return ok; }
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t { return ep_ok.size(); }
        [[nodiscard]] auto endpoint_healthy(std::size_t i) const noexcept -> bool { return i < ep_ok.size() ? ep_ok[i] : ok; }
        [[nodiscard]] auto endpoint_device_name(std::size_t) const -> std::string { return {}; }
    };

    inline auto run_control_r2_b2_tests() -> void {
        config::Config cfg{};
        config::TailscaleEndpoint ts{};
        ts.hostname = "ts-node";
        ts.l3.interface_name = "ts0";
        cfg.endpoints.push_back(config::NamedEndpoint{"ep-ts", config::EndpointKind::tailscale, ts});

        config::MasqueServerEndpoint msrv{};
        msrv.listen_port = 8443;
        msrv.addresses = {"10.99.0.1/24"};
        cfg.endpoints.push_back(config::NamedEndpoint{"ep-msrv", config::EndpointKind::masque_server, msrv});

        config::MasqueClientEndpoint msys{};
        msys.l3.system = true;
        msys.l3.interface_name = "msq0";
        msys.host = "127.0.0.1";
        msys.port = 8443;
        cfg.endpoints.push_back(config::NamedEndpoint{"ep-msys", config::EndpointKind::masque_client, msys});

        // 1) Unregistered Tailscale -> state="stopped"; healthy MASQUE server & TUN -> "running".
        cli::run_detail::EndpointRuntimeHealth health_ok{};
        health_ok.masque_server_healthy = {true};
        health_ok.masque_server_ports = {8443};
        health_ok.masque_tun_healthy = {true};
        auto rows_stopped = cli::run_detail::build_endpoints_snapshot(cfg, health_ok);
        require(rows_stopped.size() == 3);
        require(rows_stopped[0].name == "ep-ts" && rows_stopped[0].state == "stopped");
        require(rows_stopped[1].name == "ep-msrv" && rows_stopped[1].state == "running");
        require(rows_stopped[2].name == "ep-msys" && rows_stopped[2].state == "running");

        // 2) Per-endpoint MASQUE server & TUN degradation reflected in /v1/endpoints rows.
        cli::run_detail::EndpointRuntimeHealth health_bad{};
        health_bad.masque_server_healthy = {false};
        health_bad.masque_server_ports = {0};
        health_bad.masque_tun_healthy = {false};
        health_bad.masque_runtime_healthy = false;
        health_bad.tun_runtime_healthy = false;
        auto rows_bad = cli::run_detail::build_endpoints_snapshot(cfg, health_bad);
        require(rows_bad.size() == 3 && rows_bad[1].state == "degraded" && rows_bad[2].state == "degraded");

        // 3) build_runtime_components derives components.endpoints from the exact same runtime health rows.
        logging::Runtime logs;
        cli::DnsMessageRuntime dns_rt(logs);
        std::vector<cli::run_detail::Listener> listeners;
        MockHealthRuntime udp_ok{true}, hy2_ok{true}, tuic_ok{true};
        MockMasqueHealthRuntime masque_ok{true, {true}, {8443}};
        MockMasqueHealthRuntime masque_bad{true, {false}, {0}};
        MockTunHealthRuntime tun_ok{true, {true}};
        MockTunHealthRuntime tun_bad{true, {false}};

        config::Config masque_only{};
        masque_only.endpoints.push_back(cfg.endpoints[1]);
        masque_only.endpoints.push_back(cfg.endpoints[2]);
        std::optional<config::Config> opt_masque = masque_only;
        auto comp_ok = cli::run_detail::build_runtime_components(
            listeners, opt_masque, dns_rt, udp_ok, hy2_ok, masque_ok, tuic_ok, tun_ok);
        require(comp_ok.endpoints.state == "running" && comp_ok.endpoints.healthy && comp_ok.endpoints.count == 2);

        auto comp_msrv_bad = cli::run_detail::build_runtime_components(
            listeners, opt_masque, dns_rt, udp_ok, hy2_ok, masque_bad, tuic_ok, tun_ok);
        require(comp_msrv_bad.endpoints.state == "degraded" && !comp_msrv_bad.endpoints.healthy &&
               comp_msrv_bad.endpoints.detail == "masque-server-failed");

        auto comp_mtun_bad = cli::run_detail::build_runtime_components(
            listeners, opt_masque, dns_rt, udp_ok, hy2_ok, masque_ok, tuic_ok, tun_bad);
        require(comp_mtun_bad.endpoints.state == "degraded" && !comp_mtun_bad.endpoints.healthy &&
               comp_mtun_bad.endpoints.detail == "masque-tun-failed");

        std::optional<config::Config> opt_all = cfg;
        auto comp_ts_stopped = cli::run_detail::build_runtime_components(
            listeners, opt_all, dns_rt, udp_ok, hy2_ok, masque_ok, tuic_ok, tun_ok);
        require(comp_ts_stopped.endpoints.state == "degraded" && !comp_ts_stopped.endpoints.healthy &&
               comp_ts_stopped.endpoints.detail == "tailscale-stopped");
        logs.shutdown();
    }
}
