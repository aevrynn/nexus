// Slint C++ UI global & inbound synchronization helpers included by desktop/src/main.cpp.
#pragma once
#include "ui_prefs_binding.hpp"

namespace desktop_ui_helpers {
    template <class Fn>
    inline auto on_ui_thread(slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui, Fn&& fn) -> void {
        slint::invoke_from_event_loop([weak_ui = std::move(weak_ui), fn = std::forward<Fn>(fn)]() mutable {
            if (auto strong = weak_ui.lock()) fn(*strong);
        });
    }

    inline auto is_en_ui(nexus_ui::AppWindow const& ui) -> bool {
        return ui.global<nexus_ui::I18n>().get_is_en();
    }

    inline auto read_inbounds_from_ui(nexus_ui::AppWindow const& ui) -> desktop::CoexistingInbounds {
        desktop::CoexistingInbounds inb;
        inb.mixed.enabled = ui.get_mixed_proxy_enabled();
        inb.mixed.host = std::string(ui.get_mixed_proxy_host());
        inb.mixed.port = desktop::parse_port_u16(std::string_view(ui.get_mixed_proxy_port())).value_or(0);
        inb.socks5.enabled = ui.get_socks_proxy_enabled();
        inb.socks5.host = std::string(ui.get_socks_proxy_host());
        inb.socks5.port = desktop::parse_port_u16(std::string_view(ui.get_socks_proxy_port())).value_or(0);
        inb.http.enabled = ui.get_http_proxy_enabled();
        inb.http.host = std::string(ui.get_http_proxy_host());
        inb.http.port = desktop::parse_port_u16(std::string_view(ui.get_http_proxy_port())).value_or(0);
        return inb;
    }

    inline auto recover_window_position(auto& win) -> void {
        if constexpr (requires { win.win32_hwnd(); }) {
            desktop::recover_win32_window_position(win.win32_hwnd());
        }
    }

    inline auto show_main_window(nexus_ui::AppWindow& ui) -> void {
        auto& win = ui.window();
        win.show();
        if (win.is_minimized()) win.set_minimized(false);
        recover_window_position(win);
        win.request_redraw();
    }

    inline auto setup_native_window_blur(
        nexus_ui::AppWindow& ui,
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        std::shared_ptr<desktop::WindowBlurController> blur) -> void {
        auto attempted = std::make_shared<bool>(false);
        auto try_attach = [blur, attempted](auto& win_ui) mutable {
            if (blur->active() || *attempted) return;
            auto const& win = win_ui.window();
            if constexpr (requires { win.win32_hwnd(); }) {
                void* hwnd = win.win32_hwnd();
                if (!hwnd) return;
                *attempted = true;
                (void)blur->attach_win32(hwnd);
            } else if constexpr (requires { win.wayland_display(); win.wayland_surface(); }) {
                void* dpy = win.wayland_display();
                void* surf = win.wayland_surface();
                if (!dpy || !surf) return;
                *attempted = true;
                (void)blur->attach_wayland(dpy, surf);
            } else {
                *attempted = true;
            }
        };
        (void)ui.window().set_rendering_notifier([weak_ui, try_attach = std::move(try_attach), blur, attempted](
            slint::RenderingState state, slint::GraphicsAPI) mutable {
            if (state == slint::RenderingState::RenderingSetup) {
                *attempted = false;
                if (auto strong = weak_ui.lock()) try_attach(**strong);
            } else if (state == slint::RenderingState::BeforeRendering) {
                auto strong = weak_ui.lock();
                if (!strong) return;
                if (!blur->active() && !*attempted) try_attach(**strong);
                if (!blur->active()) return;
                auto phys = (**strong).window().size();
                auto sz = desktop::compute_logical_blur_size(phys.width, phys.height, (**strong).window().scale_factor());
                auto const& theme = (**strong).global<nexus_ui::Theme>();
                bool const blur_on = theme.get_blur_enabled();
                float const win_op = std::clamp(theme.get_window_opacity(), 0.40f, 1.0f);
                float const eff_op = (blur_on && win_op > 0.96f) ? 0.88f : win_op;
                blur->sync(desktop::should_enable_native_blur(blur_on, eff_op), sz.width, sz.height, theme.get_dark());
            } else if (state == slint::RenderingState::RenderingTeardown) {
                *attempted = false;
                blur->detach();
            }
        });
    }

    inline auto is_failed_node_state(std::string_view st) -> bool {
        return st == "timeout" || st == "unreachable" || st == "error" || st == "failed" || st == "unhealthy" || st == "down";
    }

    inline auto compact_live_proto_badge(std::string_view proto, int version = 0) -> std::string {
        if (proto.empty()) return {};
        if (proto == "snell" && (version == 4 || version == 6)) return std::format("SNELL{}", version);
        if (proto == "hysteria2") return "HY2";
        if (proto == "shadowsocks") return "SS";
        if (proto == "shadowtls") return "STLS";
        if (proto == "wireguard") return "WG";
        if (proto == "tailscale") return "TS";
        if (proto == "openvpn-client" || proto == "openvpn-server" || proto == "openvpn") return "OVPN";
        if (proto == "openconnect") return "OC";
        if (proto == "masque-client" || proto == "masque-server") return "MASQUE";
        std::string out(proto);
        for (char& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return out;
    }

    inline auto effective_node_latency(desktop::OutboundMemberSnapshot const& m) -> int {
        if (m.latency_ms > 0) return static_cast<int>(m.latency_ms);
        return is_failed_node_state(m.state) ? 0 : -1;
    }

    inline auto sync_active_node_to_ui(
        nexus_ui::AppWindow& ui,
        std::vector<desktop::OutboundGroupSnapshot> const& groups,
        std::string_view active_tag, desktop::OutboundLabels const& labels) -> void {
        if (groups.empty()) {
            ui.set_active_node(slint::SharedString(""));
            ui.set_active_node_tag(slint::SharedString(""));
            ui.global<nexus_ui::WorkspaceState>().set_active_outbound_proto(slint::SharedString(""));
            ui.set_active_node_latency_ms(-1);
            return;
        }
        desktop::OutboundGroupSnapshot const* grp = &groups.front();
        for (auto const& g : groups) {
            if (g.tag == active_tag) { grp = &g; break; }
        }
        std::string node(grp->selected_label());
        std::string node_tag = grp->active;
        std::string protocol;
        int lat = -1;
        for (auto const& m : grp->members) {
            if (m.name == grp->active || (grp->active.empty() && m.selected)) {
                node = labels.label(m.name, m.label());
                node_tag = m.name;
                lat = effective_node_latency(m);
                protocol = compact_live_proto_badge(m.protocol, m.version);
                break;
            }
        }
        if (!grp->active_udp.empty() && grp->active_udp != grp->active) {
            node += " · UDP: ";
            node += grp->selected_udp_label();
        }
        ui.set_active_node(slint::SharedString(node));
        ui.set_active_node_tag(slint::SharedString(node_tag));
        ui.set_active_node_latency_ms(lat);
        ui.global<nexus_ui::WorkspaceState>().set_active_outbound_proto(slint::SharedString(protocol));
    }

    inline auto apply_runtime_health_to_ui(nexus_ui::AppWindow& ui, desktop::MetricsSnapshot const& m) -> void {
        if (!m.has_runtime_health) return;
        auto const& cs = ui.global<nexus_ui::ControlInspectState>();
        cs.set_restart_required(m.restart_required);
        cs.set_restart_reasons_text(slint::SharedString(format_restart_reasons(m.restart_reasons)));
        if (m.components.has_components) {
            cs.set_runtime_health_available(true);
            cs.set_listeners_healthy(m.components.listeners.healthy);
            cs.set_dns_healthy(m.components.dns.healthy);
            cs.set_dns_detail(slint::SharedString(m.components.dns.detail));
            cs.set_tun_healthy(m.components.tun.healthy);
            cs.set_tun_detail(slint::SharedString(m.components.tun.detail));
            cs.set_endpoints_healthy(m.components.endpoints.healthy);
            cs.set_endpoints_detail(slint::SharedString(m.components.endpoints.detail));
        }
    }

    inline auto apply_reload_status_to_ui(nexus_ui::AppWindow& ui, desktop::ReloadResult const& r) -> void {
        auto const& cs = ui.global<nexus_ui::ControlInspectState>();
        if (r.restart_required) {
            cs.set_restart_required(true);
            cs.set_restart_reasons_text(slint::SharedString(format_restart_reasons(r.restart_reasons)));
        } else if (r.ok) {
            cs.set_restart_required(false);
            cs.set_restart_reasons_text(slint::SharedString(""));
        }
    }

    inline auto clear_runtime_health_ui(nexus_ui::AppWindow& ui) -> void {
        auto const& cs = ui.global<nexus_ui::ControlInspectState>();
        cs.set_runtime_health_available(false);
        cs.set_restart_required(false);
        cs.set_restart_reasons_text(slint::SharedString(""));
        cs.set_listeners_healthy(true);
        cs.set_dns_healthy(true);
        cs.set_dns_detail(slint::SharedString(""));
        cs.set_tun_healthy(true);
        cs.set_tun_detail(slint::SharedString(""));
        cs.set_endpoints_healthy(true);
        cs.set_endpoints_detail(slint::SharedString(""));
    }

    inline auto refresh_speed_wave(nexus_ui::AppWindow& ui, RateTracker const& tracker) -> void {
        if (ui.get_active_tab() != 0 || !ui.window().is_visible()) return;
        auto paths = tracker.wave();
        auto const& wave = ui.global<nexus_ui::TelemetryWaveState>();
        if (!paths.has_signal && wave.get_rx_line().empty() && wave.get_tx_line().empty()) return;
        wave.set_rx_area(slint::SharedString(paths.rx_area));
        wave.set_rx_line(slint::SharedString(paths.rx_line));
        wave.set_tx_area(slint::SharedString(paths.tx_area));
        wave.set_tx_line(slint::SharedString(paths.tx_line));
    }

    inline auto apply_metrics_to_ui(
        nexus_ui::AppWindow& ui,
        desktop::MetricsSnapshot const& m,
        RateTracker& tracker) -> void {
        auto rate = tracker.record(m.upload_bytes, m.download_bytes);
        ui.set_active_sessions(static_cast<int>(m.active_sessions));
        ui.set_upload_rate(slint::SharedString(rate.up.value + " " + rate.up.unit));
        ui.set_download_rate(slint::SharedString(rate.down.value + " " + rate.down.unit));
        ui.set_upload_total(slint::SharedString(format_bytes_human(m.upload_bytes)));
        ui.set_download_total(slint::SharedString(format_bytes_human(m.download_bytes)));
        ui.set_down_speed_value(slint::SharedString(rate.down.value));
        ui.set_down_speed_unit(slint::SharedString(rate.down.unit));
        ui.set_up_speed_value(slint::SharedString(rate.up.value));
        ui.set_up_speed_unit(slint::SharedString(rate.up.unit));
        refresh_speed_wave(ui, tracker);
        apply_runtime_health_to_ui(ui, m);
    }

    inline auto clear_telemetry_ui(nexus_ui::AppWindow& ui) -> void {
        clear_runtime_health_ui(ui);
        ui.set_core_uptime(slint::SharedString(""));
        ui.set_active_sessions(0);
        ui.set_upload_rate(slint::SharedString("0.0 KB/s"));
        ui.set_download_rate(slint::SharedString("0.0 KB/s"));
        ui.set_upload_total(slint::SharedString("0 B"));
        ui.set_download_total(slint::SharedString("0 B"));
        ui.set_down_speed_value(slint::SharedString("0.0"));
        ui.set_down_speed_unit(slint::SharedString("KB/s"));
        ui.set_up_speed_value(slint::SharedString("0.0"));
        ui.set_up_speed_unit(slint::SharedString("KB/s"));
        auto const& wave = ui.global<nexus_ui::TelemetryWaveState>();
        wave.set_rx_area(slint::SharedString(""));
        wave.set_rx_line(slint::SharedString(""));
        wave.set_tx_area(slint::SharedString(""));
        wave.set_tx_line(slint::SharedString(""));
    }

    inline auto push_toast(nexus_ui::AppWindow const& ui, std::string const& msg, std::string_view tone = "info") -> void {
        if (msg.empty()) return;
        ui.global<nexus_ui::ToastState>().invoke_push(slint::SharedString(msg), slint::SharedString(tone));
    }

    inline auto push_group_snapshot_to_ui(
        nexus_ui::AppWindow& ui,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::vector<desktop::OutboundGroupSnapshot> snapshot,
        std::string active_tag,
        MemberModelPipeline& member_models,
        std::string_view member_filter = {},
        std::string_view sort_mode = "default",
        std::unordered_set<std::string> const* pinned_members = nullptr) -> void {
        cached_groups = std::move(snapshot);
        if (active_tag.empty() && !cached_groups.empty()) active_tag = cached_groups.front().tag;
        auto group_pins = extract_group_pins(active_tag, pinned_members);
        std::vector<nexus_ui::OutboundMemberItem> ui_members;
        bool active_auto = false;
        int healthy_cnt = 0, total_cnt = 0;
        std::string sel_name = active_tag, sel_mode = "selector";
        GroupLatencySpectrum spec{};
        for (auto const& g : cached_groups) {
            if (g.tag != active_tag) continue;
            active_auto = !g.manual_override;
            total_cnt = static_cast<int>(g.members.size());
            sel_name = std::string(g.label());
            sel_mode = g.mode.empty() ? "selector" : g.mode;
            spec = compute_group_latency_spectrum(g.members);
            ui_members.reserve(g.members.size());
            for (auto const& m : g.members) {
                if (m.latency_ms > 0) ++healthy_cnt;
                ui_members.push_back({
                    slint::SharedString(m.name),
                    slint::SharedString(member_models.labels.label(m.name, m.label())),
                    slint::SharedString(compact_live_proto_badge(m.protocol, m.version)),
                    slint::SharedString(m.state),
                    static_cast<int>(m.latency_ms),
                    static_cast<int>(m.ewma_ms),
                    m.breaker_open,
                    m.selected,
                    m.overridden,
                    group_pins.contains(m.name),
                });
            }
            break;
        }
        ui.set_selected_group(slint::SharedString(active_tag));
        ui.set_selected_group_name(slint::SharedString(sel_name));
        ui.set_selected_group_mode(slint::SharedString(sel_mode));
        ui.set_selected_group_canonical(active_tag == "proxy");
        ui.set_active_group_auto(active_auto);
        ui.set_active_group_healthy(healthy_cnt);
        ui.set_active_group_total(total_cnt);
        member_models.replace(ui_members, member_filter, sort_mode);
        ui.global<nexus_ui::TelemetryWaveState>().set_spectrum({
            spec.fast_ratio, spec.good_ratio, spec.mid_ratio, spec.slow_ratio, spec.timeout_ratio,
            spec.p50_ms, spec.max_ms, spec.has_data,
        });
        sync_active_node_to_ui(ui, cached_groups, active_tag, member_models.labels);
    }

    inline auto sync_tray_state(
        desktop::TrayController& tray,
        desktop::CoreSupervisor const& supervisor,
        nexus_ui::AppWindow& ui,
        std::vector<desktop::OutboundGroupSnapshot> const& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        desktop::WorkspaceDocument const& workspace_doc,
        desktop::OutboundLabels const& labels,
        std::string_view active_outbound_id,
        bool window_visible) -> void {
        tray.update_snapshot(build_tray_snapshot(
            ui, supervisor, cached_groups, pinned_members, workspace_doc, labels, active_outbound_id,
            read_inbounds_from_ui(ui), window_visible, is_en_ui(ui)));
        ui.set_tray_native_active(tray.native_backend_active());
    }

    inline auto apply_mode_snapshot(nexus_ui::AppWindow& ui, std::optional<desktop::ModeSnapshot> const& snapshot) -> void {
        if (!snapshot || snapshot->mode.empty() || !ui.get_core_running() || ui.get_core_toggling()) return;
        auto selected = ui.get_outbound_mode();
        ui.set_outbound_mode(slint::SharedString(snapshot->mode));
        // Wait for a real control response before applying the disconnected selection.
        // Later snapshots, including changes made by other clients, remain authoritative.
        if (ui.get_restore_outbound_mode()) {
            ui.set_restore_outbound_mode(false);
            if (std::string_view(selected) != snapshot->mode) ui.invoke_switch_outbound_mode(selected);
        }
    }

    inline auto poll_telemetry_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        desktop::HttpControlClient const& http_ctrl,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        MemberModelPipeline& member_models,
        RateTracker& rate_tracker,
        std::atomic<bool>& in_flight,
        bool refresh_groups_too,
        std::function<void()> on_tray_sync = {},
        std::function<void(std::uint64_t, std::uint64_t)> on_traffic_totals = {},
        std::function<void(std::vector<desktop::OutboundGroupSnapshot> const&, std::optional<desktop::ModeSnapshot> const&)> on_groups_synced = {}) -> void {
        if (in_flight.exchange(true, std::memory_order_acq_rel)) return;
        bool posted = worker.post([&, weak_ui, refresh_groups_too, endpoint = http_ctrl.endpoint_generation(),
                                   on_tray_sync = std::move(on_tray_sync),
                                   on_traffic_totals = std::move(on_traffic_totals),
                                   on_groups_synced = std::move(on_groups_synced)]() mutable {
            if (endpoint != http_ctrl.endpoint_generation()) {
                in_flight.store(false, std::memory_order_release);
                return;
            }
            std::optional<desktop::MetricsSnapshot> m;
            if (auto st = http_ctrl.status(); st.ok) m = desktop::parse_status_metrics_json(st.body);
            if (!m) {
                if (auto mr = http_ctrl.metrics(); mr.ok) m = desktop::parse_openmetrics_summary(mr.body);
            }
            std::optional<std::vector<desktop::OutboundGroupSnapshot>> grp_snap;
            std::optional<desktop::ModeSnapshot> mode_snap;
            std::optional<std::vector<desktop::EndpointStatusSnapshot>> ep_snap;
            bool const want_endpoints = refresh_groups_too ||
                (m && m->components.has_components && (!m->components.endpoints.healthy || m->components.endpoints.detail == "tailscale-needs_login"));
            if (refresh_groups_too) {
                if (auto gr = http_ctrl.groups(); gr.ok) grp_snap = desktop::parse_outbounds_json(gr.body);
                if (auto md = http_ctrl.mode(); md.ok) mode_snap = desktop::parse_mode_json(md.body);
            }
            if (want_endpoints) {
                if (auto er = http_ctrl.endpoints(); er.ok) ep_snap = desktop::parse_endpoints_json(er.body);
            }
            in_flight.store(false, std::memory_order_release);
            if (!m && !grp_snap && !ep_snap) return;
            on_ui_thread(weak_ui, [&cached_groups, &pinned_members, &member_models, &rate_tracker, &http_ctrl, endpoint,
                                   m = std::move(m), grp_snap = std::move(grp_snap), mode_snap = std::move(mode_snap),
                                   ep_snap = std::move(ep_snap),
                                   on_tray_sync = std::move(on_tray_sync),
                                   on_traffic_totals = std::move(on_traffic_totals),
                                   on_groups_synced = std::move(on_groups_synced)](auto& s) mutable {
                if (endpoint != http_ctrl.endpoint_generation() || !s->get_core_running()) return;
                bool health_changed = false;
                if (m) {
                    auto const& cs = s->template global<nexus_ui::ControlInspectState>();
                    bool prev_deg = cs.get_runtime_health_available() &&
                        (!cs.get_listeners_healthy() || !cs.get_dns_healthy() || !cs.get_tun_healthy() || !cs.get_endpoints_healthy());
                    apply_metrics_to_ui(*s, *m, rate_tracker);
                    bool next_deg = cs.get_runtime_health_available() &&
                        (!cs.get_listeners_healthy() || !cs.get_dns_healthy() || !cs.get_tun_healthy() || !cs.get_endpoints_healthy());
                    health_changed = (prev_deg != next_deg);
                    if (on_traffic_totals) on_traffic_totals(m->upload_bytes, m->download_bytes);
                }
                if (ep_snap) {
                    auto const& cs = s->template global<nexus_ui::ControlInspectState>();
                    std::string auth_url;
                    for (auto const& ep : *ep_snap) {
                        if (ep.needs_login && (ep.auth_url.starts_with("https://") || ep.auth_url.starts_with("http://"))) {
                            auth_url = ep.auth_url;
                            break;
                        }
                    }
                    cs.set_tailscale_auth_url(slint::SharedString(auth_url));
                }
                apply_mode_snapshot(*s, mode_snap);
                if (grp_snap) {
                    push_group_snapshot_to_ui(*s, cached_groups, std::move(*grp_snap), std::string(s->get_selected_group()),
                                              member_models, std::string_view(s->get_member_filter()),
                                              std::string_view(s->get_member_sort()), &pinned_members);
                    if (on_groups_synced) on_groups_synced(cached_groups, mode_snap);
                }
                if (on_tray_sync && (grp_snap || health_changed || (m && s->get_tray_show_speed()))) on_tray_sync();
            });
        });
        if (!posted) in_flight.store(false, std::memory_order_release);
    }
}
