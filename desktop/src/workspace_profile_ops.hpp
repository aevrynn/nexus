// Workspace v2 Outbound/Group editor draft builders & Core-powered subscription refresh (URI/Base64/SIP008/Clash/Sing-Box).
#pragma once

namespace desktop_ui_helpers {
    inline auto default_endpoint_draft() -> nexus_ui::EndpointDraft {
        return {
            slint::SharedString("default"), slint::SharedString(""), true,
            false, slint::SharedString(""), false,
            slint::SharedString(""), slint::SharedString(""), slint::SharedString(""), slint::SharedString(""),
            false, false, slint::SharedString(""), false, slint::SharedString(""),
            slint::SharedString("udp"), slint::SharedString(""), slint::SharedString("none"),
            slint::SharedString(""), slint::SharedString(""), slint::SharedString(""), false, slint::SharedString(""),
            slint::SharedString(""), slint::SharedString(""), slint::SharedString(""), slint::SharedString(""),
            true, slint::SharedString(""),
            slint::SharedString(""), slint::SharedString("3"), slint::SharedString(""),
            slint::SharedString(""), slint::SharedString(""),
            slint::SharedString(""), slint::SharedString(""), slint::SharedString("none"), slint::SharedString(""),
            slint::SharedString(""), slint::SharedString(""),
        };
    }

    inline auto reset_editor_for_new_outbound(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.set_editor_kind(slint::SharedString("outbound"));
        std::string cur_sub = "manual";
        if (std::string_view(ws.get_proxy_rail_kind()) == "scope") {
            std::string rid(ws.get_proxy_rail_id());
            if (!rid.empty() && rid != "all" && rid != "manual" && rid != "endpoints") cur_sub = rid;
        }
        ws.set_editor_node_draft({
            slint::SharedString(""), slint::SharedString(cur_sub), slint::SharedString("vless"),
            slint::SharedString("node-" + std::to_string(ctx.doc.outbounds.size() + 1)),
            slint::SharedString("edge.example.net"), slint::SharedString("443"),
            slint::SharedString(""), slint::SharedString(""), slint::SharedString(""),
            slint::SharedString("xtls-rprx-vision"), slint::SharedString("xudp"),
            slint::SharedString(""), slint::SharedString(""),
            slint::SharedString(""), slint::SharedString(""), slint::SharedString(""),
            slint::SharedString(""), slint::SharedString(""),
            slint::SharedString("bbr"), false, slint::SharedString("2022-blake3-aes-128-gcm"),
            4, slint::SharedString("none"), slint::SharedString(""), slint::SharedString("h2"), slint::SharedString(""),
            slint::SharedString(""), slint::SharedString(""), slint::SharedString("10.0.0.2/32"),
            slint::SharedString(""), slint::SharedString("1420"),
            slint::SharedString("connect-udp"), slint::SharedString(""), slint::SharedString(""),
            true, slint::SharedString(""), slint::SharedString("chrome"), slint::SharedString("default"), slint::SharedString(""),
            true, slint::SharedString(""), slint::SharedString(""), false, false,
            false, slint::SharedString(""), slint::SharedString(""),
            slint::SharedString("tcp"), slint::SharedString("/"), slint::SharedString(""), slint::SharedString("auto"),
            slint::SharedString(""), slint::SharedString(""), false,
            false, slint::SharedString("smux-v2"), slint::SharedString("4"), false,
            default_endpoint_draft(),
        });
        ws.set_editor_revision(ws.get_editor_revision() + 1);
    }

    inline auto populate_editor_for_outbound(WorkspaceUiContext& ctx, std::string_view id_sv) -> void {
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        auto const* found = desktop::find_outbound(ctx.doc, id_sv);
        if (!found) { reset_editor_for_new_outbound(ctx); return; }

        ws.set_editor_kind(slint::SharedString("outbound"));
        auto const& n = found->node;
        std::string proto = n.protocol == "http" ? "http-connect" : (n.protocol.empty() ? "vless" : n.protocol);
        std::string tr_type = n.transport.type.empty() ? "tcp" : n.transport.type;
        std::string tr_path = tr_type == "grpc" ? n.transport.service_name : n.transport.path;
        std::string tr_host = tr_type == "grpc" ? n.transport.authority : n.transport.host;
        std::string det_name = found->detour_target.empty() ? std::string{} : desktop::resolve_display_name(ctx.doc, found->detour_target, en);
        std::string const eff_server = !n.server.empty()
            ? n.server : (!n.extra.wg_peers.empty() ? n.extra.wg_peers.front().server : std::string{});
        std::int64_t const eff_port = n.port > 0
            ? n.port : (!n.extra.wg_peers.empty() && n.extra.wg_peers.front().port > 0
                        ? static_cast<std::int64_t>(n.extra.wg_peers.front().port) : 443);
        std::string const eff_wg_pbk = !n.extra.wg_peer_public_key.empty()
            ? n.extra.wg_peer_public_key : (!n.extra.wg_peers.empty() ? n.extra.wg_peers.front().public_key : std::string{});
        std::string const eff_wg_psk = !n.extra.wg_preshared_key.empty()
            ? n.extra.wg_preshared_key : (!n.extra.wg_peers.empty() ? n.extra.wg_peers.front().preshared_key : std::string{});
        std::string const eff_wg_res = !n.extra.wg_reserved.empty()
            ? n.extra.wg_reserved : (!n.extra.wg_peers.empty() ? n.extra.wg_peers.front().reserved : std::string{});
        std::string const eff_pe = !n.packet_encoding.empty()
            ? n.packet_encoding : (proto == "vless" ? "xudp" : "none");
        bool const eff_tls_on = (proto == "http-connect" || proto == "vless") ? n.tls.enabled : true;
        ws.set_editor_node_draft({
            slint::SharedString(found->id), slint::SharedString(found->subscription_id.empty() ? "manual" : found->subscription_id),
            slint::SharedString(proto), slint::SharedString(found->name),
            slint::SharedString(eff_server), slint::SharedString(std::to_string(eff_port)),
            slint::SharedString(n.password), slint::SharedString(proto == "tuic" ? n.username : ""),
            slint::SharedString(proto == "tuic" ? "" : n.username),
            slint::SharedString(n.flow.empty() ? "none" : n.flow),
            slint::SharedString(eff_pe),
            slint::SharedString(found->detour_target), slint::SharedString(det_name),
            slint::SharedString(n.extra.hy2_ports),
            slint::SharedString(n.extra.hy2_hop_interval_ms > 0 ? std::to_string(n.extra.hy2_hop_interval_ms) : ""),
            slint::SharedString(n.extra.hy2_salamander_password),
            slint::SharedString(n.extra.hy2_up_mbps > 0 ? std::to_string(n.extra.hy2_up_mbps) : ""),
            slint::SharedString(n.extra.hy2_down_mbps > 0 ? std::to_string(n.extra.hy2_down_mbps) : ""),
            slint::SharedString(n.extra.tuic_congestion_control.empty() ? "bbr" : n.extra.tuic_congestion_control),
            n.extra.tuic_udp_over_stream,
            slint::SharedString(n.method.empty() ? "2022-blake3-aes-128-gcm" : n.method),
            n.extra.snell_version == 6 ? 6 : 4,
            slint::SharedString(n.extra.snell_obfs.empty() ? "none" : n.extra.snell_obfs),
            slint::SharedString(n.extra.snell_obfs_host),
            slint::SharedString(n.extra.naive_protocol.empty() ? "h2" : n.extra.naive_protocol),
            slint::SharedString(join_csv(n.extra.ssh_host_key_sha256)),
            slint::SharedString(eff_wg_pbk), slint::SharedString(eff_wg_psk),
            slint::SharedString(join_csv(n.extra.wg_local_addresses)), slint::SharedString(eff_wg_res),
            slint::SharedString(std::to_string(n.extra.wg_mtu > 0 ? n.extra.wg_mtu : 1420)),
            slint::SharedString(n.extra.masque_mode.empty() ? "connect-udp" : n.extra.masque_mode),
            slint::SharedString(n.extra.masque_path), slint::SharedString(join_csv(n.extra.masque_local_addresses)),
            eff_tls_on, slint::SharedString(n.tls.sni), slint::SharedString(n.tls.fingerprint.empty() ? "default" : n.tls.fingerprint),
            slint::SharedString(n.tls.key_exchange.empty() ? "default" : n.tls.key_exchange),
            slint::SharedString(join_csv(n.tls.cert_sha256)),
            !n.tls.reality_public_key.empty(), slint::SharedString(n.tls.reality_public_key), slint::SharedString(n.tls.reality_short_id),
            n.tls.fragment, n.tls.record_fragment,
            !n.tls.ech_mode.empty() || !n.tls.ech_config.empty(), slint::SharedString(n.tls.ech_config), slint::SharedString(n.tls.ech_query_server_name),
            slint::SharedString(tr_type), slint::SharedString(tr_path), slint::SharedString(tr_host),
            slint::SharedString(n.transport.xhttp_mode.empty() ? "auto" : n.transport.xhttp_mode),
            slint::SharedString(n.transport.max_early_data > 0 ? std::to_string(n.transport.max_early_data) : ""),
            slint::SharedString(n.transport.early_data_header_name), n.transport.grpc_permit_without_stream,
            n.multiplex.enabled, slint::SharedString(n.multiplex.protocol.empty() ? "smux-v2" : n.multiplex.protocol),
            slint::SharedString(n.multiplex.max_connections > 0 ? std::to_string(n.multiplex.max_connections) : "4"),
            n.multiplex.padding,
            nexus_ui::EndpointDraft{
                slint::SharedString(n.extra.snell_mode.empty() ? "default" : n.extra.snell_mode),
                slint::SharedString(n.extra.snell_userkey), n.extra.shadowtls_strict_tls13,
                n.extra.endpoint_system, slint::SharedString(n.extra.endpoint_interface_name), n.extra.endpoint_on_demand,
                slint::SharedString(n.extra.ts_control_url), slint::SharedString(n.extra.ts_auth_key),
                slint::SharedString(n.extra.ts_state_dir), slint::SharedString(n.extra.ts_hostname),
                n.extra.ts_ephemeral, n.extra.ts_accept_routes, slint::SharedString(n.extra.ts_exit_node),
                n.extra.ts_exit_node_allow_lan, slint::SharedString(join_csv(n.extra.ts_advertise_routes)),
                slint::SharedString(n.extra.ovpn_transport.empty() ? "udp" : n.extra.ovpn_transport),
                slint::SharedString(n.extra.ovpn_cipher),
                slint::SharedString(n.extra.ovpn_tls_auth_mode.empty() ? "none" : n.extra.ovpn_tls_auth_mode),
                slint::SharedString(n.extra.ovpn_key_direction.has_value() ? std::to_string(*n.extra.ovpn_key_direction) : ""),
                slint::SharedString(n.extra.ovpn_mtu > 0 ? std::to_string(n.extra.ovpn_mtu) : ""),
                slint::SharedString(n.extra.ovpn_mss_fix > 0 ? std::to_string(n.extra.ovpn_mss_fix) : ""),
                n.extra.ovpn_route_no_pull, slint::SharedString(n.extra.ovpn_static_key_pem),
                slint::SharedString(n.extra.oc_group), slint::SharedString(n.extra.oc_cookie),
                slint::SharedString(n.extra.oc_token_mode), slint::SharedString(n.extra.oc_token_secret),
                n.extra.oc_dtls, slint::SharedString(n.extra.oc_mtu > 0 ? std::to_string(n.extra.oc_mtu) : ""),
                slint::SharedString(n.extra.masque_authority),
                slint::SharedString(std::to_string(n.extra.masque_version > 0 ? n.extra.masque_version : 3)),
                slint::SharedString(n.extra.masque_remote_public_key),
                slint::SharedString(join_csv(n.extra.masque_advertise_routes)),
                slint::SharedString(n.extra.masque_mtu > 0 ? std::to_string(n.extra.masque_mtu) : ""),
                slint::SharedString(n.encryption),
                slint::SharedString(n.tls.reality_mldsa65_verify),
                slint::SharedString(n.extra.finalmask_type.empty() ? "none" : n.extra.finalmask_type),
                slint::SharedString(n.extra.finalmask_param),
                slint::SharedString(n.extra.ssh_private_key_passphrase),
                slint::SharedString(n.extra.ssh_client_version),
            },
        });
        ws.set_editor_revision(ws.get_editor_revision() + 1);
    }

    inline auto reset_editor_for_new_group(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.set_editor_kind(slint::SharedString("group"));
        ws.set_editor_group_draft({
            slint::SharedString(""), slint::SharedString(""), slint::SharedString("selector"),
            slint::SharedString(""), slint::SharedString(""),
            slint::SharedString(""), slint::SharedString(""), slint::SharedString(""),
            slint::SharedString("https://www.gstatic.com/generate_204"), slint::SharedString("180000"),
            slint::SharedString("50"), slint::SharedString(""), false,
        });
        ws.set_editor_revision(ws.get_editor_revision() + 1);
    }

    inline auto populate_editor_for_group(WorkspaceUiContext& ctx, std::string_view id_sv) -> void {
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        auto const* g = desktop::find_group(ctx.doc, id_sv);
        if (!g) { reset_editor_for_new_group(ctx); return; }
        ws.set_editor_kind(slint::SharedString("group"));
        std::vector<std::string> names;
        for (std::size_t i = 0; i < std::min<std::size_t>(g->static_members.size(), 3); ++i) {
            names.push_back(desktop::resolve_display_name(ctx.doc, g->static_members[i], en));
        }
        std::string sum = names.empty() ? std::string{} : join_csv(names);
        if (g->static_members.size() > 3) sum += std::format(" +{}", g->static_members.size() - 3);
        std::string dyn_sub = g->filters.empty() ? std::string{} : g->filters.front().subscription_id;
        std::string inc_re = g->filters.empty() ? std::string{} : g->filters.front().include_regex;
        std::string exc_re = g->filters.empty() ? std::string{} : g->filters.front().exclude_regex;
        ws.set_editor_group_draft({
            slint::SharedString(g->id), slint::SharedString(g->name),
            slint::SharedString(g->mode.empty() ? "selector" : g->mode),
            slint::SharedString(join_csv(g->static_members)), slint::SharedString(sum),
            slint::SharedString(dyn_sub), slint::SharedString(inc_re), slint::SharedString(exc_re),
            slint::SharedString(g->probe.url.empty() ? "https://www.gstatic.com/generate_204" : g->probe.url),
            slint::SharedString(std::to_string(g->probe.interval_ms > 0 ? g->probe.interval_ms : 180000)),
            slint::SharedString(std::to_string(g->probe.tolerance_ms)),
            slint::SharedString(g->probe.expected_status), g->interrupt_exist_connections,
        });
        ws.set_editor_revision(ws.get_editor_revision() + 1);
    }

    // Core-powered subscription refresh: fetches remote payload & delegates parsing/reconciliation to
    // `nexus workspace refresh-subscription --format auto` (URI/Base64/SIP008/Clash YAML/Sing-Box JSON + full_config).
    inline auto refresh_subscription_async(WorkspaceUiContext& ctx, std::string target_sub_id) -> void {
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        if (ws.get_sub_updating()) return;
        if (!require_writable_db(ctx)) return;

        std::vector<desktop::SubscriptionItem> targets;
        for (auto const& s : ctx.doc.subscriptions) {
            if (!s.enabled || s.url.empty()) continue;
            if (target_sub_id.empty() || s.id == target_sub_id) targets.push_back(s);
        }
        if (targets.empty()) {
            push_toast(ctx.ui, tr(en, "无订阅链接", "No subscription URLs"), "warn");
            return;
        }
        ws.set_sub_updating(true);
        ctx.ui.set_diagnostic_ok(true);
        ctx.ui.set_diagnostic_message(slint::SharedString(tr(en, "正在更新订阅…", "Updating subscriptions…")));
        auto doc_snap = ctx.doc;
        auto const data_dir = ctx.paths.data_dir;
        auto const bin_path = ctx.supervisor.binary_path();

        bool posted = ctx.worker.post([&ctx, doc_snap = std::move(doc_snap), targets = std::move(targets), data_dir, bin_path, en]() mutable {
            desktop::WorkspaceDocument working = std::move(doc_snap);
            std::size_t ok_subs = 0;
            std::int64_t total_nodes = 0;
            std::string last_err;
            auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();

            for (auto const& sub : targets) {
                std::vector<std::pair<std::string, std::string>> hdrs = sub.request_headers;
                if (!sub.user_agent.empty()) hdrs.emplace_back("User-Agent", sub.user_agent);
                auto resp = desktop::webdav_request("GET", sub.url, {}, {}, hdrs, {});
                if (!resp.transport_ok || resp.status_code < 200 || resp.status_code >= 300) {
                    last_err = (sub.name.empty() ? sub.id : sub.name) + ": " +
                        (resp.error.empty() ? std::format("HTTP {}", resp.status_code) : resp.error);
                    continue;
                }
                auto ws_tmp = make_temp_compose_workspace(data_dir, working);
                ScopedTempFile payload_tmp{};
                (void)payload_tmp.create_private_exclusive(next_temp_runtime_path(data_dir, "sub-payload", ".txt"), resp.body);

                desktop::WorkspaceRefreshResult r{};
                if (ws_tmp.ok && payload_tmp.ok) {
                    r = desktop::refresh_subscription_via_core(
                        bin_path, ws_tmp.path, sub.id, payload_tmp.path, "auto", now_ms, {});
                } else {
                    r.errors.push_back(tr(en, "临时文件失败", "Temp file error"));
                }
                ws_tmp.wipe_and_remove();
                payload_tmp.wipe_and_remove();

                if (!r.ok || r.workspace_json.empty()) {
                    last_err = (sub.name.empty() ? sub.id : sub.name) + ": " +
                        (r.errors.empty() ? tr(en, "解析失败", "Parse failed") : r.errors.front());
                    continue;
                }
                auto parsed = desktop::workspace_from_json(r.workspace_json);
                if (!parsed) {
                    last_err = parsed.error();
                    continue;
                }
                working = std::move(*parsed);
                ++ok_subs;
                total_nodes += r.matched_nodes + r.added_nodes;
            }

            on_ui_thread(ctx.weak_ui, [&ctx, working = std::move(working), ok_subs, total_nodes, last_err = std::move(last_err), en](auto& s) mutable {
                s->template global<nexus_ui::WorkspaceState>().set_sub_updating(false);
                if (ok_subs > 0) {
                    desktop::ensure_workspace_v2_invariants(working);
                    ++working.revision;
                    if (!commit_workspace_mutation(ctx, std::move(working))) return;
                    sync_workspace_to_ui(ctx);
                    if (ctx.sync_tray) ctx.sync_tray();
                    auto msg = std::format("{} ({}/{})", tr(en, "订阅已更新", "Updated"), ok_subs, total_nodes);
                    s->set_diagnostic_ok(true);
                    s->set_diagnostic_message(slint::SharedString(msg));
                    push_toast(*s, msg, "success");
                    recompose_active_workspace(ctx);
                } else {
                    auto err = last_err.empty() ? tr(en, "更新失败", "Update failed") : last_err;
                    s->set_diagnostic_ok(false);
                    s->set_diagnostic_message(slint::SharedString(err));
                    push_toast(*s, err, "error");
                }
            });
        });
        if (!posted) ws.set_sub_updating(false);
    }
}
