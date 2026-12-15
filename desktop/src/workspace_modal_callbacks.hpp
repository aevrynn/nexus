// Structured Workspace v2 outbound node, route rule, and DNS rule modal form callbacks.
#pragma once

namespace desktop_ui_helpers {
    inline auto make_unique_scheme_id(
        std::vector<desktop::RoutingScheme> const& schemes,
        std::string_view name) -> std::string {
        std::string const base = "rs-" + desktop::sanitize_workspace_id(name);
        auto exists = [&](std::string_view cand) {
            return std::ranges::any_of(schemes, [&](auto const& s) { return s.id == cand; });
        };
        for (std::size_t n = 1;; ++n) {
            std::string cand = base + "-" + std::to_string(n);
            if (!exists(cand)) return cand;
        }
    }

    inline auto make_unique_rule_id(
        std::vector<desktop::RoutingRule> const& rules,
        std::string_view prefix = "r-") -> std::string {
        auto exists = [&](std::string_view cand) {
            return std::ranges::any_of(rules, [&](auto const& r) { return r.id == cand; });
        };
        for (std::size_t n = rules.size() + 1;; ++n) {
            std::string cand = std::string(prefix) + std::to_string(n);
            if (!exists(cand)) return cand;
        }
    }

    inline auto bind_structured_modal_callbacks(WorkspaceUiContext& ctx) -> void {
        ctx.ui.on_add_outbound_node([&ctx](nexus_ui::OutboundNodeDraft d) {
            bool const en = is_en_ui(ctx.ui);
            OutboundFormDraft form{
                .edit_id = std::string(d.edit_id), .sub_id = std::string(d.sub_id),
                .proto = std::string(d.proto), .tag = std::string(d.tag),
                .host = std::string(d.host), .port = std::string(d.port),
                .secret = std::string(d.secret), .uuid_str = std::string(d.uuid_str),
                .username = std::string(d.username), .flow = std::string(d.flow),
                .encryption = std::string(d.ep.vless_encryption),
                .packet_encoding = std::string(d.packet_encoding),
                .detour_target = std::string(d.detour_target),
                .hy2_ports = std::string(d.hy2_ports), .hy2_hop_interval = std::string(d.hy2_hop_interval),
                .hy2_salamander = std::string(d.hy2_salamander),
                .hy2_up_mbps = std::string(d.hy2_up_mbps), .hy2_down_mbps = std::string(d.hy2_down_mbps),
                .tuic_cc = std::string(d.tuic_cc), .tuic_udp_over_stream = d.tuic_udp_over_stream,
                .ss_method = std::string(d.ss_method), .snell_ver = d.snell_ver,
                .snell_mode = std::string(d.ep.snell_mode),
                .snell_obfs = std::string(d.snell_obfs), .snell_obfs_host = std::string(d.snell_obfs_host),
                .snell_userkey = std::string(d.ep.snell_userkey),
                .shadowtls_strict_tls13 = d.ep.shadowtls_strict_tls13,
                .naive_proto = std::string(d.naive_proto), .ssh_host_sha = std::string(d.ssh_host_sha),
                .ssh_private_key_passphrase = std::string(d.ep.ssh_private_key_passphrase),
                .ssh_client_version = std::string(d.ep.ssh_client_version),
                .wg_peer_pbk = std::string(d.wg_peer_pbk), .wg_psk = std::string(d.wg_psk),
                .wg_local_cidr = std::string(d.wg_local_cidr), .wg_reserved = std::string(d.wg_reserved),
                .wg_mtu = std::string(d.wg_mtu),
                .masque_mode = std::string(d.masque_mode), .masque_path = std::string(d.masque_path),
                .masque_local_cidr = std::string(d.masque_local_cidr),
                .masque_authority = std::string(d.ep.masque_authority),
                .masque_version = std::string(d.ep.masque_version),
                .masque_remote_public_key = std::string(d.ep.masque_remote_public_key),
                .masque_advertise_routes = std::string(d.ep.masque_advertise_routes),
                .masque_mtu = std::string(d.ep.masque_mtu),
                .endpoint_system = d.ep.endpoint_system, .endpoint_on_demand = d.ep.endpoint_on_demand,
                .endpoint_interface_name = std::string(d.ep.endpoint_interface_name),
                .ts_control_url = std::string(d.ep.ts_control_url), .ts_auth_key = std::string(d.ep.ts_auth_key),
                .ts_state_dir = std::string(d.ep.ts_state_dir), .ts_hostname = std::string(d.ep.ts_hostname),
                .ts_exit_node = std::string(d.ep.ts_exit_node),
                .ts_advertise_routes = std::string(d.ep.ts_advertise_routes),
                .ts_ephemeral = d.ep.ts_ephemeral, .ts_accept_routes = d.ep.ts_accept_routes,
                .ts_exit_node_allow_lan = d.ep.ts_exit_node_allow_lan,
                .ovpn_transport = std::string(d.ep.ovpn_transport), .ovpn_cipher = std::string(d.ep.ovpn_cipher),
                .ovpn_tls_auth_mode = std::string(d.ep.ovpn_tls_auth_mode),
                .ovpn_key_direction = std::string(d.ep.ovpn_key_direction),
                .ovpn_mtu = std::string(d.ep.ovpn_mtu), .ovpn_mss_fix = std::string(d.ep.ovpn_mss_fix),
                .ovpn_static_key_pem = std::string(d.ep.ovpn_static_key_pem),
                .ovpn_route_no_pull = d.ep.ovpn_route_no_pull,
                .oc_group = std::string(d.ep.oc_group), .oc_cookie = std::string(d.ep.oc_cookie),
                .oc_token_mode = std::string(d.ep.oc_token_mode),
                .oc_token_secret = std::string(d.ep.oc_token_secret),
                .oc_mtu = std::string(d.ep.oc_mtu), .oc_dtls = d.ep.oc_dtls,
                .tls_enabled = d.tls_enabled,
                .sni = std::string(d.sni), .fingerprint = std::string(d.fingerprint),
                .key_exchange = std::string(d.key_exchange), .cert_sha256 = std::string(d.cert_sha256),
                .use_reality = d.use_reality, .reality_pbk = std::string(d.reality_pbk), .reality_sid = std::string(d.reality_sid),
                .reality_mldsa65_verify = std::string(d.ep.reality_mldsa65_verify),
                .finalmask_type = std::string(d.ep.finalmask_type), .finalmask_param = std::string(d.ep.finalmask_param),
                .client_hello_fragment = d.client_hello_fragment, .tls_fragment = d.tls_fragment,
                .ech_dns = d.ech_dns, .ech_config = std::string(d.ech_config), .ech_query_sni = std::string(d.ech_query_sni),
                .transport = std::string(d.transport), .transport_path = std::string(d.transport_path),
                .transport_host = std::string(d.transport_host), .xhttp_mode = std::string(d.xhttp_mode),
                .ws_max_early_data = std::string(d.ws_max_early_data), .ws_early_data_header = std::string(d.ws_early_data_header),
                .grpc_permit_without_stream = d.grpc_permit_without_stream,
                .mux_enabled = d.mux_enabled, .mux_proto = std::string(d.mux_proto),
                .mux_max_conns = std::string(d.mux_max_conns), .mux_padding = d.mux_padding,
            };
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            std::unordered_set<std::string> ids;
            for (auto const& ob : next_doc.outbounds) ids.insert(ob.id);
            std::string target_id;
            std::string label;
            bool updated = false;
            if (!form.edit_id.empty()) {
                for (auto& ob : next_doc.outbounds) {
                    if (ob.id == form.edit_id) {
                        auto applied = apply_outbound_form_edit(ob, form, ids, next_doc.outbounds.size(), en);
                        if (!applied) {
                            ctx.ui.set_diagnostic_ok(false);
                            ctx.ui.set_diagnostic_message(slint::SharedString(applied.error()));
                            push_toast(ctx.ui, applied.error(), "error");
                            return;
                        }
                        target_id = ob.id;
                        label = std::move(*applied);
                        updated = true;
                        break;
                    }
                }
            }
            if (!updated) {
                auto built = build_outbound_from_form(form, ids, next_doc.outbounds.size());
                if (!built) {
                    ctx.ui.set_diagnostic_ok(false);
                    ctx.ui.set_diagnostic_message(slint::SharedString(built.error()));
                    push_toast(ctx.ui, built.error(), "error");
                    return;
                }
                target_id = built->id;
                label = built->name;
                next_doc.outbounds.push_back(std::move(*built));
                if (active_proxy_selected_id(next_doc).empty()) set_canonical_proxy_selected(next_doc, target_id);
            }
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();
            ctx.ui.set_outbound_modal_open(false);
            push_toast(ctx.ui, (updated ? tr(en, "已更新: ", "Updated: ") : tr(en, "已添加: ", "Added: ")) + label, "success");
            recompose_active_workspace(ctx, target_id);
        });

        ctx.ui.on_add_route_rule([&ctx](nexus_ui::RouteRuleDraft d) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            RouteRuleFormDraft form{
                .use_rule_set = d.use_rule_set, .rule_set_name = std::string(d.rule_set_name),
                .conditions = {}, .action_kind = std::string(d.action_kind),
                .target_outbound = std::string(d.target_outbound), .tls_fragment = d.tls_fragment,
            };
            int const count = std::clamp(d.cond_count, 1, 4);
            if (count >= 1) form.conditions.push_back({std::string(d.c1_kind), std::string(d.c1_value)});
            if (count >= 2) form.conditions.push_back({std::string(d.c2_kind), std::string(d.c2_value)});
            if (count >= 3) form.conditions.push_back({std::string(d.c3_kind), std::string(d.c3_value)});
            if (count >= 4) form.conditions.push_back({std::string(d.c4_kind), std::string(d.c4_value)});

            auto next_doc = ctx.doc;
            desktop::ensure_workspace_v2_invariants(next_doc);
            desktop::RoutingScheme* act = nullptr;
            for (auto& rs : next_doc.routing_schemes) if (rs.id == next_doc.active_routing_scheme_id) { act = &rs; break; }
            if (!act && !next_doc.routing_schemes.empty()) act = &next_doc.routing_schemes.front();
            if (!act) return;

            auto built = build_routing_rule_from_draft(form, next_doc, act->rules.size());
            if (!built) {
                ctx.ui.set_diagnostic_ok(false); ctx.ui.set_diagnostic_message(slint::SharedString(built.error()));
                push_toast(ctx.ui, built.error(), "error");
                return;
            }
            built->id = make_unique_rule_id(act->rules, "r-");
            act->rules.push_back(std::move(*built));
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            ctx.ui.set_diagnostic_ok(true);
            ctx.ui.set_diagnostic_message(slint::SharedString(tr(en, "已添加规则", "Rule added")));
            recompose_active_workspace(ctx);
        });

        ctx.ui.on_add_dns_rule([&ctx](nexus_ui::DnsRuleDraft d) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            DnsRuleFormDraft form{
                .match_kind = std::string(d.match_kind), .match_value = std::string(d.match_value),
                .action_kind = std::string(d.action_kind), .target_server = std::string(d.target_server),
            };
            auto next_doc = ctx.doc;
            desktop::ensure_workspace_v2_invariants(next_doc);
            desktop::RoutingScheme* act = nullptr;
            for (auto& rs : next_doc.routing_schemes) if (rs.id == next_doc.active_routing_scheme_id) { act = &rs; break; }
            if (!act && !next_doc.routing_schemes.empty()) act = &next_doc.routing_schemes.front();
            if (!act) return;

            auto built = build_dns_rule_from_draft(form, act->rules.size());
            if (!built) {
                ctx.ui.set_diagnostic_ok(false); ctx.ui.set_diagnostic_message(slint::SharedString(built.error()));
                push_toast(ctx.ui, built.error(), "error");
                return;
            }
            built->id = make_unique_rule_id(act->rules, "dns-");
            act->rules.push_back(std::move(*built));
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            ctx.ui.set_diagnostic_ok(true);
            ctx.ui.set_diagnostic_message(slint::SharedString(tr(en, "已添加 DNS 规则", "DNS rule added")));
            recompose_active_workspace(ctx);
        });
    }
}
