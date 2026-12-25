// Virtualized searchable PickerModal orchestration (6 picker purposes; replaces 500-chip FlexboxLayout).
#pragma once

namespace desktop_ui_helpers {
    inline auto rebuild_picker_model(WorkspaceUiContext& ctx) -> void {
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        std::string const purpose(ws.get_picker_purpose());
        std::string const query = lower_ascii(std::string_view(ws.get_picker_query()));
        bool const include_builtins = (purpose == "scheme-default" || purpose == "rule-target" || purpose == "dns-detour");
        bool const include_none = (purpose == "outbound-detour" || purpose == "sub-detour");
        bool const include_groups = (purpose != "outbound-detour" && purpose != "sub-detour");
        std::string const self_id = (purpose == "outbound-detour") ? std::string(ws.get_editor_node_draft().edit_id)
            : (purpose == "group-members") ? std::string(ws.get_editor_group_draft().edit_id) : std::string{};

        std::vector<nexus_ui::PickerChoiceItem> rows;
        auto push_opt = [&](std::string const& id, std::string const& label, std::string const& sub, std::string const& badge) {
            if (!query.empty() && !lower_ascii(label + " " + sub + " " + badge).contains(query)) return;
            rows.push_back({
                slint::SharedString(id), slint::SharedString(label), slint::SharedString(sub),
                slint::SharedString(badge), ctx.picker_selected_ids.contains(id),
            });
        };

        if (include_none) {
            push_opt("", tr(en, "无前置", "None"), "", "");
        }
        if (include_builtins) {
            push_opt("direct", tr(en, "直连", "Direct"), "", tr(en, "内置", "BUILTIN"));
            if (purpose != "dns-detour") push_opt("block", tr(en, "拦截", "Block"), "", tr(en, "内置", "BUILTIN"));
        }
        if (include_groups) {
            for (auto const& g : ctx.doc.groups) {
                if (!self_id.empty() && g.id == self_id) continue;
                push_opt(g.id, g.name.empty() ? g.tag : g.name, g.mode, tr(en, "策略组", "GROUP"));
            }
        }
        for (auto const& ob : ctx.doc.outbounds) {
            if (!self_id.empty() && ob.id == self_id) continue;
            std::string ep = ob.kind != "custom_kdl" ? std::format("{}:{}", ob.node.server, ob.node.port) : "custom";
            push_opt(ob.id, std::string(ctx.member_models.labels.label(ob)), ep, desktop::outbound_protocol_badge(ob));
        }
        ensure_workspace_models_bound(ctx);
        sync_vector_model(*ctx.picker_model, rows);
    }

    inline auto apply_picker_selection(WorkspaceUiContext& ctx) -> void {
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        std::string const purpose(ws.get_picker_purpose());
        std::string first_id = ctx.picker_selected_ids.empty() ? std::string{} : *ctx.picker_selected_ids.begin();
        std::string first_name = first_id.empty() ? std::string{} : ctx.display_name(first_id, en);

        if (purpose == "outbound-detour") {
            auto d = ws.get_editor_node_draft();
            d.detour_target = slint::SharedString(first_id);
            d.detour_name = slint::SharedString(first_name);
            ws.set_editor_node_draft(d);
            ws.set_editor_revision(ws.get_editor_revision() + 1);
        } else if (purpose == "group-members") {
            std::vector<std::string> ordered;
            for (auto const& g : ctx.doc.groups) if (ctx.picker_selected_ids.contains(g.id)) ordered.push_back(g.id);
            for (auto const& ob : ctx.doc.outbounds) if (ctx.picker_selected_ids.contains(ob.id)) ordered.push_back(ob.id);
            std::vector<std::string> names;
            for (std::size_t i = 0; i < std::min<std::size_t>(ordered.size(), 3); ++i) {
                names.push_back(ctx.display_name(ordered[i], en));
            }
            std::string sum = names.empty() ? std::string{} : join_csv(names);
            if (ordered.size() > 3) sum += std::format(" +{}", ordered.size() - 3);
            auto d = ws.get_editor_group_draft();
            d.member_ids_csv = slint::SharedString(join_csv(ordered));
            d.member_summary = slint::SharedString(sum);
            ws.set_editor_group_draft(d);
            ws.set_editor_revision(ws.get_editor_revision() + 1);
        } else if (purpose == "sub-detour") {
            ws.set_sub_detour_id(slint::SharedString(first_id));
            ws.set_sub_detour_name(slint::SharedString(first_name));
        } else if (purpose == "scheme-default") {
            if (first_id.empty()) first_id = "grp_proxy";
            ws.set_routing_default_target(slint::SharedString(first_id));
            ws.set_routing_default_target_name(slint::SharedString(ctx.display_name(first_id, en)));
            ws.set_picker_open(false);
            ws.invoke_save_routing_scheme_meta();
            return;
        } else if (purpose == "rule-target") {
            if (first_id.empty()) first_id = "grp_proxy";
            ws.set_rule_target(slint::SharedString(first_id));
            ws.set_rule_target_name(slint::SharedString(ctx.display_name(first_id, en)));
        } else if (purpose == "dns-detour") {
            if (first_id.empty()) first_id = "grp_proxy";
            ws.set_dns_remote_detour(slint::SharedString(first_id));
            ws.set_dns_remote_detour_name(slint::SharedString(ctx.display_name(first_id, en)));
        }
        ws.set_picker_open(false);
    }

    inline auto bind_picker_callbacks(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();

        ws.on_open_picker([&ctx](slint::SharedString purpose_s) {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            std::string const purpose(purpose_s);
            ctx.picker_selected_ids.clear();
            bool multi = false;
            std::string title;
            if (purpose == "outbound-detour") {
                title = tr(en, "选择前置出站", "Select Detour");
                ctx.picker_selected_ids.insert(std::string(g.get_editor_node_draft().detour_target));
            } else if (purpose == "group-members") {
                multi = true;
                title = tr(en, "选择组成员", "Select Members");
                for (auto const& id : split_csv_trim(std::string_view(g.get_editor_group_draft().member_ids_csv))) {
                    ctx.picker_selected_ids.insert(id);
                }
            } else if (purpose == "sub-detour") {
                title = tr(en, "选择默认前置", "Default Detour");
                ctx.picker_selected_ids.insert(std::string(g.get_sub_detour_id()));
            } else if (purpose == "scheme-default") {
                title = tr(en, "选择默认目标", "Default Target");
                ctx.picker_selected_ids.insert(std::string(g.get_routing_default_target()));
            } else if (purpose == "rule-target") {
                title = tr(en, "选择规则目标", "Rule Target");
                ctx.picker_selected_ids.insert(std::string(g.get_rule_target()));
            } else if (purpose == "dns-detour") {
                title = tr(en, "选择 DNS 前置", "DNS Detour");
                ctx.picker_selected_ids.insert(std::string(g.get_dns_remote_detour()));
            }
            g.set_picker_purpose(purpose_s);
            g.set_picker_title(slint::SharedString(title));
            g.set_picker_multi(multi);
            g.set_picker_query(slint::SharedString(""));
            rebuild_picker_model(ctx);
            g.set_picker_open(true);
        });

        ws.on_picker_search_changed([&ctx](slint::SharedString q) {
            ctx.ui.global<nexus_ui::WorkspaceState>().set_picker_query(q);
            rebuild_picker_model(ctx);
        });

        ws.on_picker_toggle([&ctx](slint::SharedString id_s) {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            std::string const id(id_s);
            if (!g.get_picker_multi()) {
                ctx.picker_selected_ids.clear();
                ctx.picker_selected_ids.insert(id);
                apply_picker_selection(ctx);
                return;
            }
            if (!ctx.picker_selected_ids.erase(id)) ctx.picker_selected_ids.insert(id);
            rebuild_picker_model(ctx);
        });

        ws.on_picker_confirm([&ctx] { apply_picker_selection(ctx); });
        ws.on_picker_close([&ctx] { ctx.ui.global<nexus_ui::WorkspaceState>().set_picker_open(false); });
    }
}
