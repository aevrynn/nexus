module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;

namespace desktop_ui_helpers {
    auto bind_routing_callbacks(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();

        // Routing Schemes (selecting a scheme resets Mode -> Rule and triggers 1ms POST /v1/reload!)
        ws.on_select_routing_scheme([&ctx](slint::SharedString rid) {
            if (!require_writable_db(ctx)) return;
            std::string const id(rid);
            if (!desktop::find_routing_scheme(ctx.doc, id)) return;
            auto next_doc = ctx.doc;
            next_doc.active_routing_scheme_id = id;
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx, {}, /*reset_mode_rule=*/true);
        });

        ws.on_create_routing_scheme([&ctx](slint::SharedString name_s) {
            if (!require_writable_db(ctx)) return;
            std::string name(trim_ascii_ws(std::string_view(name_s)));
            if (name.empty()) return;
            auto next_doc = ctx.doc;
            auto id = make_unique_scheme_id(next_doc.routing_schemes, name);
            next_doc.routing_schemes.push_back({.id = id, .name = name, .domain_strategy = "as-is", .default_target = "grp_proxy"});
            next_doc.active_routing_scheme_id = id;
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx, {}, true);
        });

        ws.on_duplicate_routing_scheme([&ctx](slint::SharedString rid) {
            if (!require_writable_db(ctx)) return;
            auto const* src = desktop::find_routing_scheme(ctx.doc, std::string_view(rid));
            if (!src) return;
            bool const en = is_en_ui(ctx.ui);
            auto next_doc = ctx.doc;
            desktop::RoutingScheme copy = *src;
            copy.id = make_unique_scheme_id(next_doc.routing_schemes, src->name);
            copy.name = src->name + tr(en, " 副本", " Copy");
            copy.source_subscription_id.clear();
            next_doc.routing_schemes.push_back(std::move(copy));
            next_doc.active_routing_scheme_id = next_doc.routing_schemes.back().id;
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx, {}, true);
        });

        ws.on_delete_routing_scheme([&ctx](slint::SharedString rid) {
            if (!require_writable_db(ctx) || ctx.doc.routing_schemes.size() <= 1) return;
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.routing_schemes, [&](auto const& rs) { return rs.id == std::string_view(rid); });
            desktop::ensure_workspace_v2_invariants(next_doc);
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx, {}, true);
        });

        ws.on_save_routing_scheme_meta([&ctx] {
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto next_doc = ctx.doc;
            for (auto& rs : next_doc.routing_schemes) {
                if (rs.id != next_doc.active_routing_scheme_id) continue;
                rs.domain_strategy = std::string(g.get_routing_domain_strategy());
                rs.default_target = std::string(g.get_routing_default_target());
                if (rs.default_target.empty()) rs.default_target = "grp_proxy";
                ++next_doc.revision;
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                sync_workspace_to_ui(ctx);
                recompose_active_workspace(ctx);
                break;
            }
        });

        ws.on_add_routing_rule([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto tokens = split_csv_trim(std::string_view(g.get_rule_match_input()));
            auto procs = split_csv_trim(std::string_view(g.get_rule_desktop_process()));
            if (tokens.empty() && procs.empty()) {
                push_toast(ctx.ui, tr(en, "请输入匹配条件", "Match required"), "error");
                return;
            }
            auto next_doc = ctx.doc;
            for (auto& rs : next_doc.routing_schemes) {
                if (rs.id != next_doc.active_routing_scheme_id) continue;
                desktop::RoutingRule r{};
                r.id = make_unique_rule_id(rs.rules, "r-");
                r.scope = std::string(g.get_rule_scope());
                r.target = std::string(g.get_rule_target());
                if (r.target.empty()) r.target = "grp_proxy";
                for (auto const& tok : tokens) {
                    if (tok.starts_with('@') && tok.size() > 1) r.rule_sets.push_back(tok.substr(1));
                    else if (is_ip_or_cidr_rule_token(tok)) r.ips.push_back(tok);
                    else r.domains.push_back(tok);
                }
                r.desktop_process = std::move(procs);
                r.tls_fragment = g.get_rule_tls_fragment();
                rs.rules.push_back(std::move(r));
                ++next_doc.revision;
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                g.set_rule_match_input(slint::SharedString(""));
                g.set_rule_desktop_process(slint::SharedString(""));
                sync_workspace_to_ui(ctx);
                recompose_active_workspace(ctx);
                break;
            }
        });

        ws.on_toggle_routing_rule([&ctx](slint::SharedString rid_s, bool en_flag) {
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            bool changed = false;
            for (auto& rs : next_doc.routing_schemes) {
                if (rs.id != next_doc.active_routing_scheme_id) continue;
                for (auto& r : rs.rules) {
                    if (r.id == std::string_view(rid_s)) {
                        if (!r.locked && r.enabled != en_flag) {
                            r.enabled = en_flag;
                            changed = true;
                        }
                        break;
                    }
                }
                break;
            }
            if (!changed) return;
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });

        ws.on_delete_routing_rule([&ctx](slint::SharedString rid_s) {
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            std::size_t erased = 0;
            for (auto& rs : next_doc.routing_schemes) {
                if (rs.id != next_doc.active_routing_scheme_id) continue;
                erased = std::erase_if(rs.rules, [&](auto const& r) { return r.id == std::string_view(rid_s) && !r.locked; });
                break;
            }
            if (erased == 0) return;
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });

        ws.on_add_rule_set([&ctx] {
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            std::string tag(trim_ascii_ws(std::string_view(g.get_rs_tag())));
            std::string src(trim_ascii_ws(std::string_view(g.get_rs_source())));
            std::string loc(trim_ascii_ws(std::string_view(g.get_rs_locator())));
            if (tag.empty() || loc.empty()) return;
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.rule_sets, [&](auto const& a) { return a.tag == tag; });
            next_doc.rule_sets.push_back({
                .tag = tag, .source_type = src == "local" ? "local" : "remote",
                .format = std::string(trim_ascii_ws(std::string_view(g.get_rs_format()))),
                .path = src == "local" ? loc : std::string{},
                .url = src == "local" ? std::string{} : loc,
                .update_interval_ms = std::min<std::int64_t>(86400000LL, parse_positive_i64_prefix(std::string_view(g.get_rs_update_min())) * 60000LL),
            });
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            g.set_rs_tag(slint::SharedString(""));
            g.set_rs_locator(slint::SharedString(""));
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });

        ws.on_delete_rule_set([&ctx](slint::SharedString tag_s) {
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.rule_sets, [&](auto const& a) { return a.tag == std::string_view(tag_s); });
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });
    }
}
