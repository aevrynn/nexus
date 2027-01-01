module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;

namespace desktop_ui_helpers {
    namespace {
        auto apply_clipboard_import(WorkspaceUiContext& ctx, ClipboardImport content) -> void {
            using Kind = ClipboardImport::Kind;
            if (!require_writable_db(ctx)) return;
            bool const en = is_en_ui(ctx.ui);
            switch (content.kind) {
            case Kind::failed:
                push_toast(ctx.ui, tr(en, "读取剪贴板失败", "Could not read clipboard"), "error");
                return;
            case Kind::empty:
                push_toast(ctx.ui, tr(en, "剪贴板为空", "Clipboard empty"), "warn");
                return;
            case Kind::bundle:
                import_share_bundle_async(ctx, std::move(content.text));
                return;
            case Kind::ovpn:
                import_ovpn_content_async(ctx, std::move(content.text), "clipboard");
                return;
            case Kind::subscription: {
                auto next_doc = ctx.doc;
                auto res = upsert_subscription_v2(next_doc, "", "", "node_list", "imported_graph", content.text, "", "", "", "");
                if (!res) { push_toast(ctx.ui, res.error(), "error"); return; }
                ++next_doc.revision;
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                sync_workspace_to_ui(ctx);
                refresh_subscription_async(ctx, res->id);
                return;
            }
            case Kind::links:
                break;
            }
            auto added = content.outbounds.size();
            auto message = added ? std::format("{} ({})", tr(en, "已导入出站", "Imported"), added)
                                 : tr(en, "无有效分享链接", "No valid URIs");
            if (content.skipped)
                message += std::format(" · {} ({}) · {}", tr(en, "已跳过", "Skipped"), content.skipped, content.first_error);
            if (added == 0) { push_toast(ctx.ui, message, "error"); return; }
            auto next_doc = ctx.doc;
            append_share_outbounds(next_doc, std::move(content.outbounds));
            auto last_id = next_doc.outbounds.back().id;
            if (active_proxy_selected_id(next_doc).empty()) set_canonical_proxy_selected(next_doc, last_id);
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();
            push_toast(ctx.ui, message, content.skipped ? "warn" : "success");
            recompose_active_workspace(ctx, last_id);
        }
    }

    auto bind_profile_callbacks(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        bind_ovpn_import_callbacks(ctx);
        bind_routing_callbacks(ctx);

        ws.on_select_proxy_rail([&ctx](slint::SharedString kind_s, slint::SharedString id_s) {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            g.set_proxy_rail_kind(kind_s);
            g.set_proxy_rail_id(id_s);
            if (std::string_view(kind_s) == "group") {
                if (auto const* wg = desktop::find_group(ctx.doc, std::string_view(id_s))) {
                    ctx.ui.set_selected_group(slint::SharedString(wg->tag));
                    if (ctx.supervisor.running() && ctx.cached_groups) {
                        push_group_snapshot_to_ui(
                            ctx.ui, *ctx.cached_groups, *ctx.cached_groups, wg->tag, ctx.member_model,
                            std::string_view(ctx.ui.get_member_filter()),
                            std::string_view(ctx.ui.get_member_sort()), ctx.pinned_members);
                    } else {
                        sync_offline_group_members_to_ui(ctx, wg->id);
                    }
                }
                ctx.filtered_outbounds_model->clear();
            } else if (std::string_view(kind_s) == "scope") {
                refresh_outbound_library(ctx);
            } else {
                ctx.filtered_outbounds_model->clear();
            }
        });

        ws.on_set_outbound_search([&ctx](slint::SharedString q) {
            ctx.ui.global<nexus_ui::WorkspaceState>().set_outbound_search(q);
            refresh_outbound_library(ctx);
        });
        ws.on_cycle_outbound_sort([&ctx] {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            std::string cur(g.get_outbound_sort());
            g.set_outbound_sort(slint::SharedString(cur == "default" ? "latency" : cur == "latency" ? "name" : "default"));
            refresh_outbound_library(ctx);
        });

        // A pending configuration change can replace the active selector.
        ws.on_select_outbound([&ctx](slint::SharedString id_s) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            auto const* ob = desktop::find_outbound(ctx.doc, id);
            if (!ob) return;
            std::string const prev_target = active_proxy_selected_id(ctx.doc);
            std::string const prev_active_profile_id = ctx.telemetry.active_profile_id;
            std::string const prev_profile_label(ctx.ui.get_active_profile());
            std::string const ob_id = ob->id;
            std::string const label(ctx.member_model.labels.label(*ob));
            auto prev_groups = ctx.cached_groups ? *ctx.cached_groups : std::vector<desktop::OutboundGroupSnapshot>{};
            if (!ctx.db->update_group_selected_target("grp_proxy", ob_id).has_value()) {
                auto msg = storage_error_text(ctx);
                ctx.ui.set_diagnostic_ok(false); ctx.ui.set_diagnostic_message(slint::SharedString(msg));
                push_toast(ctx.ui, msg, "error");
                return;
            }
            set_canonical_proxy_selected(ctx.doc, ob_id);
            ctx.telemetry.active_profile_id = ob_id;
            ctx.ui.set_active_profile(slint::SharedString(label));
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();

            auto live_tag = desktop::resolve_live_switch_tag(ctx.doc, ob_id);
            auto decision = desktop::decide_live_group_switch(
                !ctx.applying_config && !ctx.host_transition_busy.load(std::memory_order_acquire) && ctx.supervisor.running(),
                ctx.running_selector_tag, ctx.running_selector_members, live_tag);
            if (decision.can_live_switch) {
                if (ctx.cached_groups) {
                    auto optimistic = *ctx.cached_groups;
                    for (auto& cg : optimistic) {
                        if (cg.tag != decision.selector_tag) continue;
                        cg.active = decision.target_tag;
                        cg.manual_override = true;
                        for (auto& cm : cg.members) {
                            cm.selected = (cm.name == decision.target_tag);
                            cm.overridden = cm.selected;
                        }
                        break;
                    }
                    push_group_snapshot_to_ui(ctx.ui, *ctx.cached_groups, std::move(optimistic),
                        std::string(ctx.ui.get_selected_group()), ctx.member_model,
                        std::string_view(ctx.ui.get_member_filter()), std::string_view(ctx.ui.get_member_sort()), ctx.pinned_members);
                }
                ctx.worker.post([&ctx, decision, label, en, prev_target, prev_active_profile_id, prev_profile_label,
                                 prev_groups = std::move(prev_groups)]() mutable {
                    auto sel_rep = ctx.http_ctrl.select_group(decision.selector_tag, decision.target_tag);
                    std::optional<std::vector<desktop::OutboundGroupSnapshot>> fresh;
                    if (auto gr = ctx.http_ctrl.groups(); gr.ok) fresh = desktop::parse_outbounds_json(gr.body);
                    auto msg = sel_rep.ok
                        ? (tr(en, "已切换: ", "Switched: ") + label)
                        : (tr(en, "切换失败: ", "Switch failed: ") + sanitize_http_error(sel_rep.status_code, sel_rep.body, en));
                    on_ui_thread(ctx.weak_ui, [&ctx, ok = sel_rep.ok, fresh = std::move(fresh), msg = std::move(msg),
                                               prev_target = std::move(prev_target),
                                               prev_active_profile_id = std::move(prev_active_profile_id),
                                               prev_profile_label = std::move(prev_profile_label),
                                               prev_groups = std::move(prev_groups)](auto& s) mutable {
                        if (!ok) {
                            set_canonical_proxy_selected(ctx.doc, prev_target);
                            if (ctx.db) (void)ctx.db->update_group_selected_target("grp_proxy", prev_target);
                            ctx.telemetry.active_profile_id = prev_active_profile_id;
                            s->set_active_profile(slint::SharedString(prev_profile_label));
                            if (ctx.cached_groups) {
                                push_group_snapshot_to_ui(*s, *ctx.cached_groups,
                                    fresh ? std::move(*fresh) : std::move(prev_groups),
                                    std::string(s->get_selected_group()), ctx.member_model,
                                    std::string_view(s->get_member_filter()), std::string_view(s->get_member_sort()), ctx.pinned_members);
                            }
                            sync_workspace_to_ui(ctx);
                            push_toast(*s, msg, "error");
                            if (ctx.sync_tray) ctx.sync_tray();
                            return;
                        }
                        if (fresh && ctx.cached_groups) {
                            push_group_snapshot_to_ui(*s, *ctx.cached_groups, std::move(*fresh),
                                std::string(s->get_selected_group()), ctx.member_model,
                                std::string_view(s->get_member_filter()), std::string_view(s->get_member_sort()), ctx.pinned_members);
                            if (mirror_live_groups_to_db(ctx, *ctx.cached_groups)) sync_workspace_to_ui(ctx);
                        }
                        push_toast(*s, msg, "success");
                        if (ctx.sync_tray) ctx.sync_tray();
                    });
                });
                return;
            }
            recompose_active_workspace(ctx, ob_id);
        });

        ws.on_toggle_pin_outbound([&ctx](slint::SharedString id_s) {
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            for (auto& ob : ctx.doc.outbounds) {
                if (ob.id == id) {
                    if (!ctx.db->set_outbound_pinned(ob.id, !ob.pinned).has_value()) {
                        push_toast(ctx.ui, storage_error_text(ctx), "error");
                        return;
                    }
                    ob.pinned = !ob.pinned;
                    sync_workspace_to_ui(ctx);
                    break;
                }
            }
        });

        ws.on_delete_outbound([&ctx](slint::SharedString id_s) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.outbounds, [&](auto const& o) { return o.id == id; });
            desktop::ensure_workspace_v2_invariants(next_doc);
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            std::unordered_set<std::string> live;
            for (auto const& o : ctx.doc.outbounds) live.insert(o.id);
            (void)desktop::prune_telemetry_entries(ctx.telemetry, live);
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();
            push_toast(ctx.ui, tr(en, "已删除出站", "Outbound deleted"), "info");
            recompose_active_workspace(ctx);
        });

        ws.on_request_new_outbound([&ctx] { cancel_in_flight_ovpn_import(ctx); reset_editor_for_new_outbound(ctx); });
        ws.on_request_edit_outbound([&ctx](slint::SharedString id) { cancel_in_flight_ovpn_import(ctx); populate_editor_for_outbound(ctx, std::string_view(id)); });
        ws.on_request_new_group([&ctx] { cancel_in_flight_ovpn_import(ctx); reset_editor_for_new_group(ctx); });
        ws.on_request_edit_group([&ctx](slint::SharedString id) { cancel_in_flight_ovpn_import(ctx); populate_editor_for_group(ctx, std::string_view(id)); });

        ws.on_save_group_draft([&ctx](nexus_ui::PolicyGroupDraft d) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto members = split_csv_trim(std::string_view(d.member_ids_csv));
            auto dyn_sub = std::string(trim_ascii_ws(std::string_view(d.dynamic_sub_id)));
            auto inc = std::string(trim_ascii_ws(std::string_view(d.include_regex)));
            auto exc = std::string(trim_ascii_ws(std::string_view(d.exclude_regex)));
            if (members.empty() && dyn_sub.empty() && inc.empty() && exc.empty()) {
                push_toast(ctx.ui, tr(en, "需至少一个成员或规则", "Add member or filter"), "error");
                return;
            }
            auto next_doc = ctx.doc;
            std::string edit_id(trim_ascii_ws(std::string_view(d.edit_id)));
            std::string name(trim_ascii_ws(std::string_view(d.remarks)));
            if (name.empty()) name = "Group-" + std::to_string(next_doc.groups.size() + 1);
            desktop::GroupItem g{};
            g.name = name;
            g.mode = std::string(trim_ascii_ws(std::string_view(d.strategy)));
            if (g.mode.empty()) g.mode = "selector";
            g.static_members = std::move(members);
            if (!dyn_sub.empty() || !inc.empty() || !exc.empty()) {
                g.filters.push_back({dyn_sub.empty() ? "*" : dyn_sub, inc, exc});
            }
            g.probe.url = std::string(trim_ascii_ws(std::string_view(d.probe_url)));
            if (g.probe.url.empty()) g.probe.url = "https://www.gstatic.com/generate_204";
            g.probe.interval_ms = std::max<std::int64_t>(500, parse_positive_i64_prefix(std::string_view(d.probe_interval_ms)));
            g.probe.tolerance_ms = std::max<std::int64_t>(0, parse_positive_i64_prefix(std::string_view(d.tolerance_ms)));
            g.probe.expected_status = std::string(trim_ascii_ws(std::string_view(d.probe_expected_status)));
            g.interrupt_exist_connections = d.interrupt_exist;

            bool updated = false;
            if (!edit_id.empty()) {
                for (auto& existing : next_doc.groups) {
                    if (existing.id != edit_id) continue;
                    g.id = existing.id;
                    g.tag = existing.tag.empty() ? desktop::make_group_tag(existing.id) : existing.tag;
                    g.selected_target = existing.selected_target;
                    g.subscription_id = existing.subscription_id;
                    g.source_name = existing.source_name;
                    g.probe.timeout_ms = existing.probe.timeout_ms;
                    g.probe.concurrency = existing.probe.concurrency;
                    g.probe.idle_timeout_ms = existing.probe.idle_timeout_ms;
                    if (existing.filters.size() > 1) {
                        for (std::size_t fi = 1; fi < existing.filters.size(); ++fi)
                            g.filters.push_back(existing.filters[fi]);
                    }
                    existing = std::move(g);
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                std::unordered_set<std::string> ids;
                for (auto const& x : next_doc.groups) ids.insert(x.id);
                auto base = "grp-" + desktop::sanitize_workspace_id(name);
                g.id = base;
                for (int n = 2; ids.contains(g.id); ++n) g.id = base + "-" + std::to_string(n);
                g.tag = desktop::make_group_tag(g.id);
                next_doc.groups.push_back(std::move(g));
            }
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            ctx.ui.set_outbound_modal_open(false);
            push_toast(ctx.ui, tr(en, "已保存策略组: ", "Saved group: ") + name, "success");
            recompose_active_workspace(ctx);
        });

        ws.on_delete_group([&ctx](slint::SharedString id_s) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            if (id == "grp_proxy") return;
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.groups, [&](auto const& g) { return g.id == id && g.tag != "proxy"; });
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            auto const& ws_g = ctx.ui.global<nexus_ui::WorkspaceState>();
            if (std::string_view(ws_g.get_proxy_rail_id()) == id) ws_g.set_proxy_rail_id(slint::SharedString("grp_proxy"));
            sync_workspace_to_ui(ctx);
            push_toast(ctx.ui, tr(en, "已删除策略组", "Group deleted"), "info");
            recompose_active_workspace(ctx);
        });

        ws.on_import_clipboard_uris([&ctx] {
            if (ctx.clipboard_import_pending || !require_writable_db(ctx)) return;
            ctx.clipboard_import_pending = true;
            auto posted = ctx.worker.post([&ctx, weak = ctx.weak_ui, count = ctx.doc.outbounds.size()] {
                ClipboardImport content;
                try {
                    content = prepare_clipboard_import(desktop::os::read_text_from_clipboard(), count);
                } catch (...) {
                    content.kind = ClipboardImport::Kind::failed;
                }
                on_ui_thread(weak, [&ctx, content = std::move(content)](auto&) mutable {
                    ctx.clipboard_import_pending = false;
                    apply_clipboard_import(ctx, std::move(content));
                });
            });
            if (!posted) ctx.clipboard_import_pending = false;
        });

        // Subscriptions CRUD
        ws.on_start_new_subscription([&ctx] {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            g.set_edit_sub_id(slint::SharedString(""));
            g.set_sub_name(slint::SharedString(""));
            g.set_sub_kind(slint::SharedString("node_list"));
            g.set_sub_full_mode(slint::SharedString("imported_graph"));
            g.set_sub_url(slint::SharedString(""));
            g.set_sub_detour_id(slint::SharedString(""));
            g.set_sub_detour_name(slint::SharedString(""));
            g.set_sub_include_regex(slint::SharedString(""));
            g.set_sub_exclude_regex(slint::SharedString(""));
            g.set_sub_user_agent(slint::SharedString(""));
            g.set_sub_editor_open(true);
        });

        ws.on_start_edit_subscription([&ctx](slint::SharedString sid) {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            for (auto const& s : ctx.doc.subscriptions) {
                if (s.id != std::string_view(sid)) continue;
                g.set_edit_sub_id(slint::SharedString(s.id));
                g.set_sub_name(slint::SharedString(s.name));
                g.set_sub_kind(slint::SharedString(s.kind.empty() ? "node_list" : s.kind));
                g.set_sub_full_mode(slint::SharedString(s.full_config_mode.empty() ? "imported_graph" : s.full_config_mode));
                g.set_sub_url(slint::SharedString(s.url));
                g.set_sub_detour_id(slint::SharedString(s.default_detour_target));
                g.set_sub_detour_name(slint::SharedString(
                    s.default_detour_target.empty() ? "" : ctx.display_name(s.default_detour_target, en)));
                g.set_sub_include_regex(slint::SharedString(s.include_regex));
                g.set_sub_exclude_regex(slint::SharedString(s.exclude_regex));
                g.set_sub_user_agent(slint::SharedString(s.user_agent));
                g.set_sub_editor_open(true);
                break;
            }
        });

        ws.on_save_subscription([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto next_doc = ctx.doc;
            auto res = upsert_subscription_v2(
                next_doc, std::string_view(g.get_edit_sub_id()), std::string_view(g.get_sub_name()),
                std::string_view(g.get_sub_kind()), std::string_view(g.get_sub_full_mode()),
                std::string_view(g.get_sub_url()),
                std::string_view(g.get_sub_include_regex()), std::string_view(g.get_sub_exclude_regex()),
                std::string_view(g.get_sub_user_agent()), std::string_view(g.get_sub_detour_id()));
            if (!res) { push_toast(ctx.ui, res.error(), "error"); return; }
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            g.set_sub_editor_open(false);
            sync_workspace_to_ui(ctx);
            push_toast(ctx.ui, (res->updated ? tr(en, "已更新订阅: ", "Updated: ") : tr(en, "已添加订阅: ", "Added: ")) + res->name, "success");
            if (!res->updated && res->is_remote) refresh_subscription_async(ctx, res->id);
            else recompose_active_workspace(ctx);
        });

        ws.on_refresh_subscription([&ctx](slint::SharedString sub_id) {
            refresh_subscription_async(ctx, std::string(trim_ascii_ws(std::string_view(sub_id))));
        });

        ws.on_delete_subscription([&ctx](slint::SharedString sid) {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            auto moved = delete_subscription_safe(next_doc, std::string(sid));
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            push_toast(ctx.ui, moved > 0
                ? std::format("{} ({})", tr(en, "已删除订阅", "Subscription deleted"), moved)
                : tr(en, "已删除订阅", "Subscription deleted"), "info");
            recompose_active_workspace(ctx);
        });
    }
}
