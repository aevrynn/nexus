// Secondary UI callback wiring (groups 1ms PUT /v1/groups/{tag}, connections, logs, rule explain).
#pragma once

namespace desktop_ui_helpers {
    struct DesktopCallbacksContext {
        nexus_ui::AppWindow& ui;
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui;
        desktop::AsyncWorker& worker;
        desktop::AsyncWorker& probe_worker;
        desktop::CoreSupervisor& supervisor;
        desktop::HttpControlClient& http_ctrl;
        desktop::ClientDatabase* client_db;
        WorkspaceUiContext& ws_ctx;
        std::filesystem::path const& config_path;
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups;
        std::unordered_set<std::string>& pinned_members;
        MemberModelPipeline& member_models;
        ConnectionsModelPipeline& conn_models;
        LogsModelPipeline& log_models;
        RateTracker& rate_tracker;
        std::deque<desktop::LogEntrySnapshot>& cached_logs;
        std::mutex& logs_mu;
        std::atomic<std::uint64_t>& last_log_seq;
        std::function<void()> sync_tray;
        std::stop_source& probe_stop;
    };

    inline auto make_tray_callbacks(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        bool& window_visible,
        std::function<void()>& sync_tray,
        std::function<void()>& on_window_shown,
        std::function<void()>& on_window_hidden,
        std::atomic<bool>& quit_once) -> desktop::TrayCallbacks {
        return {
            .on_show = [weak_ui, &window_visible, &sync_tray, &on_window_shown] {
                on_ui_thread(weak_ui, [&window_visible, &sync_tray, &on_window_shown](auto& s) {
                    s->window().show(); window_visible = true;
                    if (on_window_shown) on_window_shown();
                    if (sync_tray) sync_tray();
                });
            },
            .on_toggle_window = [weak_ui, &window_visible, &sync_tray, &on_window_shown, &on_window_hidden] {
                on_ui_thread(weak_ui, [&window_visible, &sync_tray, &on_window_shown, &on_window_hidden](auto& s) {
                    if (window_visible && s->window().is_visible()) {
                        s->window().hide(); window_visible = false;
                        if (on_window_hidden) on_window_hidden();
                    } else {
                        s->window().show(); window_visible = true;
                        if (on_window_shown) on_window_shown();
                    }
                    if (sync_tray) sync_tray();
                });
            },
            .on_toggle_core = [weak_ui] { on_ui_thread(weak_ui, [](auto& s) { s->invoke_toggle_core(); }); },
            .on_switch_mode = [weak_ui](std::string mode) {
                on_ui_thread(weak_ui, [mode = std::move(mode)](auto& s) { s->invoke_switch_outbound_mode(slint::SharedString(mode)); });
            },
            .on_toggle_system_proxy = [weak_ui](bool on) {
                on_ui_thread(weak_ui, [on](auto& s) { s->invoke_toggle_system_proxy(on); });
            },
            .on_toggle_tun = [weak_ui](bool on) {
                on_ui_thread(weak_ui, [on](auto& s) { s->invoke_toggle_tun(on); });
            },
            .on_select_node = [weak_ui](std::string group, std::string member) {
                on_ui_thread(weak_ui, [group = std::move(group), member = std::move(member)](auto& s) {
                    s->invoke_select_member(slint::SharedString(group), slint::SharedString(member));
                });
            },
            .on_activate_profile = [weak_ui](std::string id) {
                on_ui_thread(weak_ui, [id = std::move(id)](auto& s) {
                    s->template global<nexus_ui::WorkspaceState>().invoke_select_outbound(slint::SharedString(id));
                });
            },
            .on_probe_active_group = [weak_ui] {
                on_ui_thread(weak_ui, [](auto& s) {
                    if (auto g = s->get_selected_group(); !g.empty()) s->invoke_probe_group(g);
                });
            },
            .on_copy_proxy_env = [weak_ui] { on_ui_thread(weak_ui, [](auto& s) { s->invoke_copy_proxy_env(); }); },
            .on_reload = [weak_ui] { on_ui_thread(weak_ui, [](auto& s) { s->invoke_reload_config(); }); },
            .on_quit = [&quit_once] {
                if (!quit_once.exchange(true, std::memory_order_acq_rel))
                    slint::invoke_from_event_loop([] { slint::quit_event_loop(); });
            },
            .on_flush_fakeip = [weak_ui] {
                on_ui_thread(weak_ui, [](auto& s) { s->template global<nexus_ui::ControlInspectState>().invoke_flush_fakeip(); });
            },
            .on_clear_dns_cache = [weak_ui] {
                on_ui_thread(weak_ui, [](auto& s) { s->template global<nexus_ui::ControlInspectState>().invoke_clear_dns_cache(); });
            },
        };
    }

    // Schedule each read from the UI event loop. The worker remains available between reads.
    using OperationCallback = std::function<void(desktop::HttpReply)>;
    inline auto follow_operation(DesktopCallbacksContext& ctx, desktop::HttpReply reply,
                                 OperationCallback done, std::uint64_t expected = 0, int remaining = 120,
                                 std::stop_token stop = {}) -> void {
        if (stop.stop_requested()) return;
        auto op = desktop::parse_reload_json(reply.body, reply.status_code);
        if (expected && reply.ok && expected != op.operation_id) return done({false, 409, "unexpected-operation"});
        if (!reply.ok || op.state != "pending" || op.restart_required) return done(std::move(reply));
        if (!op.operation_id || !remaining) return done({false, 408, "operation-unconfirmed"});
        on_ui_thread(ctx.weak_ui, [&ctx, id = op.operation_id, done, remaining, stop](auto&) {
            slint::Timer::single_shot(std::chrono::milliseconds(250), [weak = ctx.weak_ui, &ctx, id, done, remaining, stop] {
                if (stop.stop_requested() || !weak.lock()) return;
                if (!ctx.supervisor.running() || !ctx.worker.post([&ctx, id, done, remaining, stop] {
                    if (stop.stop_requested()) return;
                    auto result = ctx.http_ctrl.request("GET", std::format("/v1/operations/{}", id));
                    follow_operation(ctx, std::move(result), done, id, remaining - 1, stop);
                })) done({false, 409, "operation-interrupted"});
            });
        });
    }

    inline auto bind_secondary_callbacks(DesktopCallbacksContext& ctx) -> void {
        auto push_group_models = [&ctx](std::vector<desktop::OutboundGroupSnapshot> snapshot, std::string active_tag, std::stop_token stop = {}) {
            on_ui_thread(ctx.weak_ui, [&ctx, snapshot = std::move(snapshot), active_tag = std::move(active_tag), stop](auto& s) mutable {
                if (stop.stop_requested()) return;
                push_group_snapshot_to_ui(
                    *s, ctx.cached_groups, std::move(snapshot), std::move(active_tag), ctx.member_models,
                    std::string_view(s->get_member_filter()), std::string_view(s->get_member_sort()), &ctx.pinned_members);
                bool const doc_changed = mirror_live_groups_to_db(ctx.ws_ctx, ctx.cached_groups);
                std::unordered_map<std::string, std::int64_t> live_ms;
                for (auto const& g : ctx.cached_groups) {
                    for (auto const& m : g.members) {
                        std::int64_t ms = m.latency_ms > 0 ? m.latency_ms : (m.ewma_ms > 0 ? m.ewma_ms : -1);
                        if (ms > 0) live_ms[m.name] = ms;
                    }
                }
                bool const lat_changed = merge_live_latencies_to_telemetry(ctx.ws_ctx.doc, live_ms, ctx.ws_ctx.telemetry);
                if (doc_changed || lat_changed) {
                    sync_workspace_to_ui(ctx.ws_ctx);
                }
                if (ctx.sync_tray) ctx.sync_tray();
            });
        };

        ctx.ui.on_filter_members([&ctx](slint::SharedString q) { ctx.member_models.set_filter(std::string_view(q)); });
        ctx.ui.on_sort_members([&ctx](slint::SharedString mode) { ctx.member_models.set_sort(std::string_view(mode)); });
        ctx.ui.on_hide_timeout_changed([&ctx](bool hide) { ctx.member_models.set_hide_timeout(hide); });
        ctx.ui.on_toggle_pin_member([&ctx, push_group_models](slint::SharedString group, slint::SharedString member) {
            std::string key = std::string(group) + "::" + std::string(member);
            if (!ctx.pinned_members.erase(key)) ctx.pinned_members.insert(std::move(key));
            if (ctx.supervisor.running()) push_group_models(ctx.cached_groups, std::string(group));
            else sync_offline_group_members_to_ui(ctx.ws_ctx, std::string_view(group));
        });
        ctx.ui.on_refresh_groups([&ctx, push_group_models] {
            if (!ctx.supervisor.running()) { sync_workspace_to_ui(ctx.ws_ctx); return; }
            ctx.worker.post([&ctx, push_group_models] {
                if (auto reply = ctx.http_ctrl.groups(); reply.ok)
                    push_group_models(desktop::parse_outbounds_json(reply.body), "");
            });
        });
        // UI, palette and tray send the stable tag. Display names need not be unique.
        ctx.ui.on_select_member([&ctx, push_group_models](slint::SharedString group, slint::SharedString member) {
            bool const en = is_en_ui(ctx.ui);
            std::string g(group), m(member);
            if (g.empty() || m.empty()) return;
            std::string resolved_id = desktop::resolve_target_id_by_tag(ctx.ws_ctx.doc, m);
            if (resolved_id.empty()) resolved_id = m;
            std::string wg_id, prev_target;
            std::string const prev_active_profile_id = ctx.ws_ctx.telemetry.active_profile_id;
            auto prev_groups = ctx.cached_groups;
            for (auto& wg : ctx.ws_ctx.doc.groups) {
                if (wg.tag == g || wg.id == g) {
                    wg_id = wg.id;
                    prev_target = wg.selected_target;
                    wg.selected_target = resolved_id;
                    if (ctx.client_db) (void)ctx.client_db->update_group_selected_target(wg.id, resolved_id);
                    break;
                }
            }
            ctx.ws_ctx.telemetry.active_profile_id = active_proxy_selected_id(ctx.ws_ctx.doc);
            std::string label = desktop::resolve_display_name(ctx.ws_ctx.doc, resolved_id, en);
            ctx.rate_tracker.mark_onset(label);
            sync_workspace_to_ui(ctx.ws_ctx);
            if (!ctx.supervisor.running()) {
                if (ctx.sync_tray) ctx.sync_tray();
                return;
            }
            auto optimistic = ctx.cached_groups;
            for (auto& cg : optimistic) {
                if (cg.tag != g) continue;
                cg.active = m;
                cg.manual_override = true;
                for (auto& cm : cg.members) {
                    cm.selected = (cm.name == m);
                    cm.overridden = cm.selected;
                }
                break;
            }
            push_group_snapshot_to_ui(ctx.ui, ctx.cached_groups, std::move(optimistic), g, ctx.member_models,
                std::string_view(ctx.ui.get_member_filter()), std::string_view(ctx.ui.get_member_sort()), &ctx.pinned_members);
            if (ctx.sync_tray) ctx.sync_tray();
            ctx.worker.post([&ctx, push_group_models, en, g = std::move(g), m = std::move(m),
                             wg_id = std::move(wg_id), prev_target = std::move(prev_target),
                             prev_active_profile_id = std::move(prev_active_profile_id),
                             prev_groups = std::move(prev_groups)]() mutable {
                auto sel_rep = ctx.http_ctrl.select_group(g, m);
                std::optional<std::vector<desktop::OutboundGroupSnapshot>> fresh;
                if (auto reply = ctx.http_ctrl.groups(); reply.ok) fresh = desktop::parse_outbounds_json(reply.body);
                if (!sel_rep.ok) {
                    auto err = tr(en, "切换失败: ", "Switch failed: ") + sanitize_http_error(sel_rep.status_code, sel_rep.body, en);
                    on_ui_thread(ctx.weak_ui, [&ctx, g = std::move(g), wg_id = std::move(wg_id),
                                               prev_target = std::move(prev_target),
                                               prev_active_profile_id = std::move(prev_active_profile_id),
                                               prev_groups = std::move(prev_groups),
                                               fresh = std::move(fresh), err = std::move(err)](auto& s) mutable {
                        if (!wg_id.empty()) {
                            for (auto& wg : ctx.ws_ctx.doc.groups) {
                                if (wg.id == wg_id) { wg.selected_target = prev_target; break; }
                            }
                            if (ctx.client_db) (void)ctx.client_db->update_group_selected_target(wg_id, prev_target);
                        }
                        ctx.ws_ctx.telemetry.active_profile_id = prev_active_profile_id;
                        push_group_snapshot_to_ui(*s, ctx.cached_groups,
                            fresh ? std::move(*fresh) : std::move(prev_groups), g, ctx.member_models,
                            std::string_view(s->get_member_filter()), std::string_view(s->get_member_sort()), &ctx.pinned_members);
                        sync_workspace_to_ui(ctx.ws_ctx);
                        push_toast(*s, err, "error");
                        if (ctx.sync_tray) ctx.sync_tray();
                    });
                    return;
                }
                if (fresh) push_group_models(std::move(*fresh), std::move(g));
            });
        });

        ctx.ui.on_reset_group_auto([&ctx, push_group_models](slint::SharedString group) {
            bool const en = is_en_ui(ctx.ui);
            std::string g(group);
            ctx.rate_tracker.mark_onset(tr(en, "自动", "Auto"));
            if (!ctx.supervisor.running()) return;
            ctx.worker.post([&ctx, push_group_models, en, g = std::move(g)] {
                auto rep = ctx.http_ctrl.reset_group_auto(g);
                if (!rep.ok) {
                    auto err = tr(en, "自动切换失败: ", "Auto failed: ") + sanitize_http_error(rep.status_code, rep.body, en);
                    on_ui_thread(ctx.weak_ui, [err = std::move(err)](auto& s) { push_toast(*s, err, "error"); });
                    return;
                }
                if (auto reply = ctx.http_ctrl.groups(); reply.ok)
                    push_group_models(desktop::parse_outbounds_json(reply.body), g);
            });
        });

        ctx.ui.on_probe_group([&ctx, push_group_models](slint::SharedString group) {
            bool const en = is_en_ui(ctx.ui);
            std::string g(group);
            auto const& inspect = ctx.ui.global<nexus_ui::ControlInspectState>();
            if (ctx.ui.get_groups_probing() || !inspect.get_probing_member_name().empty()) {
                ctx.probe_stop.request_stop();
                inspect.set_probing_member_name({});
                ctx.ui.set_groups_probing(false);
                return;
            }
            if (!ctx.supervisor.running()) return;
            auto group_it = std::ranges::find(ctx.cached_groups, g, &desktop::OutboundGroupSnapshot::tag);
            if (group_it == ctx.cached_groups.end()) return;
            if (group_it->mode.empty() || group_it->mode == "selector" || group_it->mode == "select") {
                if (group_it->active.empty()) {
                    push_toast(ctx.ui, tr(en, "请先选择节点", "Select a node first"), "warn");
                    return;
                }
                ctx.ui.global<nexus_ui::ControlInspectState>().invoke_probe_member(group, slint::SharedString(group_it->active));
                return;
            }
            ctx.ui.set_groups_probing(true);
            ctx.probe_stop = std::stop_source{};
            auto stop = ctx.probe_stop.get_token();
            bool posted = ctx.worker.post([&ctx, push_group_models, en, g = std::move(g), stop] {
                if (stop.stop_requested()) return;
                follow_operation(ctx, ctx.http_ctrl.probe_group(g), [&ctx, push_group_models, en, g, stop](auto rep) {
                    if (stop.stop_requested()) return;
                    std::string err;
                    if (!rep.ok || desktop::parse_reload_json(rep.body, rep.status_code).state != "succeeded") {
                        err = tr(en, "测速失败: ", "Probe failed: ") + sanitize_http_error(rep.status_code, rep.body, en);
                    } else if (auto reply = ctx.http_ctrl.groups(); reply.ok) {
                        push_group_models(desktop::parse_outbounds_json(reply.body), g, stop);
                    }
                    on_ui_thread(ctx.weak_ui, [err = std::move(err), stop](auto& s) {
                        if (stop.stop_requested()) return;
                        s->set_groups_probing(false);
                        if (!err.empty()) push_toast(*s, err, "error");
                    });
                }, 0, 120, stop);
            });
            if (!posted) ctx.ui.set_groups_probing(false);
        });

        auto push_connections = [&ctx](std::vector<desktop::ActiveConnectionSnapshot> parsed) {
            on_ui_thread(ctx.weak_ui, [&ctx, parsed = std::move(parsed)](auto& s) mutable {
                ctx.conn_models.replace(std::move(parsed));
                ctx.conn_models.sync_selected_to_ui(*s);
            });
        };
        ctx.ui.on_filter_connections([&ctx](slint::SharedString q) { ctx.conn_models.set_filter(std::string(q)); ctx.conn_models.sync_selected_to_ui(ctx.ui); });
        ctx.ui.on_route_filter_changed([&ctx](int rf) { ctx.conn_models.set_route_filter(rf); ctx.conn_models.sync_selected_to_ui(ctx.ui); });
        ctx.ui.on_refresh_connections([&ctx, push_connections] {
            ctx.worker.post([&ctx, push_connections] {
                if (auto reply = ctx.http_ctrl.connections(); reply.ok)
                    push_connections(desktop::parse_connections_json(reply.body));
            });
        });
        auto inspect_seq = std::make_shared<std::atomic<std::uint64_t>>(0);
        ctx.ui.on_inspect_connection([&ctx, inspect_seq](slint::SharedString id_str) {
            auto seq = inspect_seq->fetch_add(1, std::memory_order_acq_rel) + 1;
            std::string_view sv(id_str);
            if (sv.empty()) {
                ctx.conn_models.selected_id = 0;
                ctx.conn_models.sync_selected_to_ui(ctx.ui);
                return;
            }
            std::uint64_t id = 0;
            auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), id);
            if (ec != std::errc{} || ptr != sv.data() + sv.size() || id == 0) return;
            ctx.conn_models.selected_id = id;
            ctx.conn_models.sync_selected_to_ui(ctx.ui);
            bool en = is_en_ui(ctx.ui);
            ctx.worker.post([&ctx, inspect_seq, seq, id, en] {
                auto reply = ctx.http_ctrl.connection_detail(id);
                std::string detail;
                if (reply.ok) {
                    if (auto c = desktop::parse_connection_detail_json(reply.body)) detail = format_connection_detail(*c, en);
                } else {
                    detail = tr(en, "详情获取失败: ", "Detail failed: ") + sanitize_http_error(reply.status_code, reply.body, en);
                }
                on_ui_thread(ctx.weak_ui, [inspect_seq, seq, detail = std::move(detail)](auto& s) {
                    if (inspect_seq->load(std::memory_order_acquire) != seq) return;
                    s->set_selected_connection_detail(slint::SharedString(detail));
                });
            });
        });
        using ClosePlan = ConnectionsModelPipeline::ClosePlan;
        auto disconnect = [&ctx, push_connections](ClosePlan plan) {
            ctx.worker.post([&ctx, push_connections, plan = std::move(plan)] {
                std::optional<desktop::HttpReply> error;
                if (plan.all) {
                    auto result = ctx.http_ctrl.close_all_connections();
                    if (!result.ok) error = std::move(result);
                } else {
                    auto ids = std::span(plan.ids);
                    while (!ids.empty() && ctx.supervisor.running()) {
                        auto batch = ids.first(std::min<std::size_t>(ids.size(), 256));
                        ids = ids.subspan(batch.size());
                        auto result = ctx.http_ctrl.close_batch(batch);
                        if (result.ok) continue;
                        error = std::move(result);
                        if (!error->status_code || error->status_code == 401 || error->status_code == 403) break;
                    }
                }
                if (error) {
                    on_ui_thread(ctx.weak_ui, [result = std::move(*error)](auto& s) {
                        push_toast(*s, sanitize_http_error(result.status_code, result.body, is_en_ui(*s)), "error");
                    });
                }
                if (auto reply = ctx.http_ctrl.connections(); reply.ok)
                    push_connections(desktop::parse_connections_json(reply.body));
            });
        };
        ctx.ui.on_close_connection([&ctx, disconnect](slint::SharedString id_str) {
            std::string_view sv(id_str);
            std::uint64_t id = 0;
            auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), id);
            if (ec != std::errc{} || ptr != sv.data() + sv.size() || id == 0) return;
            auto const& raw = ctx.conn_models.raw;
            auto row = std::ranges::find(raw, id, &desktop::ActiveConnectionSnapshot::id);
            if (row != raw.end() && row->can_close) disconnect({false, {id}});
        });
        ctx.ui.on_prepare_close_all([&ctx] {
            auto& model = ctx.conn_models;
            model.pending_close = ClosePlan{model.filter.empty() && model.route_filter == 0, model.counts.closable_ids};
        });
        ctx.ui.on_close_all_connections([&ctx, disconnect] {
            auto plan = std::exchange(ctx.conn_models.pending_close, std::nullopt);
            if (plan && !plan->ids.empty()) disconnect(std::move(*plan));
        });

        ctx.ui.on_apply_log_level([&ctx](slint::SharedString level) {
            bool en = is_en_ui(ctx.ui);
            std::string lvl(level), dom(ctx.ui.get_log_domain_filter());
            if (dom.empty() || dom == "all") dom = "global";
            ctx.worker.post([&ctx, en, lvl = std::move(lvl), dom = std::move(dom)] {
                auto http_res = ctx.http_ctrl.set_log_level(lvl, dom);
                auto msg = http_res.ok
                    ? tr(en, "日志级别已更新", "Log level updated")
                    : sanitize_http_error(http_res.status_code, http_res.body, en);
                on_ui_thread(ctx.weak_ui, [ok = http_res.ok, msg = std::move(msg)](auto& s) {
                    push_toast(*s, msg, ok ? "success" : "error");
                    if (ok) s->invoke_refresh_logs();
                });
            });
        });
        ctx.ui.on_log_sev_filter_changed([&ctx](slint::SharedString sev) { ctx.log_models.set_sev_filter(std::string(sev)); });
        ctx.ui.on_filter_logs_search([&ctx](slint::SharedString q) { ctx.log_models.set_search(std::string_view(q)); });
        ctx.ui.on_refresh_logs([&ctx] {
            std::string domain(ctx.ui.get_log_domain_filter()), search(ctx.ui.get_log_search());
            ctx.log_models.set_domain_filter(domain);
            ctx.log_models.set_search(search);
            ctx.worker.post([&ctx, domain = std::move(domain), search = std::move(search)] {
                auto reply = ctx.http_ctrl.logs("", domain, search, 0, 200);
                if (!reply.ok) return;
                auto snap = desktop::parse_logs_json(reply.body);
                std::uint64_t latest = snap.latest_seq;
                if (latest == 0 && !snap.entries.empty()) latest = snap.entries.back().seq;
                if (latest > 0) {
                    auto prev = ctx.last_log_seq.load(std::memory_order_acquire);
                    while (latest > prev && !ctx.last_log_seq.compare_exchange_weak(prev, latest, std::memory_order_acq_rel)) {}
                }
                { std::lock_guard lock(ctx.logs_mu); ctx.cached_logs.assign(snap.entries.begin(), snap.entries.end()); }
                on_ui_thread(ctx.weak_ui, [&ctx, entries = std::move(snap.entries)](auto&) mutable {
                    ctx.log_models.replace(std::move(entries));
                });
            });
        });
        ctx.ui.on_export_logs([&ctx] {
            bool en = is_en_ui(ctx.ui);
            auto out_path = ctx.ws_ctx.paths.log_dir / "logs-snapshot.txt";
            ctx.worker.post([&ctx, out_path = std::move(out_path), en] {
                std::string body;
                { std::lock_guard lock(ctx.logs_mu); body = format_logs_snapshot(ctx.cached_logs); }
                bool ok = !body.empty() && write_file_atomic(out_path, body);
                auto msg = ok ? tr(en, "已导出日志", "Logs exported") : tr(en, "暂无日志", "No logs");
                on_ui_thread(ctx.weak_ui, [ok, msg = std::move(msg)](auto& s) {
                    s->set_log_export_ok(ok); s->set_log_export_status(slint::SharedString(msg));
                });
            });
        });
        ctx.ui.on_clear_logs([&ctx] {
            { std::lock_guard lock(ctx.logs_mu); ctx.cached_logs.clear(); }
            ctx.log_models.clear();
        });
        ctx.ui.on_run_rule_explain([&ctx](slint::SharedString inb, slint::SharedString net, slint::SharedString tgt, slint::SharedString extra) {
            bool const en = is_en_ui(ctx.ui);
            std::string i(inb), n(net), t(tgt), e(extra);
            auto doc_snap = ctx.ws_ctx.doc;
            auto host_snap = ctx.ws_ctx.host;
            auto active_id = resolve_effective_active_target(ctx.ws_ctx);
            auto const data_dir = ctx.ws_ctx.paths.data_dir;
            ctx.worker.post([&ctx, en, data_dir, i = std::move(i), n = std::move(n), t = std::move(t), e = std::move(e),
                             doc_snap = std::move(doc_snap), host_snap = std::move(host_snap), active_id = std::move(active_id)] {
                auto draft = data_dir / "runtime" / ".explain-draft.kdl";
                bool use_draft = false;
                auto composed = compose_workspace_v2(
                    data_dir, ctx.supervisor.binary_path(), ctx.ws_ctx.secrets_dir, doc_snap, host_snap, active_id, {}, en);
                if (composed && write_file_atomic(draft, composed->kdl)) use_draft = true;
                auto const eff_inb = select_active_inbound_tag(host_snap, i);
                auto res = ctx.supervisor.explain_rule(use_draft ? draft : ctx.config_path, eff_inb, n, t, e);
                if (use_draft) { std::error_code ec; std::filesystem::remove(draft, ec); }
                auto summary = res.ok ? parse_explain_summary(res.message) : ExplainSummary{};
                on_ui_thread(ctx.weak_ui, [ok = res.ok, msg = std::move(res.message), summary = std::move(summary)](auto& s) {
                    s->set_explain_ok(ok); s->set_explain_result(slint::SharedString(msg));
                    auto const& cs = s->template global<nexus_ui::ControlInspectState>();
                    cs.set_matched_rule_index(ok ? summary.rule_index : -1);
                    cs.set_matched_rule_summary(slint::SharedString(ok ? summary.rule : ""));
                });
            });
        });
        ctx.ui.on_create_rule_from_connection([&ctx](slint::SharedString target, int port, slint::SharedString proto, slint::SharedString outbound, slint::SharedString rule_action) {
            std::string active_proxy(ctx.ui.get_selected_group());
            if (active_proxy.empty()) active_proxy = "proxy";
            auto draft = desktop::extract_rule_match_from_connection(
                std::string_view(target), port, std::string_view(proto), std::string_view(outbound), active_proxy, std::string_view(rule_action));
            ctx.ui.set_route_rule_kind(slint::SharedString(draft.kind));
            ctx.ui.set_route_match_value(slint::SharedString(draft.value));
            ctx.ui.set_route_rule_action(slint::SharedString(draft.action));
            if (!draft.outbound.empty()) ctx.ui.set_route_target_outbound(slint::SharedString(draft.outbound));
            ctx.ui.set_rule_modal_tab(0);
            ctx.ui.set_rule_modal_open(true);
            push_toast(ctx.ui, tr(is_en_ui(ctx.ui), "已带入规则: ", "Rule pre-filled: ") + draft.value, "info");
        });
    }
}
