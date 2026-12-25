// Live Control API inspection callbacks (GET /v1/rules with display_name, GET /v1/dns/query,
// FakeIP/DNS flush, per-node probe, multiplexed /v1/ws + HTTP polling fallback + control_generation mirroring).
#pragma once

namespace desktop_ui_helpers {
    struct LiveInspectController {
        nexus_ui::AppWindow& ui;
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui;
        desktop::AsyncWorker& worker;
        desktop::AsyncWorker& probe_worker;
        desktop::CoreSupervisor& supervisor;
        desktop::HttpControlClient& http_ctrl;
        desktop::TrayController& tray;
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups;
        std::unordered_set<std::string>& pinned_members;
        MemberModelPipeline& member_models;
        ConnectionsModelPipeline& conn_models;
        LogsModelPipeline& log_models;
        RateTracker& rate_tracker;
        std::deque<desktop::LogEntrySnapshot>& cached_logs;
        std::mutex& logs_mu;
        std::atomic<std::uint64_t>& last_log_seq;
        std::function<void()>& sync_tray;
        std::function<void(std::uint64_t, std::uint64_t)> on_traffic_totals;
        std::function<void(std::vector<desktop::OutboundGroupSnapshot> const&, std::optional<desktop::ModeSnapshot> const&)> on_groups_synced;

        std::vector<desktop::RuleEntrySnapshot> cached_rules;
        std::shared_ptr<slint::VectorModel<nexus_ui::LiveRuleRow>> rules_model =
            std::make_shared<slint::VectorModel<nexus_ui::LiveRuleRow>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::DnsAnswerRow>> dns_answers_model =
            std::make_shared<slint::VectorModel<nexus_ui::DnsAnswerRow>>();

        // The UI owns stream state. One serial worker owns the socket and
        // finishes a cancelled request before opening its replacement.
        std::stop_source stream_stop, probe_stop;
        std::unique_ptr<desktop::AsyncWorker> stream_worker;
        bool stream_active = false, ws_connected = false;
        std::chrono::steady_clock::time_point retry_at{};
        std::chrono::seconds backoff{1};
        std::atomic<std::uint64_t> last_endpoint_gen{0};
        std::atomic<std::uint64_t> last_ctrl_gen{0};
        std::atomic<bool> logs_stream_enabled{true};
        std::atomic<bool> connections_live{false};
        std::atomic<std::uint64_t> dns_seq{0};

        auto probe_members(std::vector<std::string> names) -> void {
            auto const& cs = ui.global<nexus_ui::ControlInspectState>();
            if (names.empty() || !supervisor.running() || ui.get_groups_probing() || !cs.get_probing_member_name().empty()) return;
            probe_stop = std::stop_source{};
            cs.set_probe_progress({});
            cs.set_probing_member_name(slint::SharedString(names.front()));
            auto const en = is_en_ui(ui);
            bool posted = probe_worker.post([this, en, names = std::move(names), stop = probe_stop.get_token()] {
                std::unordered_map<std::string, desktop::OutboundProbeResult> results;
                results.reserve(names.size());
                std::size_t passed = 0;
                for (auto const& name : names) {
                    if (stop.stop_requested()) return;
                    if (names.size() > 1) {
                        auto text = std::format(" {}/{}", results.size() + 1, names.size());
                        on_ui_thread(weak_ui, [name, text, stop](auto& s) {
                            if (stop.stop_requested()) return;
                            auto const& state = s->template global<nexus_ui::ControlInspectState>();
                            state.set_probe_progress(slint::SharedString(text));
                            state.set_probing_member_name(slint::SharedString(name));
                        });
                    }
                    auto rep = http_ctrl.probe_outbound(name);
                    if (rep.status_code == 409) break;
                    auto res = desktop::parse_outbound_probe_json(rep.body);
                    res.ok = rep.ok && res.ok;
                    passed += res.ok;
                    results.emplace(name, std::move(res));
                }
                on_ui_thread(weak_ui, [this, en, stop, passed, total = names.size(), results = std::move(results)](auto& s) {
                    if (stop.stop_requested()) return;
                    auto const& state = s->template global<nexus_ui::ControlInspectState>();
                    state.set_probing_member_name({});
                    state.set_probe_progress({});
                    if (!s->get_core_running() || results.empty()) return;
                    auto updated = cached_groups;
                    std::string label = results.begin()->first;
                    for (auto& group : updated) for (auto& member : group.members) {
                        auto it = results.find(member.name);
                        if (it == results.end()) continue;
                        auto const& res = it->second;
                        if (total == 1) label = std::string(member.label());
                        member.latency_ms = res.ok ? std::max<std::int64_t>(1, res.latency_ms) : 0;
                        member.state = res.ok ? "healthy" : (res.state.empty() ? "timeout" : res.state);
                        member.last_status = res.status_code;
                    }
                    push_group_snapshot_to_ui(*s, cached_groups, std::move(updated),
                        std::string(s->get_selected_group()), member_models,
                        std::string_view(s->get_member_filter()), std::string_view(s->get_member_sort()), &pinned_members);
                    if (sync_tray) sync_tray();
                    auto const& res = results.begin()->second;
                    auto msg = total > 1 ? std::format("{}/{} {}", passed, total, tr(en, "可用", "reachable"))
                        : res.ok ? std::format("{}: {} ms", label, std::max<std::int64_t>(1, res.latency_ms))
                                 : std::format("{}: {}", label, res.error.empty() ? tr(en, "超时", "Timeout") : res.error);
                    push_toast(*s, msg, passed == total ? "success" : "warn");
                });
            });
            if (!posted) cs.set_probing_member_name({});
        }

        ~LiveInspectController() { shutdown(); }

        auto shutdown() -> void {
            stop_log_stream();
            if (stream_worker) stream_worker->stop();
        }

        [[nodiscard]] auto ws_live() const noexcept -> bool {
            return ws_connected;
        }

        auto reset_ws_fallback() -> void {
            stop_log_stream();
            last_ctrl_gen.store(0, std::memory_order_release);
            last_endpoint_gen.store(http_ctrl.endpoint_generation(), std::memory_order_release);
        }

        auto refresh_groups_and_mode_async(bool want_rules, std::stop_token stop) -> void {
            worker.post([this, want_rules, stop] {
                if (stop.stop_requested()) return;
                auto gr = http_ctrl.groups();
                auto groups = gr.ok ? desktop::parse_outbounds_json(gr.body) : std::vector<desktop::OutboundGroupSnapshot>{};
                std::optional<desktop::ModeSnapshot> mode_snap;
                if (auto md = http_ctrl.mode(); md.ok) mode_snap = desktop::parse_mode_json(md.body);
                std::optional<std::vector<desktop::RuleEntrySnapshot>> rules;
                if (want_rules) {
                    if (auto rr = http_ctrl.rules(); rr.ok) rules = desktop::parse_rules_json(rr.body);
                }
                on_ui_thread(weak_ui, [this, stop, gr_ok = gr.ok, groups = std::move(groups),
                                       mode_snap = std::move(mode_snap), rules = std::move(rules)](auto& s2) mutable {
                    if (stop.stop_requested()) return;
                    if (mode_snap && !mode_snap->mode.empty()) {
                        s2->set_outbound_mode(slint::SharedString(mode_snap->mode));
                    }
                    if (gr_ok) {
                        push_group_snapshot_to_ui(*s2, cached_groups, std::move(groups),
                            std::string(s2->get_selected_group()), member_models,
                            std::string_view(s2->get_member_filter()),
                            std::string_view(s2->get_member_sort()), &pinned_members);
                        if (on_groups_synced) on_groups_synced(cached_groups, mode_snap);
                        if (sync_tray) sync_tray();
                    }
                    if (rules) {
                        cached_rules = std::move(*rules);
                        auto const& st = s2->template global<nexus_ui::ControlInspectState>();
                        apply_rules_filter(std::string_view(st.get_rules_filter()));
                    }
                });
            });
        }

        auto ingest_live_log(desktop::LogEntrySnapshot entry, std::stop_token stop) -> void {
            {
                std::lock_guard lock(logs_mu);
                if (stop.stop_requested()) return;
                if (entry.seq > 0) {
                    auto prev = last_log_seq.load(std::memory_order_acquire);
                    if (entry.seq <= prev && std::ranges::any_of(cached_logs, [&](auto const& row) {
                        return row.seq == entry.seq;
                    })) return;
                    while (entry.seq > prev && !last_log_seq.compare_exchange_weak(prev, entry.seq, std::memory_order_acq_rel)) {}
                }
                cached_logs.push_back(entry);
                if (cached_logs.size() > LogsModelPipeline::kMaxLogs) cached_logs.pop_front();
            }
            on_ui_thread(weak_ui, [this, stop, entry = std::move(entry)](auto&) mutable {
                if (!stop.stop_requested()) log_models.append_live(std::move(entry));
            });
        }

        auto apply_rules_filter(std::string_view query) -> void {
            auto q = lower_ascii(query);
            std::vector<nexus_ui::LiveRuleRow> rows;
            rows.reserve(cached_rules.size());
            for (auto const& r : cached_rules) {
                auto disp = r.target_label();
                if (!q.empty()) {
                    auto hay = lower_ascii(r.type) + " " + lower_ascii(r.action) + " " + lower_ascii(r.target)
                        + " " + lower_ascii(disp) + " " + lower_ascii(r.summary);
                    if (!hay.contains(q)) continue;
                }
                std::string_view sum_sv = r.summary;
                if (auto eq = sum_sv.find('='); eq != std::string_view::npos) sum_sv.remove_prefix(eq + 1);
                std::string probe_dom = extract_rule_probe_domain(sum_sv);
                rows.push_back({
                    static_cast<int>(r.index),
                    slint::SharedString(r.type),
                    slint::SharedString(r.action),
                    slint::SharedString(r.target),
                    slint::SharedString(disp),
                    slint::SharedString(r.summary),
                    slint::SharedString(probe_dom),
                });
            }
            sync_vector_model(*rules_model, rows);
        }

        auto stop_log_stream() -> void {
            retry_at = {};
            backoff = std::chrono::seconds(1);
            stream_stop.request_stop();
            if (!stream_active) return;
            stream_active = false;
            ws_connected = false;
            ui.global<nexus_ui::ControlInspectState>().set_logs_stream_connected(false);
        }

        auto cancel_probes() -> void {
            probe_stop.request_stop();
            ui.set_groups_probing(false);
            ui.global<nexus_ui::ControlInspectState>().set_probing_member_name({});
            ui.global<nexus_ui::ControlInspectState>().set_probe_progress({});
        }

        auto sync_log_stream(bool core_up) -> void {
            auto const cur_gen = http_ctrl.endpoint_generation();
            auto const prev_gen = last_endpoint_gen.exchange(cur_gen, std::memory_order_acq_rel);
            bool const endpoint_changed = (cur_gen != prev_gen);
            if (!core_up || endpoint_changed) {
                cancel_probes();
                stop_log_stream();
            }
            // The existing UI refresh tick drives reconnects. No waiting on a
            // worker thread or joining a previous stream while hiding the UI.
            if (!core_up || stream_active || std::chrono::steady_clock::now() < retry_at) return;
            if (!stream_worker) stream_worker = std::make_unique<desktop::AsyncWorker>();
            stream_stop.request_stop();
            stream_stop = std::stop_source{};
            stream_active = stream_worker->post([this, stoken = stream_stop.get_token()] {
                if (stoken.stop_requested()) return;
                auto since = last_log_seq.load(std::memory_order_acquire);
                auto on_ws_up = [&] {
                    on_ui_thread(weak_ui, [this, stoken](auto& s) {
                        if (stoken.stop_requested()) return;
                        ws_connected = true;
                        s->template global<nexus_ui::ControlInspectState>().set_logs_stream_connected(true);
                        refresh_groups_and_mode_async(!cached_rules.empty() || s->get_rule_modal_open(), stoken);
                    });
                };
                try {
                    (void)http_ctrl.stream_ws({"logs", "metrics"}, [&](desktop::WsEvent&& ev) -> bool {
                        if (stoken.stop_requested()) return false;
                        if (auto* entry = std::get_if<desktop::LogEntrySnapshot>(&ev.data)) {
                            if (logs_stream_enabled.load(std::memory_order_acquire)) ingest_live_log(std::move(*entry), stoken);
                        } else if (auto* rows = std::get_if<std::vector<desktop::ActiveConnectionSnapshot>>(&ev.data)) {
                            if (!connections_live.load(std::memory_order_relaxed)) return true;
                            on_ui_thread(weak_ui, [this, stoken, parsed = std::move(*rows)](auto& s) mutable {
                                if (!stoken.stop_requested() && s->get_connections_live()) {
                                    conn_models.replace(std::move(parsed));
                                    conn_models.sync_selected_to_ui(*s);
                                }
                            });
                        } else if (auto* m = std::get_if<desktop::MetricsSnapshot>(&ev.data)) {
                            // Mirror Core selector-changed / mode-changed / reload-succeeded via control_generation!
                            if (m->control_generation > 0) {
                                auto prev_cg = last_ctrl_gen.exchange(m->control_generation, std::memory_order_acq_rel);
                                if (prev_cg != 0 && prev_cg != m->control_generation) {
                                    refresh_groups_and_mode_async(false, stoken);
                                }
                            }
                            on_ui_thread(weak_ui, [this, stoken, m = std::move(*m)](auto& s) {
                                if (stoken.stop_requested()) return;
                                auto const& cs = s->template global<nexus_ui::ControlInspectState>();
                                bool prev_deg = cs.get_runtime_health_available() &&
                                    (!cs.get_listeners_healthy() || !cs.get_dns_healthy() || !cs.get_tun_healthy() || !cs.get_endpoints_healthy());
                                backoff = std::chrono::seconds(1);
                                apply_metrics_to_ui(*s, m, rate_tracker);
                                bool next_deg = cs.get_runtime_health_available() &&
                                    (!cs.get_listeners_healthy() || !cs.get_dns_healthy() || !cs.get_tun_healthy() || !cs.get_endpoints_healthy());
                                if (on_traffic_totals) on_traffic_totals(m.upload_bytes, m.download_bytes);
                                if (sync_tray && (prev_deg != next_deg || s->get_tray_show_speed())) sync_tray();
                            });
                        }
                        return !stoken.stop_requested();
                    }, stoken, since, 1000, std::chrono::milliseconds{3000}, std::chrono::milliseconds{500}, on_ws_up,
                    [this] { return connections_live.load(std::memory_order_relaxed); });
                } catch (std::exception const&) {
                    // Follow the same fallback as an interrupted stream.
                }
                on_ui_thread(weak_ui, [this, stoken](auto& s) {
                    if (stoken.stop_requested()) return;
                    stream_active = ws_connected = false;
                    s->template global<nexus_ui::ControlInspectState>().set_logs_stream_connected(false);
                    retry_at = std::chrono::steady_clock::now() + backoff;
                    backoff = std::min(std::chrono::seconds(8), backoff * 2);
                });
            });
        }

        auto bind() -> void {
            auto const& g = ui.global<nexus_ui::ControlInspectState>();
            ui.on_refresh_speed_wave([this] { refresh_speed_wave(ui, rate_tracker); });
            connections_live.store(ui.get_connections_live(), std::memory_order_relaxed);
            ui.on_connections_live_changed([this](bool live) {
                connections_live.store(live, std::memory_order_relaxed);
                // A WS subscription pushes its first snapshot immediately.
                if (live && !ws_live() && supervisor.running()) ui.invoke_refresh_connections();
            });
            g.set_live_rules(rules_model);
            g.set_dns_answers(dns_answers_model);

            g.on_filter_live_rules([this](slint::SharedString q) { apply_rules_filter(std::string_view(q)); });

            g.on_refresh_live_rules([this] {
                bool const en = is_en_ui(ui);
                auto const& cs = ui.global<nexus_ui::ControlInspectState>();
                if (!supervisor.running()) {
                    cs.set_rules_error(slint::SharedString(tr(en, "未连接", "Disconnected")));
                    return;
                }
                cs.set_rules_loading(true);
                cs.set_rules_error(slint::SharedString(""));
                bool posted = worker.post([this, en] {
                    auto rep = http_ctrl.rules();
                    auto parsed = rep.ok ? desktop::parse_rules_json(rep.body) : std::vector<desktop::RuleEntrySnapshot>{};
                    std::string err = rep.ok ? std::string{} : (tr(en, "读取失败: ", "Fetch failed: ") + sanitize_http_error(rep.status_code, rep.body, en));
                    on_ui_thread(weak_ui, [this, parsed = std::move(parsed), err = std::move(err)](auto& s) mutable {
                        auto const& st = s->template global<nexus_ui::ControlInspectState>();
                        st.set_rules_loading(false);
                        st.set_rules_error(slint::SharedString(err));
                        if (err.empty()) {
                            cached_rules = std::move(parsed);
                            apply_rules_filter(std::string_view(st.get_rules_filter()));
                        }
                    });
                });
                if (!posted) cs.set_rules_loading(false);
            });

            g.on_run_dns_query([this] {
                bool const en = is_en_ui(ui);
                auto const& cs = ui.global<nexus_ui::ControlInspectState>();
                std::string name(trim_ascii_ws(std::string_view(cs.get_dns_query_name())));
                std::string qtype(trim_ascii_ws(std::string_view(cs.get_dns_query_type())));
                std::string server(trim_ascii_ws(std::string_view(cs.get_dns_query_server())));
                if (name.empty()) return;
                if (!supervisor.running()) {
                    cs.set_dns_query_error(slint::SharedString(tr(en, "未连接", "Disconnected")));
                    return;
                }
                auto seq = dns_seq.fetch_add(1, std::memory_order_acq_rel) + 1;
                cs.set_dns_query_busy(true);
                cs.set_dns_query_error(slint::SharedString(""));
                bool posted = probe_worker.post([this, seq, en, name = std::move(name), qtype = std::move(qtype), server = std::move(server)] {
                    if (dns_seq.load(std::memory_order_acquire) != seq) return;
                    auto rep = http_ctrl.dns_query(name, qtype.empty() ? "A" : qtype, server);
                    auto res = desktop::parse_dns_query_json(rep.body);
                    if (!rep.ok && res.error.empty()) res.error = sanitize_http_error(rep.status_code, rep.body, en);
                    on_ui_thread(weak_ui, [this, seq, en, ok = rep.ok && res.ok, res = std::move(res)](auto& s) mutable {
                        if (dns_seq.load(std::memory_order_acquire) != seq) return;
                        auto const& st = s->template global<nexus_ui::ControlInspectState>();
                        st.set_dns_query_busy(false);
                        if (!ok) {
                            st.set_dns_query_error(slint::SharedString(res.error.empty() ? tr(en, "查询失败", "Query failed") : res.error));
                            st.set_dns_query_rcode(slint::SharedString(""));
                            st.set_dns_query_elapsed_ms(-1);
                            sync_vector_model(*dns_answers_model, {});
                            return;
                        }
                        st.set_dns_query_error(slint::SharedString(""));
                        st.set_dns_query_rcode(slint::SharedString(res.rcode_name.empty() ? std::to_string(res.rcode) : res.rcode_name));
                        st.set_dns_query_elapsed_ms(static_cast<int>(res.elapsed_ms));
                        st.set_dns_query_ttl(static_cast<int>(res.ttl));
                        std::vector<nexus_ui::DnsAnswerRow> rows;
                        for (auto const& a : res.answers) {
                            rows.push_back({slint::SharedString(a.name), slint::SharedString(a.type),
                                            static_cast<int>(a.ttl), slint::SharedString(a.data)});
                        }
                        sync_vector_model(*dns_answers_model, rows);
                    });
                });
                if (!posted && dns_seq.load(std::memory_order_acquire) == seq) cs.set_dns_query_busy(false);
            });

            g.on_flush_fakeip([this] {
                bool const en = is_en_ui(ui);
                auto const& cs = ui.global<nexus_ui::ControlInspectState>();
                if (!supervisor.running()) { push_toast(ui, tr(en, "未连接", "Disconnected"), "warn"); return; }
                cs.set_cache_action_busy(true);
                bool posted = worker.post([this, en] {
                    auto rep = http_ctrl.flush_fakeip();
                    auto parsed = desktop::parse_fakeip_flush_json(rep.body);
                    bool const ok = rep.ok && parsed.ok;
                    std::string msg = ok
                        ? (en ? std::format("Flushed {} FakeIP", parsed.flushed) : std::format("已刷新 {} 条 FakeIP", parsed.flushed))
                        : (tr(en, "刷新失败: ", "Flush failed: ") + (parsed.error.empty() ? sanitize_http_error(rep.status_code, rep.body, en) : parsed.error));
                    on_ui_thread(weak_ui, [this, ok, msg = std::move(msg)](auto& s) {
                        auto const& st = s->template global<nexus_ui::ControlInspectState>();
                        st.set_cache_action_busy(false); st.set_cache_action_ok(ok);
                        st.set_cache_action_status(slint::SharedString(msg));
                        push_toast(*s, msg, ok ? "success" : "error");
                        (void)tray.notify_if_hidden("Nexus", msg, ok ? desktop::TrayNotificationUrgency::info : desktop::TrayNotificationUrgency::warning);
                    });
                });
                if (!posted) cs.set_cache_action_busy(false);
            });

            g.on_clear_dns_cache([this] {
                bool const en = is_en_ui(ui);
                auto const& cs = ui.global<nexus_ui::ControlInspectState>();
                if (!supervisor.running()) { push_toast(ui, tr(en, "未连接", "Disconnected"), "warn"); return; }
                cs.set_cache_action_busy(true);
                bool posted = worker.post([this, en] {
                    auto rep = http_ctrl.clear_cache("dns");
                    std::string msg = rep.ok ? tr(en, "DNS 缓存已清空", "DNS cache cleared")
                                             : (tr(en, "清空失败: ", "Clear failed: ") + sanitize_http_error(rep.status_code, rep.body, en));
                    on_ui_thread(weak_ui, [this, ok = rep.ok, msg = std::move(msg)](auto& s) {
                        auto const& st = s->template global<nexus_ui::ControlInspectState>();
                        st.set_cache_action_busy(false); st.set_cache_action_ok(ok);
                        st.set_cache_action_status(slint::SharedString(msg));
                        push_toast(*s, msg, ok ? "success" : "error");
                        (void)tray.notify_if_hidden("Nexus", msg, ok ? desktop::TrayNotificationUrgency::info : desktop::TrayNotificationUrgency::warning);
                    });
                });
                if (!posted) cs.set_cache_action_busy(false);
            });

            g.on_probe_visible([this] {
                // Freeze the visible order before the first RTT can reorder the list.
                std::vector<std::string> names;
                auto const& rows = *member_models.sorted;
                auto const n = std::min<std::size_t>(24, rows.row_count());
                names.reserve(n);
                for (std::size_t i = 0; i < n; ++i)
                    if (auto row = rows.row_data(i); row && !row->name.empty()) names.emplace_back(row->name);
                probe_members(std::move(names));
            });
            g.on_probe_member([this](slint::SharedString, slint::SharedString name) {
                if (!name.empty()) probe_members({std::string(name)});
            });

            g.on_toggle_logs_stream([this](bool enabled) {
                logs_stream_enabled.store(enabled, std::memory_order_release);
                if (!ws_live()) sync_log_stream(supervisor.running());
            });

            g.on_copy_tailscale_auth_url([this] {
                bool const en = is_en_ui(ui);
                auto const& cs = ui.global<nexus_ui::ControlInspectState>();
                std::string url(cs.get_tailscale_auth_url());
                if (url.empty()) return;
                worker.post([weak_ui = this->weak_ui, en, url = std::move(url)] {
                    bool copied = copy_text_to_clipboard(url);
                    on_ui_thread(weak_ui, [en, copied](auto& s) {
                        push_toast(*s, copied
                            ? tr(en, "已复制 Tailscale 授权链接，请在浏览器中打开", "Copied Tailscale login URL — open in browser")
                            : tr(en, "复制授权链接失败", "Failed to copy login URL"),
                            copied ? "success" : "warn");
                    });
                });
            });
        }
    };
}
