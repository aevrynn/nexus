// Global Ctrl+K Command Palette & Inline Route/DNS Diagnostic callbacks (Workspace v2 display_name aware).
#pragma once

namespace desktop_ui_helpers {
    struct CommandPaletteController {
        nexus_ui::AppWindow& ui;
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui;
        desktop::AsyncWorker& probe_worker;
        desktop::CoreSupervisor& supervisor;
        desktop::HttpControlClient& http_ctrl;
        WorkspaceUiContext& ws_ctx;
        std::filesystem::path const& config_path;
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups;
        std::function<void()> const& persist_prefs;

        std::shared_ptr<slint::VectorModel<nexus_ui::PaletteItem>> model =
            std::make_shared<slint::VectorModel<nexus_ui::PaletteItem>>();
        std::atomic<std::uint64_t> diag_seq{0};

        static auto latency_tone(int ms, std::string_view state) -> std::string_view {
            if (ms <= 0) return is_timeout_member_state(state) ? "error" : "muted";
            if (ms < 80) return "fast";
            if (ms < 180) return "good";
            if (ms < 350) return "mid";
            return "slow";
        }

        auto build_items(std::string_view raw_query) -> std::vector<nexus_ui::PaletteItem> {
            bool const en = is_en_ui(ui);
            auto q = trim_palette_ws(raw_query);
            bool const cmd_only = !q.empty() && q.front() == '>';
            auto filter_q = cmd_only ? trim_palette_ws(q.substr(1)) : q;

            struct Scored { int score = 0; nexus_ui::PaletteItem item; };
            std::vector<Scored> scored;
            auto cur_mode = std::string(ui.get_outbound_mode());
            auto cur_theme = ui.global<nexus_ui::Theme>().get_preference();
            std::string cur_grp(ui.get_selected_group());
            if (cur_grp.empty() && !cached_groups.empty()) cur_grp = cached_groups.front().tag;
            auto display_group_label = [en](std::string_view tag, std::string_view lbl) -> std::string {
                if (tag == "proxy" || lbl == "Proxy" || lbl == "proxy") {
                    return tr(en, "默认", "Default");
                }
                return std::string(lbl);
            };
            std::string cur_grp_lbl = cur_grp.empty() ? std::string{}
                : display_group_label(cur_grp, desktop::resolve_display_name(ws_ctx.doc, cur_grp, en));
            for (auto const& g : cached_groups) {
                if (g.tag == cur_grp) { cur_grp_lbl = display_group_label(g.tag, g.label()); break; }
            }

            auto consider_action = [&](std::string id, std::string kind, std::string grp, std::string title,
                                       std::string subtitle, std::string badge, std::string tone,
                                       bool active, std::string_view keywords, int base_boost = 0) {
                int s = filter_q.empty() ? (100 + base_boost)
                    : std::max(palette_fuzzy_score(filter_q, title), palette_fuzzy_score(filter_q, keywords));
                if (s < 0) return;
                scored.push_back({s + base_boost, {
                    slint::SharedString(id), slint::SharedString(kind), slint::SharedString(grp),
                    slint::SharedString(title), slint::SharedString(subtitle),
                    slint::SharedString(badge), slint::SharedString(tone), active,
                }});
            };

            std::string const cmd_tag = en ? "CMD" : "命令";
            std::string const nav_tag = en ? "NAV" : "页面";
            std::string const thm_tag = en ? "THEME" : "主题";

            consider_action("mode:rule", "action", cmd_tag, tr(en, "规则模式", "Rule Mode"), "", "", "accent", cur_mode == "rule", "mode rule 规则 分流", 40);
            consider_action("mode:global", "action", cmd_tag, tr(en, "全局模式", "Global Mode"), "", "", "accent", cur_mode == "global", "mode global 全局 代理", 38);
            consider_action("mode:direct", "action", cmd_tag, tr(en, "直连模式", "Direct Mode"), "", "", "emerald", cur_mode == "direct", "mode direct 直连", 36);
            consider_action("toggle:tun", "action", cmd_tag, ui.get_tun_enabled() ? tr(en, "关闭 TUN", "Disable TUN") : tr(en, "开启 TUN", "Enable TUN"),
                            "", ui.get_tun_enabled() ? "ON" : "OFF", ui.get_tun_enabled() ? "emerald" : "muted", ui.get_tun_enabled(), "tun 接管", 34);
            consider_action("toggle:sysproxy", "action", cmd_tag, ui.get_system_proxy_enabled() ? tr(en, "关闭系统代理", "Disable Proxy") : tr(en, "开启系统代理", "Enable Proxy"),
                            "", ui.get_system_proxy_enabled() ? "ON" : "OFF", ui.get_system_proxy_enabled() ? "emerald" : "muted", ui.get_system_proxy_enabled(), "system proxy 系统代理", 32);
            consider_action("probe:group", "action", cmd_tag, tr(en, "测速", "Probe"), cur_grp_lbl, "", "accent", false, "probe latency 测速", 30);
            consider_action("flush:fakeip", "action", cmd_tag, tr(en, "刷新 FakeIP", "Flush FakeIP"), "", "", "muted", false, "flush fakeip", 28);
            consider_action("flush:dns", "action", cmd_tag, tr(en, "清空 DNS 缓存", "Clear DNS Cache"), "", "", "muted", false, "clear dns cache", 26);
            consider_action("reload", "action", cmd_tag, tr(en, "重载配置", "Reload Config"), "", "Ctrl+R", "muted", false, "reload 重载", 24);
            consider_action("restart", "action", cmd_tag, tr(en, "重启服务", "Restart"), "",
                            ui.global<nexus_ui::ControlInspectState>().get_restart_required() ? tr(en, "需重启", "Pending") : "",
                            ui.global<nexus_ui::ControlInspectState>().get_restart_required() ? "mid" : "muted", false, "restart 重启", 23);
            consider_action("open:rules", "action", cmd_tag, tr(en, "规则诊断", "Rule Test"), "", "Ctrl+Shift+R", "muted", false, "rules explain 诊断", 22);
            consider_action("open:outbound", "action", cmd_tag, tr(en, "新建出站", "New Outbound"), "", "", "accent", false, "add outbound node endpoint 新建 出站 端点", 20);

            consider_action("theme:obsidian", "theme", thm_tag, tr(en, "深色", "Dark"), "", "", "muted", cur_theme == nexus_ui::ThemePreference::Obsidian, "theme dark 深色", 10);
            consider_action("theme:paper", "theme", thm_tag, tr(en, "浅色", "Light"), "", "", "muted", cur_theme == nexus_ui::ThemePreference::Paper, "theme light 浅色", 9);
            consider_action("theme:amber", "theme", thm_tag, tr(en, "琥珀", "Amber"), "", "", "mid", cur_theme == nexus_ui::ThemePreference::Amber, "theme amber 琥珀", 8);
            consider_action("theme:system", "theme", thm_tag, tr(en, "跟随系统", "System"), "", "", "muted", cur_theme == nexus_ui::ThemePreference::System, "theme system 跟随系统", 7);

            consider_action("tab:0", "nav", nav_tag, tr(en, "概览", "Overview"), "", "Ctrl+1", "muted", ui.get_active_tab() == 0, "overview dashboard 概览 仪表盘", 5);
            consider_action("tab:1", "nav", nav_tag, tr(en, "出站", "Outbounds"), "", "Ctrl+2", "muted", ui.get_active_tab() == 1, "outbounds proxies groups endpoints subscriptions 出站 策略组 端点 订阅", 5);
            consider_action("tab:2", "nav", nav_tag, tr(en, "入站", "Inbounds"), "", "Ctrl+3", "muted", ui.get_active_tab() == 2, "inbounds tun mixed http socks 入站", 4);
            consider_action("tab:3", "nav", nav_tag, tr(en, "路由", "Routing"), "", "Ctrl+4", "muted", ui.get_active_tab() == 3, "routing rules schemes 路由 方案 规则", 4);
            consider_action("tab:4", "nav", nav_tag, "DNS", "", "Ctrl+5", "muted", ui.get_active_tab() == 4, "dns fakeip resolver 解析", 4);
            consider_action("tab:5", "nav", nav_tag, tr(en, "连接", "Connections"), "", "Ctrl+6", "muted", ui.get_active_tab() == 5, "connections 连接", 4);
            consider_action("tab:6", "nav", nav_tag, tr(en, "日志", "Logs"), "", "Ctrl+7", "muted", ui.get_active_tab() == 6, "logs 日志", 4);
            consider_action("tab:7", "nav", nav_tag, tr(en, "设置", "Settings"), "", "Ctrl+8", "muted", ui.get_active_tab() == 7, "settings sync storage 设置 同步 存储", 4);

            if (!cmd_only) {
                bool const multi_group = cached_groups.size() > 1;
                for (auto const& g : cached_groups) {
                    bool const is_cur_grp = (g.tag == cur_grp);
                    std::string g_lbl = display_group_label(g.tag, g.label());
                    std::string row_grp = multi_group ? g_lbl : std::string{};
                    int shown_in_empty = 0;
                    for (auto const& m : g.members) {
                        if (filter_q.empty()) {
                            if (!is_cur_grp || shown_in_empty >= 6) continue;
                            ++shown_in_empty;
                        }
                        std::string m_lbl(m.label());
                        int ms = effective_node_latency(m);
                        int s = filter_q.empty() ? (m.selected ? 160 : 120)
                            : std::max(palette_fuzzy_score(filter_q, m_lbl),
                                       palette_fuzzy_score(filter_q, g_lbl + " " + m.name));
                        if (s < 0) continue;
                        std::string badge = ms > 0 ? std::format("{} ms", ms) : (ms == 0 ? tr(en, "超时", "Timeout") : "--");
                        scored.push_back({s + (is_cur_grp ? 25 : 0) + (m.selected ? 15 : 0), {
                            slint::SharedString(g.tag + "::" + m.name),
                            slint::SharedString("node"),
                            slint::SharedString(row_grp),
                            slint::SharedString(m_lbl),
                            slint::SharedString(""),
                            slint::SharedString(badge),
                            slint::SharedString(latency_tone(ms, m.state)),
                            m.selected,
                        }});
                    }
                }
            }

            std::ranges::stable_sort(scored, [](auto const& a, auto const& b) { return a.score > b.score; });
            std::vector<nexus_ui::PaletteItem> out;
            std::size_t const cap = std::min<std::size_t>(scored.size(), 24);
            out.reserve(cap);
            for (std::size_t i = 0; i < cap; ++i) out.push_back(std::move(scored[i].item));
            return out;
        }

        auto refresh_list(std::string_view q) -> void {
            sync_vector_model(*model, build_items(q));
            auto const& ps = ui.global<nexus_ui::CommandPaletteState>();
            ps.set_selected_index(0);
            if (!looks_like_domain_query(q)) {
                diag_seq.fetch_add(1, std::memory_order_acq_rel);
                ps.set_diag_active(false);
                ps.set_diag_busy(false);
            }
        }

        auto run_domain_diag(std::string_view raw_query) -> void {
            auto const& ps = ui.global<nexus_ui::CommandPaletteState>();
            if (!looks_like_domain_query(raw_query)) {
                diag_seq.fetch_add(1, std::memory_order_acq_rel);
                ps.set_diag_active(false); ps.set_diag_busy(false);
                return;
            }
            auto domain = normalize_domain_candidate(raw_query);
            auto seq = diag_seq.fetch_add(1, std::memory_order_acq_rel) + 1;
            bool const en = is_en_ui(ui);
            bool const core_up = supervisor.running();
            auto doc_snap = ws_ctx.doc;
            auto host_snap = ws_ctx.host;
            auto active_id = resolve_effective_active_target(ws_ctx);
            auto const data_dir = ws_ctx.paths.data_dir;

            ps.set_diag_active(true); ps.set_diag_busy(true);
            ps.set_diag_domain(slint::SharedString(domain));
            ps.set_diag_rule(slint::SharedString("")); ps.set_diag_outbound(slint::SharedString(""));
            ps.set_diag_dns_ip(slint::SharedString("")); ps.set_diag_dns_rcode(slint::SharedString(""));
            ps.set_diag_dns_ttl(-1);
            ps.set_diag_dns_fakeip(false); ps.set_diag_latency_ms(-1);
            ps.set_diag_note(slint::SharedString(core_up ? "" : tr(en, "静态匹配", "Static match")));
            ps.set_diag_error(slint::SharedString(""));

            bool posted = probe_worker.post([this, seq, en, core_up, data_dir, domain = std::move(domain),
                                             doc_snap = std::move(doc_snap), host_snap = std::move(host_snap),
                                             active_id = std::move(active_id)] {
                if (diag_seq.load(std::memory_order_acquire) != seq) return;
                auto const tmp_root = data_dir / "runtime" / (".palette-explain-" + std::to_string(seq));
                auto const tmp_secrets = tmp_root / "secrets";
                auto const draft = tmp_root / "explain.kdl";
                struct TmpCleanup {
                    std::filesystem::path dir;
                    ~TmpCleanup() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
                } cleanup{tmp_root};
                { std::error_code ec; std::filesystem::create_directories(tmp_secrets, ec); }
                bool use_draft = false;
                auto composed = compose_workspace_v2(
                    tmp_root, supervisor.binary_path(), tmp_secrets, doc_snap, host_snap, active_id, {}, en);
                if (composed && write_file_atomic(draft, composed->kdl)) use_draft = true;
                if (diag_seq.load(std::memory_order_acquire) != seq) return;
                auto const eff_inb = select_active_inbound_tag(host_snap);
                auto explain = supervisor.explain_rule(use_draft ? draft : config_path, eff_inb, "tcp", domain + ":443", "");

                auto summary = explain.ok ? parse_explain_summary(explain.message) : ExplainSummary{};
                if (!summary.outbound.empty()) {
                    summary.outbound = desktop::resolve_display_name(doc_snap, summary.outbound, en);
                    if (summary.outbound == "Proxy" || summary.outbound == "proxy") {
                        summary.outbound = tr(en, "默认", "Default");
                    }
                }
                std::string dns_ip, dns_rcode;
                bool dns_fakeip = false;
                int dns_ms = -1;
                int dns_ttl = -1;
                if (core_up) {
                    if (diag_seq.load(std::memory_order_acquire) != seq) return;
                    if (auto rep = http_ctrl.dns_query(domain, "A", ""); rep.ok) {
                        if (auto parsed = desktop::parse_dns_query_json(rep.body); parsed.ok) {
                            dns_rcode = parsed.rcode_name.empty() ? std::to_string(parsed.rcode) : parsed.rcode_name;
                            dns_ms = static_cast<int>(parsed.elapsed_ms);
                            if (parsed.ttl > 0) dns_ttl = static_cast<int>(parsed.ttl);
                            if (!parsed.answers.empty()) {
                                dns_ip = parsed.answers.front().data;
                                if (dns_ttl < 0 && parsed.answers.front().ttl > 0) {
                                    dns_ttl = static_cast<int>(parsed.answers.front().ttl);
                                }
                                dns_fakeip = is_fakeip_address(dns_ip);
                            }
                        }
                    }
                }
                std::string err = (!explain.ok && dns_ip.empty() && dns_rcode.empty()) ? explain.message : std::string{};
                on_ui_thread(weak_ui, [this, seq, explain_ok = explain.ok, summary = std::move(summary),
                                       dns_ip = std::move(dns_ip), dns_rcode = std::move(dns_rcode),
                                       dns_fakeip, dns_ms, dns_ttl, err = std::move(err)](auto& s) {
                    if (diag_seq.load(std::memory_order_acquire) != seq) return;
                    auto const& st = s->template global<nexus_ui::CommandPaletteState>();
                    st.set_diag_busy(false);
                    st.set_diag_rule(slint::SharedString(summary.rule));
                    st.set_diag_outbound(slint::SharedString(summary.outbound));
                    st.set_diag_dns_ip(slint::SharedString(dns_ip));
                    st.set_diag_dns_rcode(slint::SharedString(dns_rcode));
                    st.set_diag_dns_ttl(dns_ttl);
                    st.set_diag_dns_fakeip(dns_fakeip);
                    st.set_diag_latency_ms(dns_ms);
                    st.set_diag_error(slint::SharedString(err));
                    if (explain_ok) {
                        auto const& cs = s->template global<nexus_ui::ControlInspectState>();
                        cs.set_matched_rule_index(summary.rule_index);
                        cs.set_matched_rule_summary(slint::SharedString(summary.rule));
                    }
                });
            });
            if (!posted) ps.set_diag_busy(false);
        }

        auto bind() -> void {
            auto const& ps = ui.global<nexus_ui::CommandPaletteState>();
            ps.set_items(model);
            ps.on_opened([this] { refresh_list(std::string_view(ui.global<nexus_ui::CommandPaletteState>().get_query())); });
            ps.on_query_changed([this](slint::SharedString q) { refresh_list(std::string_view(q)); });
            ps.on_run_domain_diag([this](slint::SharedString q) { run_domain_diag(std::string_view(q)); });
            ps.on_create_rule_for_domain([this](slint::SharedString dom) {
                ui.global<nexus_ui::CommandPaletteState>().invoke_close_palette();
                ui.set_route_rule_kind(slint::SharedString("domain-suffix"));
                ui.set_route_match_value(dom);
                ui.set_route_rule_action(slint::SharedString("route"));
                ui.set_rule_modal_tab(0);
                ui.set_rule_modal_open(true);
            });
            ps.on_flush_fakeip_requested([this] { ui.global<nexus_ui::ControlInspectState>().invoke_flush_fakeip(); });
            ps.on_execute_item([this](slint::SharedString kind_s, slint::SharedString id_s) {
                std::string_view kind(kind_s), id(id_s);
                ui.global<nexus_ui::CommandPaletteState>().invoke_close_palette();
                if (kind == "node") {
                    if (auto sep = id.find("::"); sep != std::string_view::npos) {
                        ui.invoke_select_member(slint::SharedString(id.substr(0, sep)), slint::SharedString(id.substr(sep + 2)));
                    }
                    return;
                }
                if (kind == "theme") {
                    auto const& th = ui.global<nexus_ui::Theme>();
                    if (id == "theme:obsidian") th.invoke_apply_preference(nexus_ui::ThemePreference::Obsidian);
                    else if (id == "theme:paper") th.invoke_apply_preference(nexus_ui::ThemePreference::Paper);
                    else if (id == "theme:amber") th.invoke_apply_preference(nexus_ui::ThemePreference::Amber);
                    else th.invoke_apply_preference(nexus_ui::ThemePreference::System);
                    if (persist_prefs) persist_prefs();
                    return;
                }
                if (kind == "nav" && id.starts_with("tab:") && id.size() == 5) {
                    int tab = id[4] - '0';
                    ui.set_active_tab(tab);
                    if (tab == 1) { ui.invoke_refresh_groups(); ui.invoke_refresh_profiles(); }
                    else if (tab == 2 || tab == 3 || tab == 4) ui.invoke_refresh_profiles();
                    else if (tab == 5) ui.invoke_refresh_connections();
                    else if (tab == 6) ui.invoke_refresh_logs();
                    return;
                }
                if (id == "mode:rule") ui.invoke_switch_outbound_mode(slint::SharedString("rule"));
                else if (id == "mode:global") ui.invoke_switch_outbound_mode(slint::SharedString("global"));
                else if (id == "mode:direct") ui.invoke_switch_outbound_mode(slint::SharedString("direct"));
                else if (id == "toggle:tun") ui.invoke_toggle_tun(!ui.get_tun_enabled());
                else if (id == "toggle:sysproxy") ui.invoke_toggle_system_proxy(!ui.get_system_proxy_enabled());
                else if (id == "probe:group") { if (auto g = ui.get_selected_group(); !g.empty()) ui.invoke_probe_group(g); }
                else if (id == "flush:fakeip") ui.global<nexus_ui::ControlInspectState>().invoke_flush_fakeip();
                else if (id == "flush:dns") ui.global<nexus_ui::ControlInspectState>().invoke_clear_dns_cache();
                else if (id == "reload") ui.invoke_reload_config();
                else if (id == "restart") ui.global<nexus_ui::ControlInspectState>().invoke_restart_core();
                else if (id == "open:rules") { ui.set_outbound_modal_open(false); ui.set_rule_modal_tab(2); ui.set_rule_modal_open(true); }
                else if (id == "open:outbound") {
                    ui.global<nexus_ui::WorkspaceState>().invoke_request_new_outbound();
                    ui.set_rule_modal_open(false); ui.set_outbound_modal_open(true);
                }
            });
        }
    };
}
