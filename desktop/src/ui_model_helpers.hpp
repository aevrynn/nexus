// Connection formatting, live Slint model pipelines, & tray snapshot builders for desktop/src/main.cpp.
#pragma once

namespace desktop_ui_helpers {
    inline auto lower_ascii(std::string_view s) -> std::string {
        std::string out;
        out.reserve(s.size());
        for (unsigned char c : s) out.push_back(static_cast<char>(fold_ascii(c)));
        return out;
    }

    template <typename T>
    inline auto sync_vector_model(slint::VectorModel<T>& model, std::vector<T> const& next) -> void {
        auto const cur_n = model.row_count();
        auto const next_n = next.size();
        auto const common = std::min(cur_n, next_n);
        for (std::size_t i = 0; i < common; ++i) {
            if constexpr (requires(T const& a, T const& b) { a == b; }) {
                if (auto cur = model.row_data(i); cur && *cur == next[i]) continue;
            }
            model.set_row_data(i, next[i]);
        }
        for (std::size_t i = common; i < next_n; ++i) model.push_back(next[i]);
        for (std::size_t i = cur_n; i > next_n; --i) model.erase(i - 1);
    }

    inline auto is_timeout_member_item(nexus_ui::OutboundMemberItem const& m) noexcept -> bool {
        return m.latency_ms <= 0 && is_timeout_member_state(std::string_view(m.state));
    }

    inline auto member_sort_label(nexus_ui::OutboundMemberItem const& m) noexcept -> std::string_view {
        return m.display_name.empty() ? std::string_view(m.name) : std::string_view(m.display_name);
    }

    // Slint 1.19 live FilterModel + SortModel pipeline for proxy group members
    struct MemberModelPipeline {
        desktop::OutboundLabels labels;
        std::shared_ptr<slint::VectorModel<nexus_ui::OutboundMemberItem>> raw =
            std::make_shared<slint::VectorModel<nexus_ui::OutboundMemberItem>>();
        std::shared_ptr<std::string> filter_lc = std::make_shared<std::string>();
        std::shared_ptr<std::string> sort_mode = std::make_shared<std::string>("default");
        std::shared_ptr<bool> pinned_only = std::make_shared<bool>(false);
        std::shared_ptr<bool> hide_timeout = std::make_shared<bool>(false);
        std::shared_ptr<slint::FilterModel<nexus_ui::OutboundMemberItem>> filtered;
        std::shared_ptr<slint::SortModel<nexus_ui::OutboundMemberItem>> sorted;

        MemberModelPipeline() {
            auto f_lc = filter_lc;
            auto h_to = hide_timeout;
            filtered = std::make_shared<slint::FilterModel<nexus_ui::OutboundMemberItem>>(
                raw, [f_lc, h_to, pins = pinned_only](nexus_ui::OutboundMemberItem const& m) {
                    if ((*pins && !m.pinned) || (*h_to && is_timeout_member_item(m))) return false;
                    if (f_lc->empty()) return true;
                    return contains_folded(std::string_view(m.name), *f_lc)
                        || contains_folded(std::string_view(m.display_name), *f_lc)
                        || contains_folded(std::string_view(m.proto_badge), *f_lc)
                        || contains_folded(std::string_view(m.state), *f_lc);
                });
            auto s_mode = sort_mode;
            sorted = std::make_shared<slint::SortModel<nexus_ui::OutboundMemberItem>>(
                filtered, [s_mode](nexus_ui::OutboundMemberItem const& a, nexus_ui::OutboundMemberItem const& b) {
                    if (a.pinned != b.pinned) return a.pinned > b.pinned;
                    if (*s_mode == "latency") {
                        bool ha = a.latency_ms > 0, hb = b.latency_ms > 0;
                        if (ha != hb) return ha > hb;
                        if (ha && a.latency_ms != b.latency_ms) return a.latency_ms < b.latency_ms;
                        return label_before(member_sort_label(a), member_sort_label(b));
                    }
                    if (*s_mode == "name") return label_before(member_sort_label(a), member_sort_label(b));
                    return false;
                });
        }

        auto replace(std::vector<nexus_ui::OutboundMemberItem> const& items, std::string_view filter, std::string_view sort) -> void {
            auto next_filter = lower_ascii(filter);
            std::string next_sort = sort.empty() ? "default" : std::string(sort);
            bool const filter_changed = (*filter_lc != next_filter);
            bool const sort_changed = (*sort_mode != next_sort);
            *filter_lc = std::move(next_filter);
            *sort_mode = std::move(next_sort);
            sync_vector_model(*raw, items);
            if (filter_changed) filtered->reset();
            if (sort_changed) sorted->reset();
        }
        auto set_filter(std::string_view filter) -> void {
            auto next = lower_ascii(filter);
            if (next != *filter_lc) { *filter_lc = std::move(next); filtered->reset(); }
        }
        auto set_pinned_only(bool value) -> void { if (std::exchange(*pinned_only, value) != value) filtered->reset(); }
        auto set_sort(std::string_view sort) -> void { *sort_mode = sort.empty() ? "default" : std::string(sort); sorted->reset(); }
        auto set_hide_timeout(bool hide) -> void { *hide_timeout = hide; filtered->reset(); }
    };

    inline auto format_duration_human(std::uint64_t ms) -> std::string {
        if (ms == 0) return {};
        if (ms < 1000) return std::format("{} ms", ms);
        if (ms < 60'000) return std::format("{:.1f} s", static_cast<double>(ms) / 1000.0);
        auto total_sec = ms / 1000;
        if (total_sec < 3600) return std::format("{}m {}s", total_sec / 60, total_sec % 60);
        auto total_min = total_sec / 60;
        if (total_min < 1440) return std::format("{}h {}m", total_min / 60, total_min % 60);
        auto total_hr = total_min / 60;
        return std::format("{}d {}h", total_hr / 24, total_hr % 24);
    }

    inline auto format_connection_detail(desktop::ActiveConnectionSnapshot const& c, bool is_en = false) -> std::string {
        auto inb = c.inbound.empty() ? std::string_view(c.protocol) : std::string_view(c.inbound);
        auto src = c.source.empty() ? std::string_view("-") : std::string_view(c.source);
        auto dst = c.target.empty() ? std::format(":{}", c.destination_port) : c.target;
        auto outb_lbl = c.outbound_label();
        auto outb = outb_lbl.empty() ? std::string_view(c.path) : outb_lbl;
        auto mode = c.route_mode.empty() ? std::string_view("-") : std::string_view(c.route_mode);
        auto rule = c.route_rule.empty() ? std::string_view("-") : std::string_view(c.route_rule);
        auto proc = c.process_path.empty() ? std::string_view("-") : std::string_view(c.process_path);
        if (is_en) {
            return std::format("#{} [{}] {} → {} · Outbound: {} · Mode: {} · Rule: {} · Duration: {}ms · Process: {}",
                c.id, inb, src, dst, outb, mode, rule, c.duration_ms, proc);
        }
        return std::format("#{} [{}] {} → {} · 出站: {} · 模式: {} · 规则: {} · 耗时: {}ms · 进程: {}",
            c.id, inb, src, dst, outb, mode, rule, c.duration_ms, proc);
    }

    struct ConnectionCounts {
        std::vector<std::uint64_t> closable_ids;
        int filtered_udp = 0, filtered_direct = 0;
    };

    inline auto build_ui_connection_items(
        std::vector<desktop::ActiveConnectionSnapshot> const& parsed,
        std::string filter,
        int route_filter, ConnectionCounts& counts) -> std::vector<nexus_ui::ActiveConnectionItem> {
        filter = lower_ascii(filter);
        std::vector<desktop::ActiveConnectionSnapshot const*> matched;
        matched.reserve(parsed.size());
        double max_bytes = 0.0;
        for (auto const& c : parsed) {
            bool const is_direct = c.is_direct();
            if (route_filter == 1 && is_direct) continue;
            if (route_filter == 2 && !is_direct) continue;
            if (!filter.empty()) {
                auto ob_disp = c.outbound_label();
                auto hay = std::format("{} {} {} {} {} {} {} {} {} {} {}",
                    c.id, c.protocol, c.path, c.outbound, ob_disp, c.target, c.route_rule, c.process_path, c.destination_port, c.source, c.inbound);
                if (!contains_folded(hay, filter)) continue;
            }
            double total = static_cast<double>(c.upload_bytes) + static_cast<double>(c.download_bytes);
            if (total > max_bytes) max_bytes = total;
            if (c.can_close && c.id) counts.closable_ids.push_back(c.id);
            counts.filtered_udp += c.is_datagram();
            counts.filtered_direct += is_direct;
            matched.push_back(&c);
        }
        std::vector<nexus_ui::ActiveConnectionItem> items;
        items.reserve(matched.size());
        for (auto const* cp : matched) {
            auto const& c = *cp;
            auto ob_disp = c.outbound_label();
            double total = static_cast<double>(c.upload_bytes) + static_cast<double>(c.download_bytes);
            float ratio = total > 0.0 ? static_cast<float>(std::clamp(static_cast<double>(c.upload_bytes) / total, 0.0, 1.0)) : 0.0f;
            float scale = compute_traffic_scale(total, max_bytes);
            items.push_back({
                slint::SharedString(std::to_string(c.id)),
                slint::SharedString(c.protocol),
                slint::SharedString(c.path),
                slint::SharedString(c.target),
                slint::SharedString(c.inbound),
                slint::SharedString(c.outbound),
                slint::SharedString(ob_disp.empty() ? std::string_view(c.path) : ob_disp),
                slint::SharedString(c.route_rule),
                slint::SharedString(c.process_path),
                slint::SharedString(c.source),
                slint::SharedString(format_duration_human(c.duration_ms)),
                static_cast<int>(c.destination_port),
                slint::SharedString(format_bytes_human(c.upload_bytes)),
                slint::SharedString(format_bytes_human(c.download_bytes)),
                ratio,
                scale,
                total > 0.0,
                c.can_close,
            });
        }
        return items;
    }

    struct ConnectionsModelPipeline {
        std::shared_ptr<slint::VectorModel<nexus_ui::ActiveConnectionItem>> model =
            std::make_shared<slint::VectorModel<nexus_ui::ActiveConnectionItem>>();
        std::vector<desktop::ActiveConnectionSnapshot> raw;
        std::string filter;
        int route_filter = 0;
        std::uint64_t selected_id = 0;
        ConnectionCounts counts;
        struct ClosePlan {
            bool all;
            std::vector<std::uint64_t> ids;
        };
        std::optional<ClosePlan> pending_close;


        auto sync_selected_to_ui(nexus_ui::AppWindow& ui) const -> void {
            auto const& cs = ui.global<nexus_ui::ControlInspectState>();
            cs.set_conn_closable_count(static_cast<int>(counts.closable_ids.size()));
            cs.set_filtered_udp_count(counts.filtered_udp);
            cs.set_filtered_direct_count(counts.filtered_direct);
            if (!selected_id) {
                if (!cs.get_live_conn_id().empty()) cs.set_live_conn_id(slint::SharedString(""));
                return;
            }
            for (auto const& c : raw) {
                if (c.id != selected_id) continue;
                double total = static_cast<double>(c.upload_bytes) + static_cast<double>(c.download_bytes);
                float ratio = total > 0.0 ? static_cast<float>(std::clamp(static_cast<double>(c.upload_bytes) / total, 0.0, 1.0)) : 0.0f;
                cs.set_live_conn_id(slint::SharedString(std::to_string(selected_id)));
                cs.set_live_conn_can_close(c.can_close);
                cs.set_live_conn_duration(slint::SharedString(format_duration_human(c.duration_ms)));
                cs.set_live_conn_upload(slint::SharedString(format_bytes_human(c.upload_bytes)));
                cs.set_live_conn_download(slint::SharedString(format_bytes_human(c.download_bytes)));
                cs.set_live_conn_up_ratio(ratio);
                cs.set_live_conn_has_traffic(total > 0.0);
                return;
            }
            cs.set_live_conn_id(slint::SharedString(""));
        }

        auto apply() -> void {
            counts = {};
            sync_vector_model(*model, build_ui_connection_items(raw, filter, route_filter, counts));
        }
        auto replace(std::vector<desktop::ActiveConnectionSnapshot> next) -> void {
            if (raw == next) return;
            raw = std::move(next);
            apply();
        }
        auto set_filter(std::string q) -> void { if (filter != q) { filter = std::move(q); apply(); } }
        auto set_route_filter(int rf) -> void { if (route_filter != rf) { route_filter = rf; apply(); } }
        auto clear() -> void { pending_close.reset(); raw.clear(); selected_id = 0; apply(); }
    };

    struct LogsModelPipeline {
        static constexpr std::size_t kMaxLogs = 400;
        std::shared_ptr<slint::VectorModel<nexus_ui::LogLineItem>> model =
            std::make_shared<slint::VectorModel<nexus_ui::LogLineItem>>();
        std::deque<desktop::LogEntrySnapshot> raw;
        std::string sev_filter = "all";
        std::string domain_filter = "all";
        std::string search_lc;

        [[nodiscard]] auto matches(desktop::LogEntrySnapshot const& e) const -> bool {
            if (sev_filter != "all") {
                if (sev_filter == "debug") {
                    if (e.level != "debug" && e.level != "trace") return false;
                } else if (e.level != sev_filter) {
                    return false;
                }
            }
            if (!domain_filter.empty() && domain_filter != "all" && e.domain != domain_filter) return false;
            if (!search_lc.empty()) {
                if (search_lc.contains(' ')) {
                    if (!contains_folded(e.domain + " " + e.message, search_lc)) return false;
                } else if (!contains_folded(e.domain, search_lc) && !contains_folded(e.message, search_lc)) return false;
            }
            return true;
        }
        auto apply() -> void {
            std::vector<nexus_ui::LogLineItem> out;
            out.reserve(raw.size());
            for (auto const& e : raw) {
                if (matches(e)) out.push_back({slint::SharedString(e.level), slint::SharedString(e.domain), slint::SharedString(e.message)});
            }
            sync_vector_model(*model, out);
        }
        auto replace(std::vector<desktop::LogEntrySnapshot> entries) -> void {
            if (entries.size() > kMaxLogs) entries.erase(entries.begin(), entries.end() - static_cast<std::ptrdiff_t>(kMaxLogs));
            raw.assign(std::make_move_iterator(entries.begin()), std::make_move_iterator(entries.end()));
            apply();
        }
        auto append_live(desktop::LogEntrySnapshot entry) -> void {
            if (!raw.empty() && entry.seq > 0 && raw.back().seq >= entry.seq) return;
            raw.push_back(std::move(entry));
            while (raw.size() > kMaxLogs) {
                bool const evicted_visible = matches(raw.front());
                raw.pop_front();
                if (evicted_visible && model->row_count() > 0) model->erase(0);
            }
            if (matches(raw.back())) {
                model->push_back({slint::SharedString(raw.back().level), slint::SharedString(raw.back().domain), slint::SharedString(raw.back().message)});
            }
        }
        auto set_sev_filter(std::string sev) -> void { sev_filter = std::move(sev); apply(); }
        auto set_domain_filter(std::string dom) -> void { domain_filter = std::move(dom); apply(); }
        auto set_search(std::string_view q) -> void { search_lc = lower_ascii(q); apply(); }
        auto clear() -> void { raw.clear(); sync_vector_model(*model, {}); }
    };

    inline auto extract_group_pins(
        std::string_view group_tag,
        std::unordered_set<std::string> const* pinned_members) -> std::unordered_set<std::string> {
        std::unordered_set<std::string> group_pins;
        if (!pinned_members || group_tag.empty()) return group_pins;
        std::string prefix = std::string(group_tag) + "::";
        for (auto const& k : *pinned_members) {
            if (k.starts_with(prefix)) group_pins.insert(k.substr(prefix.size()));
        }
        return group_pins;
    }

    inline auto build_proxy_env_from_inbounds(desktop::CoexistingInbounds const& inb) -> std::string {
        std::string http_host = "127.0.0.1", socks_host;
        std::uint16_t http_port = 0, socks_port = 0;
        if (inb.http.enabled && inb.http.port > 0) { http_host = inb.http.host; http_port = inb.http.port; }
        else if (inb.mixed.enabled && inb.mixed.port > 0) { http_host = inb.mixed.host; http_port = inb.mixed.port; }
        if (inb.socks5.enabled && inb.socks5.port > 0) { socks_host = inb.socks5.host; socks_port = inb.socks5.port; }
        else if (inb.mixed.enabled && inb.mixed.port > 0) { socks_host = inb.mixed.host; socks_port = inb.mixed.port; }
        return desktop::build_proxy_export_command(http_host, http_port, socks_port, socks_host);
    }

    inline auto build_tray_snapshot(
        nexus_ui::AppWindow const& ui,
        desktop::CoreSupervisor const& supervisor,
        std::vector<desktop::OutboundGroupSnapshot> const& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        desktop::WorkspaceDocument const& workspace_doc,
        desktop::OutboundLabels const& labels,
        std::string_view active_outbound_id,
        desktop::CoexistingInbounds const& inbounds,
        bool window_visible,
        bool is_en) -> desktop::TraySnapshot {
        desktop::TraySnapshot snap{};
        bool running = supervisor.running();
        bool tun = ui.get_tun_enabled();
        int active_lat = ui.get_active_node_latency_ms();
        std::string active_node(ui.get_active_node());
        auto const& cs = ui.global<nexus_ui::ControlInspectState>();
        bool comp_degraded = cs.get_runtime_health_available() &&
            (!cs.get_listeners_healthy() || !cs.get_dns_healthy() || !cs.get_tun_healthy() || !cs.get_endpoints_healthy());
        bool degraded = running && (!std::string_view(ui.get_core_error_message()).empty()
            || comp_degraded || (!active_node.empty() && active_lat == 0));

        snap.state = !running ? desktop::TrayState::offline
            : degraded ? desktop::TrayState::degraded
            : tun ? desktop::TrayState::tun_active
            : desktop::TrayState::running;
        snap.core_running = running;
        snap.window_visible = window_visible;
        snap.system_proxy_enabled = ui.get_system_proxy_enabled();
        snap.tun_enabled = tun;
        snap.is_en = is_en;
        snap.show_nodes = ui.get_tray_show_nodes();
        snap.show_speed = ui.get_tray_show_speed();
        snap.click_action = std::string(ui.get_tray_click_action());
        snap.outbound_mode = std::string(ui.get_outbound_mode());
        snap.active_group = std::string(ui.get_selected_group());
        snap.active_node = std::move(active_node);
        if (active_lat > 0) snap.active_latency = std::format("{}ms", active_lat);
        else if (active_lat == 0 && running) snap.active_latency = is_en ? "timeout" : "超时";
        snap.download_rate = std::string(ui.get_download_rate());
        snap.upload_rate = std::string(ui.get_upload_rate());
        snap.proxy_export_cmd = build_proxy_env_from_inbounds(inbounds);

        if (snap.show_nodes && !cached_groups.empty()) {
            std::string_view grp_tag = snap.active_group.empty()
                ? std::string_view(cached_groups.front().tag) : std::string_view(snap.active_group);
            for (auto const& g : cached_groups) {
                if (g.tag != grp_tag) continue;
                auto group_pins = extract_group_pins(g.tag, &pinned_members);
                auto picked = desktop::pick_quick_nodes(g.members, group_pins, 8);
                snap.quick_nodes.reserve(picked.size());
                for (auto const& m : picked) {
                    std::string lat_lbl = m.latency_ms > 0 ? std::format("{}ms", m.latency_ms)
                        : (m.state == "down" || m.state == "timeout" || m.state == "unreachable" || m.state == "error" || m.state == "failed")
                            ? (is_en ? "timeout" : "超时") : "--";
                    snap.quick_nodes.push_back({g.tag, m.name, std::move(lat_lbl), m.selected, std::string(labels.label(m.name, m.display_name))});
                }
                break;
            }
        }

        snap.profiles.reserve(workspace_doc.outbounds.size());
        for (auto const& ob : workspace_doc.outbounds) {
            snap.profiles.push_back({ob.id, std::string(labels.label(ob)), ob.id == active_outbound_id});
        }
        return snap;
    }
}
