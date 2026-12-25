// Workspace v2 UI state synchronization, Storage paths sync, Core composer input staging, & offline group view.
#pragma once

#include "workspace_ui_helpers.hpp"
#include "workspace_persist_guard.hpp"
#include "workspace_staging_guards.hpp"
#include "workspace_ui_context.hpp"

namespace desktop_ui_helpers {

    inline auto has_any_enabled_inbound(desktop::DesktopHostConfig const& h) -> bool {
        return desktop::has_enabled_canonical_inbound(h);
    }

    inline auto select_active_inbound_tag(desktop::DesktopHostConfig const& h, std::string_view preferred = {}) -> std::string {
        return desktop::select_canonical_inbound_tag(h, preferred);
    }

    inline auto persist_workspace_db(WorkspaceUiContext& ctx) -> bool {
        return ctx.db && ctx.db->save_workspace(ctx.doc).has_value();
    }

    inline auto persist_host_db(WorkspaceUiContext& ctx) -> bool {
        return ctx.db && desktop::save_host_config_to_db(*ctx.db, ctx.secrets_dir, ctx.host);
    }

    inline auto persist_telemetry_db(WorkspaceUiContext& ctx) -> bool {
        return ctx.db && ctx.db->save_telemetry(ctx.telemetry).has_value();
    }

    inline auto next_temp_runtime_path(std::filesystem::path const& data_dir, std::string_view prefix, std::string_view ext = ".json") -> std::filesystem::path {
        static std::atomic<std::uint64_t> seq{0};
        auto const dir = data_dir / "runtime";
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        desktop::os::chmod_private_dir(dir);
        auto const pid = desktop::os::current_pid();
        std::random_device rd;
        std::uint64_t const rnd = (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
        return dir / std::format("{}-{}-{:016x}-{}{}", prefix, pid, rnd, seq.fetch_add(1, std::memory_order_relaxed), ext);
    }

    inline auto make_temp_compose_workspace(std::filesystem::path const& data_dir, desktop::WorkspaceDocument const& doc) -> ScopedTempFile {
        ScopedTempFile f{};
        (void)f.create_private_exclusive(next_temp_runtime_path(data_dir, "compose-ws", ".json"), desktop::workspace_to_json(doc));
        return f;
    }

    inline auto make_temp_compose_host(std::filesystem::path const& data_dir, desktop::DesktopHostConfig const& host) -> ScopedTempFile {
        ScopedTempFile f{};
        (void)f.create_private_exclusive(next_temp_runtime_path(data_dir, "compose-host", ".json"), desktop::desktop_host_to_core_json(host));
        return f;
    }

    inline auto format_quota_human(std::int64_t used, std::int64_t total) -> std::string {
        if (total <= 0) return used > 0 ? format_bytes_human(static_cast<std::uint64_t>(used)) : std::string{};
        return format_bytes_human(static_cast<std::uint64_t>(std::max<std::int64_t>(0, used))) + " / " +
               format_bytes_human(static_cast<std::uint64_t>(total));
    }

    inline auto sync_offline_group_members_to_ui(
        WorkspaceUiContext& ctx, desktop::GroupItem const& group, desktop::WorkspaceTargetIndex const& targets,
        std::span<std::string_view const> ids, desktop::TelemetryStoreData::DelayIndex const& delays) -> void {
        if (ctx.supervisor.running()) return;
        bool const en = is_en_ui(ctx.ui);
        auto pins = extract_group_pins(group.tag, ctx.pinned_members);
        std::vector<nexus_ui::OutboundMemberItem> rows;
        std::vector<LatencySample> samples;
        rows.reserve(ids.size());
        samples.reserve(ids.size());
        int healthy_cnt = 0;
        for (auto const& mid : ids) {
            auto target = targets.resolve(mid);
            auto tag = target.tag();
            std::string badge;
            if (auto const* ob = target.outbound) {
                badge = !ob->node.tls.reality_public_key.empty() ? "REALITY" : desktop::outbound_protocol_badge(*ob);
            }
            auto delay = delays.find(mid);
            int lat = delay == delays.end() ? -1 : delay->second;
            if (lat > 0) ++healthy_cnt;
            samples.push_back({lat, lat == 0});
            bool const sel = (group.selected_target == mid || group.selected_target == tag);
            rows.push_back({
                slint::SharedString(tag), slint::SharedString(target.label(en, ctx.member_models.labels)), slint::SharedString(badge),
                slint::SharedString(lat > 0 ? "healthy" : (lat == 0 ? "timeout" : "unknown")),
                lat, -1, false, sel, false, pins.contains(tag),
            });
        }
        auto spec = compute_latency_spectrum(samples);
        ctx.ui.set_selected_group(slint::SharedString(group.tag));
        ctx.ui.set_selected_group_name(slint::SharedString(group.name.empty() ? group.tag : group.name));
        ctx.ui.set_selected_group_mode(slint::SharedString(group.mode.empty() ? "selector" : group.mode));
        ctx.ui.set_selected_group_canonical(group.id == "grp_proxy" || group.tag == "proxy");
        ctx.ui.set_active_group_healthy(healthy_cnt);
        ctx.ui.set_active_group_total(static_cast<int>(ids.size()));
        ctx.member_models.replace(rows, std::string_view(ctx.ui.get_member_filter()), std::string_view(ctx.ui.get_member_sort()));
        ctx.ui.global<nexus_ui::TelemetryWaveState>().set_spectrum({
            spec.fast_ratio, spec.good_ratio, spec.mid_ratio, spec.slow_ratio, spec.timeout_ratio,
            spec.p50_ms, spec.max_ms, spec.has_data,
        });
    }

    inline auto sync_offline_group_members_to_ui(WorkspaceUiContext& ctx, std::string_view rail_group_id) -> void {
        if (ctx.supervisor.running()) return;
        auto const* group = desktop::find_group(ctx.doc, rail_group_id);
        if (!group) group = desktop::canonical_proxy_group(ctx.doc);
        if (!group) return;
        sync_offline_group_members_to_ui(ctx, *group, desktop::WorkspaceTargetIndex(ctx.doc),
            desktop::resolve_group_members_offline(ctx.doc, *group), ctx.telemetry.delay_index());
    }

    inline auto mirror_live_groups_to_db(
        WorkspaceUiContext& ctx,
        std::vector<desktop::OutboundGroupSnapshot> const& groups) -> bool {
        bool doc_changed = false;
        for (auto const& lg : groups) {
            if (lg.active.empty()) continue;
            std::string resolved_id = desktop::resolve_target_id_by_tag(ctx.doc, lg.active);
            if (resolved_id.empty()) resolved_id = lg.active;
            for (auto& wg : ctx.doc.groups) {
                if (wg.tag != lg.tag && wg.id != lg.tag) continue;
                if (wg.selected_target != resolved_id) {
                    wg.selected_target = resolved_id;
                    doc_changed = true;
                    if (ctx.db) (void)ctx.db->update_group_selected_target(wg.id, resolved_id);
                }
                break;
            }
        }
        if (doc_changed) {
            ctx.telemetry.active_profile_id = active_proxy_selected_id(ctx.doc);
        }
        return doc_changed;
    }

    inline auto sync_storage_paths_to_ui(WorkspaceUiContext& ctx) -> void {
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.set_path_config_dir(slint::SharedString(desktop::os::path_to_utf8(ctx.paths.config_dir)));
        ws.set_path_data_dir(slint::SharedString(desktop::os::path_to_utf8(ctx.paths.data_dir)));
        ws.set_path_cache_dir(slint::SharedString(desktop::os::path_to_utf8(ctx.paths.cache_dir)));
        ws.set_path_log_dir(slint::SharedString(desktop::os::path_to_utf8(ctx.paths.log_dir)));
        ws.set_path_runtime_dir(slint::SharedString(desktop::os::path_to_utf8(ctx.paths.runtime_dir)));
        ws.set_path_core_binary(slint::SharedString(desktop::os::path_to_utf8(ctx.paths.core_binary_path)));
        ws.set_path_core_source(slint::SharedString(desktop::core_binary_source_label(ctx.paths.core_source, en)));
        ws.set_path_portable(ctx.paths.portable);
        ws.set_override_core_binary(slint::SharedString(ctx.paths.overrides.core_binary_path));
        ws.set_override_config_dir(slint::SharedString(ctx.paths.overrides.config_dir));
        ws.set_override_data_dir(slint::SharedString(ctx.paths.overrides.data_dir));
        ws.set_override_cache_dir(slint::SharedString(ctx.paths.overrides.cache_dir));
        ws.set_override_log_dir(slint::SharedString(ctx.paths.overrides.log_dir));
    }

    inline auto sync_outbound_library(
        WorkspaceUiContext& ctx, desktop::WorkspaceTargetIndex const& targets,
        desktop::TelemetryStoreData::DelayIndex const& delays, std::string_view selected, std::string_view scope) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        auto const query = lower_ascii(std::string_view(ws.get_outbound_search()));
        auto const mode = ws.get_outbound_sort();
        auto const& labels = ctx.member_models.labels;
        bool const en = is_en_ui(ctx.ui);
        auto const indices = desktop::outbound_scope(ctx.doc, scope);
        std::vector<nexus_ui::WorkspaceProfileRow> rows;
        if (query.empty()) rows.reserve(indices.size());
        for (auto index : indices) {
            auto const& ob = ctx.doc.outbounds[index];
            auto badge = desktop::outbound_protocol_badge(ob);
            auto endpoint = desktop::outbound_endpoint(ob);
            auto detour = targets.resolve(ob.detour_target);
            auto det_name = detour.label(en, labels);
            auto label = labels.label(ob);
            if (!query.empty() && !desktop::matches_outbound(query, label, badge, endpoint, det_name)) continue;
            auto it = delays.find(ob.id);
            rows.push_back({
                slint::SharedString(ob.id), slint::SharedString(label),
                slint::SharedString(badge), slint::SharedString(endpoint), slint::SharedString(det_name),
                ob.detour_broken || (!ob.detour_target.empty() && !detour.found()),
                it == delays.end() ? -1 : it->second, ob.pinned, ob.id == selected,
            });
        }
        if (mode == "latency") {
            std::ranges::stable_sort(rows, {}, [](auto const& row) {
                return row.delay_ms > 0 ? row.delay_ms : std::numeric_limits<int>::max();
            });
        } else if (mode == "name") {
            std::ranges::stable_sort(rows, {}, [](auto const& row) { return std::string_view(row.name); });
        }
        ctx.filtered_outbounds_model->set_vector(std::move(rows));
    }

    inline auto refresh_outbound_library(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        if (ws.get_proxy_rail_kind() != "scope") return;
        sync_outbound_library(ctx, desktop::WorkspaceTargetIndex(ctx.doc), ctx.telemetry.delay_index(),
            active_proxy_selected_id(ctx.doc), std::string_view(ws.get_proxy_rail_id()));
    }

    inline auto sync_workspace_to_ui(WorkspaceUiContext& ctx) -> void {
        ensure_workspace_models_bound(ctx);
        auto& labels = ctx.member_models.labels;
        labels.refresh(ctx.doc.outbounds);
        desktop::WorkspaceTargetIndex targets(ctx.doc);
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        std::unordered_map<std::string_view, int> sub_counts;
        for (auto const& s : ctx.doc.subscriptions) {
            if (s.id != "manual") sub_counts.try_emplace(s.id, 0);
        }
        int manual = 0, endpoints = 0;
        for (auto const& ob : ctx.doc.outbounds) {
            auto it = sub_counts.find(ob.subscription_id);
            if (it != sub_counts.end()) ++it->second;
            else ++manual;
            if (desktop::is_l3_endpoint_protocol(ob.node.protocol)) ++endpoints;
        }
        ws.set_outbound_count(static_cast<int>(ctx.doc.outbounds.size()));
        ws.set_manual_outbound_count(manual);
        ws.set_endpoint_outbound_count(endpoints);
        auto delays = ctx.telemetry.delay_index();
        std::string const proxy_sel = active_proxy_selected_id(ctx.doc);
        std::string rail_kind(ws.get_proxy_rail_kind());
        std::string rail_id(ws.get_proxy_rail_id());
        if (rail_kind != "group" && rail_kind != "scope" && rail_kind != "subscriptions") {
            rail_kind = "group"; rail_id = "grp_proxy";
        }
        if (rail_kind == "scope") {
            if (rail_id != "all" && rail_id != "manual" && rail_id != "endpoints" && !sub_counts.contains(rail_id)) {
                rail_id = "all";
                ws.set_proxy_rail_id(slint::SharedString("all"));
            }
            sync_outbound_library(ctx, targets, delays, proxy_sel, rail_id);
        } else {
            ctx.filtered_outbounds_model->clear();
        }

        auto const* active_group = rail_kind == "group" ? desktop::find_group(ctx.doc, rail_id) : nullptr;
        if (!active_group && rail_kind == "group") active_group = desktop::canonical_proxy_group(ctx.doc);
        std::vector<std::string_view> active_members;
        std::vector<nexus_ui::WorkspaceGroupRow> g_rows;
        g_rows.reserve(ctx.doc.groups.size());
        for (auto const& g : ctx.doc.groups) {
            auto mems = desktop::resolve_group_members_offline(ctx.doc, g);
            auto sel_name = targets.resolve(g.selected_target).label(en, labels);
            g_rows.push_back({
                slint::SharedString(g.id), slint::SharedString(g.tag), slint::SharedString(g.name.empty() ? g.tag : g.name),
                slint::SharedString(g.mode.empty() ? "selector" : g.mode), static_cast<int>(mems.size()),
                slint::SharedString(g.selected_target), slint::SharedString(sel_name), g.id == "grp_proxy" || g.tag == "proxy",
            });
            if (active_group == &g) active_members = std::move(mems);
        }
        sync_vector_model(*ctx.ws_groups_model, g_rows);
        if (active_group) sync_offline_group_members_to_ui(ctx, *active_group, targets, active_members, delays);

        std::vector<nexus_ui::WorkspaceSubRow> s_rows;
        for (auto const& s : ctx.doc.subscriptions) {
            if (s.id == "manual") continue;
            std::int64_t used = s.usage.upload_bytes + s.usage.download_bytes;
            float ratio = (s.usage.total_bytes > 0) ? static_cast<float>(std::clamp(static_cast<double>(used) / static_cast<double>(s.usage.total_bytes), 0.0, 1.0)) : 0.0f;
            std::string exp;
            if (s.usage.expire_unix_sec > 0) {
                auto ymd = std::chrono::year_month_day{std::chrono::floor<std::chrono::days>(std::chrono::sys_seconds{std::chrono::seconds{s.usage.expire_unix_sec}})};
                if (ymd.ok()) exp = std::format("{:04d}-{:02d}-{:02d}", static_cast<int>(ymd.year()), static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()));
            }
            std::string upd;
            if (s.updated_at_ms > 0) {
                auto tp = std::chrono::sys_seconds{std::chrono::seconds{s.updated_at_ms / 1000}};
                auto dp = std::chrono::floor<std::chrono::days>(tp);
                auto ymd = std::chrono::year_month_day{dp};
                auto tod = std::chrono::hh_mm_ss{tp - dp};
                if (ymd.ok()) {
                    upd = std::format("{:02d}-{:02d} {:02d}:{:02d}",
                        static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()),
                        tod.hours().count(), tod.minutes().count());
                }
            }
            auto detour = targets.resolve(s.default_detour_target);
            bool const d_brk = !s.default_detour_target.empty() && !detour.found();
            auto d_name = detour.label(en, labels);
            s_rows.push_back({
                slint::SharedString(s.id), slint::SharedString(s.name.empty() ? s.id : s.name),
                slint::SharedString(s.kind.empty() ? "node_list" : s.kind),
                slint::SharedString(s.full_config_mode.empty() ? "imported_graph" : s.full_config_mode),
                slint::SharedString(s.url), sub_counts[s.id],
                slint::SharedString(format_quota_human(used, s.usage.total_bytes)), ratio, slint::SharedString(exp),
                slint::SharedString(upd),
                slint::SharedString(s.default_detour_target), slint::SharedString(d_name), d_brk,
                static_cast<int>(s.auto_update_minutes), slint::SharedString(s.include_regex),
                slint::SharedString(s.exclude_regex), slint::SharedString(s.user_agent), s.enabled,
            });
        }
        sync_vector_model(*ctx.subscriptions_model, s_rows);

        std::vector<nexus_ui::WorkspaceRoutingRow> rs_rows;
        std::vector<nexus_ui::WorkspaceRuleRow> rule_rows;
        auto* act_rs = desktop::active_routing_scheme(ctx.doc);
        for (auto const& rs : ctx.doc.routing_schemes) {
            bool const is_act = (act_rs && act_rs->id == rs.id);
            auto dt_name = targets.resolve(rs.default_target).label(en, labels);
            rs_rows.push_back({
                slint::SharedString(rs.id), slint::SharedString(rs.name),
                slint::SharedString(rs.default_target), slint::SharedString(dt_name),
                slint::SharedString(rs.domain_strategy), static_cast<int>(rs.rules.size()), is_act,
                slint::SharedString(rs.source_subscription_id),
            });
        }
        if (act_rs) {
            for (auto const& r : act_rs->rules) {
                std::string match = !r.domains.empty() ? join_csv(r.domains)
                    : !r.ips.empty() ? join_csv(r.ips)
                    : !r.rule_sets.empty() ? ("@" + join_csv(r.rule_sets))
                    : !r.ports.empty() ? ("port:" + join_csv(r.ports))
                    : !r.protocols.empty() ? join_csv(r.protocols) : join_csv(r.networks);
                auto target = targets.resolve(r.target);
                bool const miss = r.target != "direct" && r.target != "block" && r.target != "proxy" && !target.found();
                std::string probe_dom = !r.domains.empty() ? extract_rule_probe_domain(match) : std::string{};
                rule_rows.push_back({
                    slint::SharedString(r.id), slint::SharedString(r.scope),
                    slint::SharedString(target.label(en, labels)), miss,
                    slint::SharedString(match), slint::SharedString(probe_dom),
                    slint::SharedString(join_csv(r.desktop_process)),
                    r.tls_fragment, r.locked, r.enabled,
                });
            }
            ws.set_active_scheme_id(slint::SharedString(act_rs->id));
            ws.set_routing_domain_strategy(slint::SharedString(act_rs->domain_strategy.empty() ? "as-is" : act_rs->domain_strategy));
            ws.set_routing_default_target(slint::SharedString(act_rs->default_target));
            ws.set_routing_default_target_name(slint::SharedString(targets.resolve(act_rs->default_target).label(en, labels)));
        }
        sync_vector_model(*ctx.routing_schemes_model, rs_rows);
        sync_vector_model(*ctx.routing_rules_model, rule_rows);

        std::vector<nexus_ui::WorkspaceRuleSetRow> asset_rows;
        for (auto const& a : ctx.doc.rule_sets) {
            asset_rows.push_back({
                slint::SharedString(a.tag), slint::SharedString(a.source_type), slint::SharedString(a.format),
                slint::SharedString(a.source_type == "remote" ? a.url : a.path),
                slint::SharedString(a.http_client), static_cast<int>(a.update_interval_ms / 60000),
            });
        }
        sync_vector_model(*ctx.rule_sets_model, asset_rows);

        std::vector<nexus_ui::WorkspaceRawConfigRow> raw_rows;
        auto const active_raw_id = desktop::active_raw_config_id(ctx.doc);
        std::string active_raw_name;
        for (auto const& rc : ctx.doc.raw_configs) {
            bool const act = (!active_raw_id.empty() && rc.id == active_raw_id);
            if (act) active_raw_name = rc.name.empty() ? rc.id : rc.name;
            int lines = static_cast<int>(std::ranges::count(rc.kdl, '\n')) + (rc.kdl.empty() ? 0 : 1);
            raw_rows.push_back({
                slint::SharedString(rc.id), slint::SharedString(rc.name.empty() ? rc.id : rc.name),
                slint::SharedString(rc.subscription_id), rc.untrusted, rc.override_dns, act, lines,
            });
        }
        sync_vector_model(*ctx.raw_configs_model, raw_rows);
        ws.set_raw_config_active(desktop::is_raw_config_mode(ctx.doc));
        ws.set_raw_config_active_name(slint::SharedString(active_raw_name));

        ws.set_dns_bootstrap(slint::SharedString(ctx.doc.dns.simple.bootstrap_dns));
        ws.set_dns_direct(slint::SharedString(join_csv(ctx.doc.dns.simple.direct_dns)));
        ws.set_dns_remote(slint::SharedString(join_csv(ctx.doc.dns.simple.remote_dns)));
        ws.set_dns_remote_detour(slint::SharedString(ctx.doc.dns.simple.remote_detour_target));
        ws.set_dns_remote_detour_name(slint::SharedString(targets.resolve(ctx.doc.dns.simple.remote_detour_target).label(en, labels)));
        ws.set_dns_strategy(slint::SharedString(ctx.doc.dns.simple.strategy));
        ws.set_dns_fakeip(ctx.doc.dns.simple.fake_ip_enabled);
        ws.set_dns_fakeip_v4(slint::SharedString(ctx.doc.dns.simple.fake_ip_v4_pool));
        ws.set_dns_fakeip_v6(slint::SharedString(ctx.doc.dns.simple.fake_ip_v6_pool));
        ws.set_dns_block_aaaa(ctx.doc.dns.simple.block_aaaa); ws.set_dns_block_svcb(ctx.doc.dns.simple.block_svcb_https);
        ws.set_dns_use_system_hosts(ctx.doc.dns.simple.use_system_hosts);
        ws.set_dns_hosts_text(slint::SharedString(format_hosts_csv(ctx.doc.dns.simple.hosts)));

        ws.set_host_is_linux(ctx.host.platform == "desktop-linux");
        ws.set_host_enable_mixed(ctx.host.enable_mixed); ws.set_host_mixed_listen(slint::SharedString(ctx.host.mixed_listen));
        ws.set_host_enable_socks(ctx.host.enable_socks);
        ws.set_host_socks_listen(slint::SharedString(ctx.host.socks_listen.empty() ? ctx.host.second_local_listen : ctx.host.socks_listen));
        ws.set_host_enable_http(ctx.host.enable_http); ws.set_host_http_listen(slint::SharedString(ctx.host.http_listen));
        ws.set_host_allow_lan(ctx.host.allow_lan);
        ws.set_host_lan_user(slint::SharedString(ctx.host.lan_username)); ws.set_host_lan_pass(slint::SharedString(ctx.host.lan_password));
        ws.set_host_enable_tun(ctx.host.enable_tun); ws.set_host_tun_name(slint::SharedString(ctx.host.tun_interface_name));
        ws.set_host_tun_mtu(slint::SharedString(std::to_string(ctx.host.tun_mtu)));
        ws.set_host_tun_inet4(slint::SharedString(ctx.host.tun_inet4)); ws.set_host_tun_inet6(slint::SharedString(ctx.host.tun_inet6));
        ws.set_host_tun_auto_route(ctx.host.tun_auto_route); ws.set_host_tun_strict_route(ctx.host.tun_strict_route);
        ws.set_host_tun_exclude_private(ctx.host.tun_route_exclude_private);
        ws.set_host_tun_exclude_cidr(slint::SharedString(join_csv(ctx.host.tun_route_exclude)));
        ws.set_host_tun_udp_mapping(slint::SharedString(ctx.host.tun_udp_mapping.empty() ? "address-port-dependent" : ctx.host.tun_udp_mapping));
        ws.set_host_tun_udp_filtering(slint::SharedString(ctx.host.tun_udp_filtering));
        ws.set_host_auto_detect_interface(ctx.host.auto_detect_interface); ws.set_host_find_process(ctx.host.find_process);
        ws.set_host_bind_iface(slint::SharedString(ctx.host.bind_interface));
        ws.set_host_workers(slint::SharedString(std::to_string(ctx.host.workers)));
        ws.set_host_workers_spec(slint::SharedString(ctx.host.workers_spec));
        ws.set_host_workers_max(slint::SharedString(std::to_string(ctx.host.workers_max)));

        auto const& target = proxy_sel.empty() && act_rs ? act_rs->default_target : proxy_sel;
        ctx.ui.set_active_profile(slint::SharedString(targets.resolve(target).label(en, labels)));
        ctx.ui.set_tun_enabled(ctx.host.enable_tun);
        auto sync_ep = [&](bool enabled, std::string const& listen, auto set_en, auto set_host, auto set_port) {
            set_en(enabled);
            if (auto hp = parse_host_port_literal(listen); hp) {
                set_host(slint::SharedString(ctx.host.allow_lan && hp->first == "127.0.0.1" ? "0.0.0.0" : hp->first));
                set_port(slint::SharedString(std::to_string(hp->second)));
            }
        };
        sync_ep(ctx.host.enable_mixed, ctx.host.mixed_listen,
            [&](bool v) { ctx.ui.set_mixed_proxy_enabled(v); }, [&](auto v) { ctx.ui.set_mixed_proxy_host(v); }, [&](auto v) { ctx.ui.set_mixed_proxy_port(v); });
        auto const& socks_src = !ctx.host.socks_listen.empty() ? ctx.host.socks_listen : ctx.host.second_local_listen;
        sync_ep(ctx.host.enable_socks || !ctx.host.second_local_listen.empty(), socks_src,
            [&](bool v) { ctx.ui.set_socks_proxy_enabled(v); }, [&](auto v) { ctx.ui.set_socks_proxy_host(v); }, [&](auto v) { ctx.ui.set_socks_proxy_port(v); });
        sync_ep(ctx.host.enable_http, ctx.host.http_listen,
            [&](bool v) { ctx.ui.set_http_proxy_enabled(v); }, [&](auto v) { ctx.ui.set_http_proxy_host(v); }, [&](auto v) { ctx.ui.set_http_proxy_port(v); });
        sync_storage_paths_to_ui(ctx);
    }
}

#include "workspace_ui_commit.hpp"
#include "workspace_recompose_flow.hpp"
