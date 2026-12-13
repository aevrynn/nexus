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

    inline auto upper_proto_badge(desktop::OutboundItem const& ob) -> std::string {
        auto pr = ob.node.protocol;
        if (ob.kind == "custom_kdl" && pr.empty()) return "OUT";
        if (pr == "hysteria2") return "HY2";
        if (pr == "shadowsocks") return "SS";
        if (pr == "shadowtls") return "STLS";
        if (pr == "wireguard") return "WG";
        if (pr == "tailscale") return "TS";
        if (pr == "openvpn-client" || pr == "openvpn") return "OVPN";
        if (pr == "openconnect") return "OC";
        if (pr == "masque-client") return "MASQUE";
        if (pr == "snell" && ob.node.extra.snell_version == 6) return "SNELL6";
        if (pr == "snell" && ob.node.extra.snell_version == 4) return "SNELL4";
        for (char& c : pr) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return pr.empty() ? "NODE" : pr;
    }

    inline auto resolve_group_members_offline(
        desktop::WorkspaceDocument const& doc,
        desktop::GroupItem const& g) -> std::vector<std::string> {
        std::vector<std::string> ids;
        std::unordered_set<std::string> seen;
        auto add_id = [&](std::string const& id) {
            if (id.empty() || id == g.id || !seen.insert(id).second) return;
            ids.push_back(id);
        };
        for (auto const& m : g.static_members) add_id(m);
        for (auto const& f : g.filters) {
            desktop::FilterMatcher inc_re(f.include_regex);
            desktop::FilterMatcher exc_re(f.exclude_regex);
            for (auto const& ob : doc.outbounds) {
                bool const is_manual = ob.subscription_id.empty() || ob.subscription_id == "manual";
                if (!f.subscription_id.empty() && f.subscription_id != "*") {
                    if (f.subscription_id == "manual") { if (!is_manual) continue; }
                    else if (ob.subscription_id != f.subscription_id) continue;
                }
                if (inc_re.valid() && !inc_re.matches(ob.name)) continue;
                if (exc_re.valid() && exc_re.matches(ob.name)) continue;
                add_id(ob.id);
            }
        }
        return ids;
    }

    inline auto sync_offline_group_members_to_ui(WorkspaceUiContext& ctx, std::string_view rail_group_id) -> void {
        if (ctx.supervisor.running() || !ctx.member_models) return;
        desktop::GroupItem const* grp = desktop::find_group(ctx.doc, rail_group_id);
        if (!grp) grp = desktop::canonical_proxy_group(ctx.doc);
        if (!grp) return;
        bool const en = is_en_ui(ctx.ui);
        std::unordered_map<std::string, int> delays;
        for (auto const& e : ctx.telemetry.entries) delays[e.profile_id] = static_cast<int>(e.delay_ms);
        auto ids = resolve_group_members_offline(ctx.doc, *grp);
        auto pins = extract_group_pins(grp->tag, ctx.pinned_members);
        std::vector<nexus_ui::OutboundMemberItem> rows;
        std::vector<LatencySample> samples;
        rows.reserve(ids.size());
        samples.reserve(ids.size());
        int healthy_cnt = 0;
        for (auto const& mid : ids) {
            std::string tag = desktop::resolve_target_tag(ctx.doc, mid);
            if (tag.empty()) tag = mid;
            std::string disp = desktop::resolve_display_name(ctx.doc, mid, en);
            std::string badge;
            if (auto const* ob = desktop::find_outbound(ctx.doc, mid)) {
                badge = !ob->node.tls.reality_public_key.empty() ? "REALITY" : upper_proto_badge(*ob);
            }
            int lat = delays.contains(mid) ? delays[mid] : -1;
            if (lat > 0) ++healthy_cnt;
            samples.push_back({lat, lat == 0});
            bool const sel = (grp->selected_target == mid || grp->selected_target == tag);
            rows.push_back({
                slint::SharedString(tag), slint::SharedString(disp), slint::SharedString(badge),
                slint::SharedString(lat > 0 ? "healthy" : (lat == 0 ? "timeout" : "unknown")),
                lat, -1, false, sel, false, pins.contains(tag),
            });
        }
        auto spec = compute_latency_spectrum(samples);
        ctx.ui.set_selected_group(slint::SharedString(grp->tag));
        ctx.ui.set_selected_group_name(slint::SharedString(grp->name.empty() ? grp->tag : grp->name));
        ctx.ui.set_selected_group_mode(slint::SharedString(grp->mode.empty() ? "selector" : grp->mode));
        ctx.ui.set_selected_group_canonical(grp->id == "grp_proxy" || grp->tag == "proxy");
        ctx.ui.set_active_group_healthy(healthy_cnt);
        ctx.ui.set_active_group_total(static_cast<int>(ids.size()));
        ctx.member_models->replace(rows, std::string_view(ctx.ui.get_member_filter()), std::string_view(ctx.ui.get_member_sort()));
        ctx.ui.global<nexus_ui::TelemetryWaveState>().set_spectrum({
            spec.fast_ratio, spec.good_ratio, spec.mid_ratio, spec.slow_ratio, spec.timeout_ratio,
            spec.p50_ms, spec.max_ms, spec.has_data,
        });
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

    inline auto sync_workspace_to_ui(WorkspaceUiContext& ctx) -> void {
        ensure_workspace_models_bound(ctx);
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        std::unordered_map<std::string, std::string> sub_names;
        std::unordered_map<std::string, int> sub_counts;
        for (auto const& s : ctx.doc.subscriptions) {
            if (s.id != "manual") sub_names[s.id] = s.name.empty() ? s.id : s.name;
        }
        std::unordered_map<std::string, int> delays;
        for (auto const& e : ctx.telemetry.entries) delays[e.profile_id] = static_cast<int>(e.delay_ms);
        std::string const proxy_sel = active_proxy_selected_id(ctx.doc);

        std::string rail_kind(ws.get_proxy_rail_kind());
        std::string rail_id(ws.get_proxy_rail_id());
        if (rail_kind != "group" && rail_kind != "scope" && rail_kind != "subscriptions") {
            rail_kind = "group"; rail_id = "grp_proxy";
        }
        if (rail_kind == "scope" && rail_id != "all" && rail_id != "manual" && rail_id != "endpoints" && !sub_names.contains(rail_id)) {
            rail_id = "all";
            ws.set_proxy_rail_id(slint::SharedString("all"));
        }
        std::string const search_q = lower_ascii(std::string_view(ws.get_outbound_search()));
        std::string const sort_mode(ws.get_outbound_sort());

        auto is_endpoint_protocol = [](std::string_view p) -> bool {
            return p == "wireguard" || p == "tailscale" || p == "openvpn-client" || p == "openvpn-server"
                || p == "openvpn" || p == "openconnect" || p == "masque-client" || p == "masque-server";
        };

        std::vector<nexus_ui::WorkspaceProfileRow> all_rows, filt_rows;
        int manual_count = 0;
        int endpoint_count = 0;
        std::string active_proto;
        all_rows.reserve(ctx.doc.outbounds.size());
        for (auto const& ob : ctx.doc.outbounds) {
            std::string eff_sub = ob.subscription_id.empty() ? "manual" : ob.subscription_id;
            ++sub_counts[eff_sub];
            bool const is_manual = (eff_sub == "manual" || !sub_names.contains(eff_sub));
            if (is_manual) ++manual_count;
            bool const is_ep = is_endpoint_protocol(ob.node.protocol);
            if (is_ep) ++endpoint_count;
            std::string badge = upper_proto_badge(ob);
            std::string endpoint = !ob.node.server.empty() ? std::format("{}:{}", ob.node.server, ob.node.port)
                : (ob.node.protocol == "tailscale" ? (!ob.node.extra.ts_hostname.empty() ? ob.node.extra.ts_hostname : "tailscale")
                : (ob.kind == "custom_kdl" ? "custom" : ""));
            std::string det_name = ob.detour_target.empty() ? std::string{} : desktop::resolve_display_name(ctx.doc, ob.detour_target, en);
            bool const det_broken = ob.detour_broken || (!ob.detour_target.empty() && !desktop::find_outbound(ctx.doc, ob.detour_target) && !desktop::find_group(ctx.doc, ob.detour_target));
            auto sub_it = sub_names.find(eff_sub);
            auto d_it = delays.find(ob.id);
            bool const is_sel = (ob.id == proxy_sel);
            if (is_sel) {
                std::string proto_sum = badge;
                if (!ob.node.tls.reality_public_key.empty()) proto_sum += " · REALITY";
                if (!ob.node.tls.reality_mldsa65_verify.empty()) proto_sum += " · ML-DSA-65";
                if (!ob.node.encryption.empty() && ob.node.encryption != "none") proto_sum += " · PQ";
                if (!ob.node.extra.finalmask_type.empty() && ob.node.extra.finalmask_type != "none") proto_sum += " · MASK";
                active_proto = det_name.empty() ? std::move(proto_sum) : (proto_sum + " → " + det_name);
            }
            nexus_ui::WorkspaceProfileRow row{
                slint::SharedString(ob.id), slint::SharedString(ob.tag), slint::SharedString(ob.name.empty() ? ob.id : ob.name),
                slint::SharedString(badge), slint::SharedString(endpoint),
                slint::SharedString(ob.detour_target), slint::SharedString(det_name), det_broken,
                slint::SharedString(eff_sub), slint::SharedString(sub_it != sub_names.end() ? sub_it->second : ""),
                d_it != delays.end() ? d_it->second : -1, ob.pinned, is_sel,
            };
            bool scope_ok = (rail_kind != "scope") || rail_id == "all" || (rail_id == "manual" && is_manual)
                || (rail_id == "endpoints" && is_ep) || (eff_sub == rail_id);
            bool q_ok = search_q.empty() || lower_ascii(ob.name + " " + badge + " " + endpoint + " " + det_name).contains(search_q);
            if (scope_ok && q_ok) filt_rows.push_back(row);
            all_rows.push_back(std::move(row));
        }
        if (sort_mode == "latency") {
            std::ranges::stable_sort(filt_rows, [](auto const& a, auto const& b) {
                return (a.delay_ms > 0 ? a.delay_ms : 999999) < (b.delay_ms > 0 ? b.delay_ms : 999999);
            });
        } else if (sort_mode == "name") {
            std::ranges::stable_sort(filt_rows, [](auto const& a, auto const& b) { return std::string_view(a.name) < std::string_view(b.name); });
        }
        ws.set_manual_outbound_count(manual_count);
        ws.set_endpoint_outbound_count(endpoint_count);
        ws.set_active_outbound_proto(slint::SharedString(active_proto));
        sync_vector_model(*ctx.outbounds_model, all_rows);
        sync_vector_model(*ctx.filtered_outbounds_model, filt_rows);

        std::vector<nexus_ui::WorkspaceGroupRow> g_rows;
        g_rows.reserve(ctx.doc.groups.size());
        for (auto const& g : ctx.doc.groups) {
            auto mems = resolve_group_members_offline(ctx.doc, g);
            std::string sel_name = g.selected_target.empty() ? std::string{} : desktop::resolve_display_name(ctx.doc, g.selected_target, en);
            g_rows.push_back({
                slint::SharedString(g.id), slint::SharedString(g.tag), slint::SharedString(g.name.empty() ? g.tag : g.name),
                slint::SharedString(g.mode.empty() ? "selector" : g.mode), static_cast<int>(mems.size()),
                slint::SharedString(g.selected_target), slint::SharedString(sel_name), g.id == "grp_proxy" || g.tag == "proxy",
            });
        }
        sync_vector_model(*ctx.ws_groups_model, g_rows);
        if (rail_kind == "group") sync_offline_group_members_to_ui(ctx, rail_id);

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
            bool const d_brk = !s.default_detour_target.empty() && !desktop::find_outbound(ctx.doc, s.default_detour_target) && !desktop::find_group(ctx.doc, s.default_detour_target);
            std::string d_name = s.default_detour_target.empty() ? std::string{} : desktop::resolve_display_name(ctx.doc, s.default_detour_target, en);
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
            std::string dt_name = desktop::resolve_display_name(ctx.doc, rs.default_target, en);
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
                bool const miss = r.target != "direct" && r.target != "block" && r.target != "proxy" &&
                    !desktop::find_group(ctx.doc, r.target) && !desktop::find_outbound(ctx.doc, r.target);
                std::string probe_dom = !r.domains.empty() ? extract_rule_probe_domain(match) : std::string{};
                rule_rows.push_back({
                    slint::SharedString(r.id), slint::SharedString(r.scope),
                    slint::SharedString(desktop::resolve_display_name(ctx.doc, r.target, en)), miss,
                    slint::SharedString(match), slint::SharedString(probe_dom),
                    slint::SharedString(join_csv(r.desktop_process)),
                    r.tls_fragment, r.locked, r.enabled,
                });
            }
            ctx.ui.set_active_rule_count(static_cast<int>(act_rs->rules.size()));
            ws.set_active_scheme_id(slint::SharedString(act_rs->id));
            ws.set_active_scheme_name(slint::SharedString(act_rs->name));
            ws.set_routing_domain_strategy(slint::SharedString(act_rs->domain_strategy.empty() ? "as-is" : act_rs->domain_strategy));
            ws.set_routing_default_target(slint::SharedString(act_rs->default_target));
            ws.set_routing_default_target_name(slint::SharedString(desktop::resolve_display_name(ctx.doc, act_rs->default_target, en)));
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

        ws.set_dns_mode(slint::SharedString(ctx.doc.dns.mode));
        ws.set_dns_bootstrap(slint::SharedString(ctx.doc.dns.simple.bootstrap_dns));
        ws.set_dns_direct(slint::SharedString(join_csv(ctx.doc.dns.simple.direct_dns)));
        ws.set_dns_remote(slint::SharedString(join_csv(ctx.doc.dns.simple.remote_dns)));
        ws.set_dns_remote_detour(slint::SharedString(ctx.doc.dns.simple.remote_detour_target));
        ws.set_dns_remote_detour_name(slint::SharedString(desktop::resolve_display_name(ctx.doc, ctx.doc.dns.simple.remote_detour_target, en)));
        ws.set_dns_strategy(slint::SharedString(ctx.doc.dns.simple.strategy));
        ws.set_dns_fakeip(ctx.doc.dns.simple.fake_ip_enabled);
        ws.set_dns_fakeip_v4(slint::SharedString(ctx.doc.dns.simple.fake_ip_v4_pool));
        ws.set_dns_fakeip_v6(slint::SharedString(ctx.doc.dns.simple.fake_ip_v6_pool));
        ws.set_dns_block_aaaa(ctx.doc.dns.simple.block_aaaa); ws.set_dns_block_svcb(ctx.doc.dns.simple.block_svcb_https);
        ws.set_dns_use_system_hosts(ctx.doc.dns.simple.use_system_hosts);
        ws.set_dns_hosts_text(slint::SharedString(format_hosts_csv(ctx.doc.dns.simple.hosts)));
        ws.set_dns_raw_kdl(slint::SharedString(ctx.doc.dns.raw_kdl));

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

        std::string active_label = proxy_sel.empty()
            ? (act_rs ? desktop::resolve_display_name(ctx.doc, act_rs->default_target, en) : std::string{})
            : desktop::resolve_display_name(ctx.doc, proxy_sel, en);
        ctx.ui.set_active_profile(slint::SharedString(active_label));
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
