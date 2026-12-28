module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;

namespace desktop_ui_helpers {
    auto bind_dns_host_storage_advanced_callbacks(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();

        ws.on_apply_dns_config([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto v6_pool = trim_ascii_ws(std::string_view(g.get_dns_fakeip_v6()));
            if (g.get_dns_fakeip() && !v6_pool.empty() && !is_valid_fakeip_ipv6_cidr(v6_pool)) {
                push_toast(ctx.ui, tr(en, "FakeIP IPv6 池无效", "Invalid FakeIP v6 pool"), "error");
                return;
            }
            auto next_doc = ctx.doc;
            next_doc.dns.mode = "simple";
            next_doc.dns.simple.bootstrap_dns = std::string(trim_ascii_ws(std::string_view(g.get_dns_bootstrap())));
            if (auto v = split_csv_trim(std::string_view(g.get_dns_direct())); !v.empty()) next_doc.dns.simple.direct_dns = std::move(v);
            if (auto v = split_csv_trim(std::string_view(g.get_dns_remote())); !v.empty()) next_doc.dns.simple.remote_dns = std::move(v);
            next_doc.dns.simple.remote_detour_target = std::string(g.get_dns_remote_detour());
            if (next_doc.dns.simple.remote_detour_target.empty()) next_doc.dns.simple.remote_detour_target = "grp_proxy";
            next_doc.dns.simple.strategy = std::string(g.get_dns_strategy());
            next_doc.dns.simple.fake_ip_enabled = g.get_dns_fakeip();
            if (auto v4 = trim_ascii_ws(std::string_view(g.get_dns_fakeip_v4())); !v4.empty()) next_doc.dns.simple.fake_ip_v4_pool = std::string(v4);
            next_doc.dns.simple.fake_ip_v6_pool = std::string(v6_pool);
            next_doc.dns.simple.block_aaaa = g.get_dns_block_aaaa();
            next_doc.dns.simple.block_svcb_https = g.get_dns_block_svcb();
            next_doc.dns.simple.use_system_hosts = g.get_dns_use_system_hosts();
            next_doc.dns.simple.hosts = parse_hosts_csv(std::string_view(g.get_dns_hosts_text()));
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });

        ws.on_apply_host_config([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto next_host = ctx.host;
            next_host.inbounds.clear();
            next_host.enable_mixed = g.get_host_enable_mixed();
            next_host.mixed_listen = std::string(trim_ascii_ws(std::string_view(g.get_host_mixed_listen())));
            if (next_host.mixed_listen.empty()) next_host.mixed_listen = "127.0.0.1:7890";
            next_host.enable_socks = g.get_host_enable_socks();
            next_host.socks_listen = std::string(trim_ascii_ws(std::string_view(g.get_host_socks_listen())));
            if (next_host.socks_listen.empty()) next_host.socks_listen = "127.0.0.1:10808";
            next_host.second_local_listen.clear();
            next_host.enable_http = g.get_host_enable_http();
            next_host.http_listen = std::string(trim_ascii_ws(std::string_view(g.get_host_http_listen())));
            if (next_host.http_listen.empty()) next_host.http_listen = "127.0.0.1:10809";
            next_host.allow_lan = g.get_host_allow_lan();
            next_host.lan_username = std::string(trim_ascii_ws(std::string_view(g.get_host_lan_user())));
            next_host.lan_password = std::string(g.get_host_lan_pass());
            next_host.enable_tun = g.get_host_enable_tun();
            if (auto tn = trim_ascii_ws(std::string_view(g.get_host_tun_name())); !tn.empty()) next_host.tun_interface_name = std::string(tn);
            next_host.tun_inet4 = std::string(trim_ascii_ws(std::string_view(g.get_host_tun_inet4())));
            next_host.tun_inet6 = std::string(trim_ascii_ws(std::string_view(g.get_host_tun_inet6())));
            next_host.tun_auto_route = g.get_host_tun_auto_route();
            next_host.tun_strict_route = g.get_host_tun_strict_route();
            next_host.tun_route_exclude_private = g.get_host_tun_exclude_private();
            next_host.tun_route_exclude = split_csv_trim(std::string_view(g.get_host_tun_exclude_cidr()));
            next_host.tun_udp_mapping = std::string(trim_ascii_ws(std::string_view(g.get_host_tun_udp_mapping())));
            next_host.tun_udp_filtering = std::string(trim_ascii_ws(std::string_view(g.get_host_tun_udp_filtering())));
            next_host.auto_detect_interface = g.get_host_auto_detect_interface();
            next_host.find_process = g.get_host_find_process();
            next_host.bind_interface = std::string(trim_ascii_ws(std::string_view(g.get_host_bind_iface())));
            if (auto mtu = parse_positive_i64_prefix(std::string_view(g.get_host_tun_mtu())); mtu > 0) next_host.tun_mtu = mtu;
            if (auto w = parse_positive_i64_prefix(std::string_view(g.get_host_workers())); w > 0) next_host.workers = w;
            next_host.workers_spec = std::string(trim_ascii_ws(std::string_view(g.get_host_workers_spec())));
            next_host.workers_max = parse_positive_i64_prefix(std::string_view(g.get_host_workers_max()));
            if (!has_any_enabled_inbound(next_host)) {
                next_host.enable_mixed = true;
                push_toast(ctx.ui, tr(en, "已保留 Mixed 入站", "Kept Mixed inbound"), "warn");
            }
            auto notices = desktop::normalize_desktop_host_config(next_host, en);
            if (!commit_host_mutation(ctx, std::move(next_host))) return;
            sync_workspace_to_ui(ctx);
            g.set_host_notice(slint::SharedString(notices.empty() ? "" : notices.front()));
            if (!notices.empty()) push_toast(ctx.ui, notices.front(), "warn");
            recompose_active_workspace(ctx);
            sync_system_proxy_with_inbounds(ctx, en);
            if (ctx.sync_tray) ctx.sync_tray();
        });

        ws.on_export_portable_workspace([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            bool ok = desktop::save_workspace_atomic(ctx.paths.data_dir / "workspace-export.json", ctx.doc);
            auto msg = ok ? tr(en, "已导出备份", "Backup exported") : tr(en, "导出失败", "Export failed");
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            g.set_portable_status_ok(ok);
            g.set_portable_status(slint::SharedString(msg));
            push_toast(ctx.ui, msg, ok ? "success" : "error");
        });

        ws.on_import_portable_workspace([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            if (!ctx.db) {
                auto msg = storage_error_text(ctx);
                g.set_portable_status_ok(false); g.set_portable_status(slint::SharedString(msg));
                (void)require_writable_db(ctx);
                return;
            }
            auto in_path = ctx.paths.data_dir / "workspace-export.json";
            auto loaded = desktop::load_workspace(in_path);
            if (!loaded) {
                auto msg = tr(en, "未找到备份", "Backup not found");
                g.set_portable_status_ok(false); g.set_portable_status(slint::SharedString(msg));
                push_toast(ctx.ui, msg, "error");
                return;
            }
            auto next_doc = std::move(*loaded);
            desktop::ensure_workspace_v2_invariants(next_doc);
            std::string perr;
            if (!commit_workspace_mutation(ctx, std::move(next_doc), &perr)) {
                g.set_portable_status_ok(false); g.set_portable_status(slint::SharedString(perr));
                return;
            }
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();
            auto msg = tr(en, "已导入备份", "Backup imported");
            g.set_portable_status_ok(true); g.set_portable_status(slint::SharedString(msg));
            push_toast(ctx.ui, msg, "success");
            recompose_active_workspace(ctx);
        });

        // Settings -> Storage (GUI-isolated namespaces, Open Folder, Override & Reset)
        ws.on_open_storage_folder([&ctx](slint::SharedString which_s) {
            bool const en = is_en_ui(ctx.ui);
            std::string_view which(which_s);
            std::filesystem::path dir = ctx.paths.data_dir;
            if (which == "config") dir = ctx.paths.config_dir;
            else if (which == "cache") dir = ctx.paths.cache_dir;
            else if (which == "logs") dir = ctx.paths.log_dir;
            else if (which == "runtime") dir = ctx.paths.runtime_dir;
            auto res = desktop::open_folder_in_os(dir);
            if (!res) push_toast(ctx.ui, tr(en, "打开目录失败: ", "Open folder failed: ") + res.error(), "error");
        });

        ws.on_save_storage_overrides([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            desktop::DesktopPathOverrides ov = ctx.paths.overrides;
            ov.service_config_path = std::string(trim_ascii_ws(std::string_view(g.get_override_service_config())));
            ov.core_binary_path = std::string(trim_ascii_ws(std::string_view(g.get_override_core_binary())));
            ov.config_dir = std::string(trim_ascii_ws(std::string_view(g.get_override_config_dir())));
            ov.data_dir = std::string(trim_ascii_ws(std::string_view(g.get_override_data_dir())));
            ov.cache_dir = std::string(trim_ascii_ws(std::string_view(g.get_override_cache_dir())));
            ov.log_dir = std::string(trim_ascii_ws(std::string_view(g.get_override_log_dir())));
            auto env = desktop::detect_path_resolve_env();
            auto candidate = desktop::resolve_desktop_paths(env, ov);
            if (auto v = desktop::validate_desktop_paths(candidate, !ov.core_binary_path.empty()); !v) {
                g.set_storage_ok(false); g.set_storage_status(slint::SharedString(v.error()));
                push_toast(ctx.ui, v.error(), "error");
                return;
            }
            if (auto s = desktop::save_path_overrides(ctx.paths.paths_override_file(), ov); !s) {
                g.set_storage_ok(false); g.set_storage_status(slint::SharedString(s.error()));
                push_toast(ctx.ui, s.error(), "error");
                return;
            }
            ctx.paths = std::move(candidate);
            (void)desktop::ensure_desktop_directories(ctx.paths);
            ctx.supervisor.set_binary_path(ctx.paths.core_binary_path);
            ctx.supervisor.set_runtime_dirs(ctx.paths.data_dir, ctx.paths.log_dir);
            sync_storage_paths_to_ui(ctx);
            auto msg = tr(en, "路径已保存（重启应用生效）", "Paths saved (restart app)");
            g.set_storage_ok(true); g.set_storage_status(slint::SharedString(msg));
            push_toast(ctx.ui, msg, "success");
        });

        ws.on_reset_storage_defaults([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            desktop::DesktopPathOverrides empty{};
            (void)desktop::save_path_overrides(ctx.paths.paths_override_file(), empty);
            ctx.paths = desktop::resolve_runtime_desktop_paths();
            ctx.supervisor.set_binary_path(ctx.paths.core_binary_path);
            ctx.supervisor.set_runtime_dirs(ctx.paths.data_dir, ctx.paths.log_dir);
            sync_storage_paths_to_ui(ctx);
            auto msg = tr(en, "已恢复默认路径", "Reset to defaults");
            g.set_storage_ok(true); g.set_storage_status(slint::SharedString(msg));
            push_toast(ctx.ui, msg, "info");
        });

        // Settings -> Advanced Raw Configs (strictly isolated from normal views)
        ws.on_edit_raw_config([&ctx](slint::SharedString id_s) {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            for (auto const& rc : ctx.doc.raw_configs) {
                if (rc.id != std::string_view(id_s)) continue;
                g.set_raw_edit_id(slint::SharedString(rc.id));
                g.set_raw_edit_name(slint::SharedString(rc.name));
                g.set_raw_edit_override_dns(rc.override_dns);
                g.set_raw_edit_kdl(slint::SharedString(rc.kdl));
                break;
            }
        });

        ws.on_save_raw_config([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            if (!require_writable_db(ctx)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            std::string body(trim_ascii_ws(std::string_view(g.get_raw_edit_kdl())));
            if (body.empty()) { push_toast(ctx.ui, tr(en, "内容为空", "Empty config"), "error"); return; }
            std::string id(trim_ascii_ws(std::string_view(g.get_raw_edit_id())));
            std::string name(trim_ascii_ws(std::string_view(g.get_raw_edit_name())));
            auto next_doc = ctx.doc;
            if (name.empty()) name = "Raw-" + std::to_string(next_doc.raw_configs.size() + 1);
            bool updated = false;
            for (auto& rc : next_doc.raw_configs) {
                if (!id.empty() && rc.id == id) {
                    rc.name = name; rc.override_dns = g.get_raw_edit_override_dns(); rc.kdl = body;
                    updated = true; break;
                }
            }
            if (!updated) {
                desktop::RawConfigItem rc{};
                std::string const base = "raw-" + desktop::sanitize_workspace_id(name);
                for (std::size_t n = 1;; ++n) {
                    std::string cand = base + "-" + std::to_string(n);
                    if (std::ranges::none_of(next_doc.raw_configs, [&](auto const& x) { return x.id == cand; })) {
                        rc.id = std::move(cand);
                        break;
                    }
                }
                rc.name = name;
                rc.override_dns = g.get_raw_edit_override_dns();
                rc.kdl = body;
                next_doc.raw_configs.push_back(std::move(rc));
            }
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            push_toast(ctx.ui, tr(en, "已保存原始配置", "Raw config saved"), "success");
            if (desktop::is_raw_config_mode(ctx.doc)) recompose_active_workspace(ctx);
        });

        ws.on_activate_raw_config([&ctx](slint::SharedString id_s) {
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            next_doc.active_config_mode = "raw_config:" + std::string(id_s);
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });

        ws.on_deactivate_raw_config([&ctx] {
            if (!require_writable_db(ctx)) return;
            auto next_doc = ctx.doc;
            next_doc.active_config_mode = "workspace";
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });

        ws.on_delete_raw_config([&ctx](slint::SharedString id_s) {
            if (!require_writable_db(ctx)) return;
            std::string const id(id_s);
            auto next_doc = ctx.doc;
            std::erase_if(next_doc.raw_configs, [&](auto const& rc) { return rc.id == id; });
            if (desktop::active_raw_config_id(next_doc) == id) next_doc.active_config_mode = "workspace";
            ++next_doc.revision;
            if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
            sync_workspace_to_ui(ctx);
            recompose_active_workspace(ctx);
        });
    }
}
