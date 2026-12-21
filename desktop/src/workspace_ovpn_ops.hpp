// Core-powered .ovpn file/text import callbacks for Desktop UI (delegates to `nexus convert-config --from ovpn`).
#pragma once

namespace desktop_ui_helpers {
    inline auto build_outbounds_from_ovpn_result(
        desktop::OvpnConvertResult const& converted,
        std::string_view fallback_name,
        std::unordered_set<std::string>& existing_ids) -> std::vector<desktop::OutboundItem> {
        std::vector<desktop::OutboundItem> items;
        for (auto const& cn : converted.nodes) {
            desktop::OutboundItem ob{};
            ob.subscription_id = "manual";
            std::string name = !cn.tag.empty() ? cn.tag
                : (!fallback_name.empty() ? std::string(fallback_name)
                : (!cn.host.empty() ? ("ovpn-" + cn.host) : "openvpn-client"));
            ob.name = name;
            auto base = "ob-" + desktop::sanitize_workspace_id(name);
            ob.id = base;
            for (int n = 2; existing_ids.contains(ob.id); ++n) ob.id = base + "-" + std::to_string(n);
            existing_ids.insert(ob.id);
            ob.tag = desktop::make_outbound_tag(ob.id);
            if (cn.node.has_value()) {
                ob.kind = "protocol";
                ob.node = *cn.node;
                if (ob.node.protocol.empty()) ob.node.protocol = "openvpn-client";
            } else {
                ob.kind = "custom_kdl";
                ob.custom_kdl = cn.kdl;
                ob.node.protocol = cn.protocol.empty() ? "openvpn-client" : cn.protocol;
                ob.node.server = cn.host;
                ob.node.port = cn.port > 0 ? cn.port : 1194;
            }
            items.push_back(std::move(ob));
        }
        return items;
    }

    inline auto import_ovpn_content_async(
        WorkspaceUiContext& ctx,
        std::string ovpn_text,
        std::string source_name = "ovpn") -> void {
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        if (ws.get_ovpn_importing()) return;
        if (!require_writable_db(ctx)) return;
        auto trimmed = trim_ascii_ws(ovpn_text);
        if (trimmed.empty()) {
            push_toast(ctx.ui, tr(en, ".ovpn 内容为空", ".ovpn content empty"), "warn");
            return;
        }
        std::uint64_t const import_token = ctx.ovpn_import_token.begin();
        ws.set_ovpn_importing(true);
        ctx.ui.set_diagnostic_ok(true);
        ctx.ui.set_diagnostic_message(slint::SharedString(tr(en, "正在转换 .ovpn…", "Converting .ovpn…")));
        auto const data_dir = ctx.paths.data_dir;
        auto const secrets_dir = ctx.secrets_dir;
        auto const bin_path = ctx.supervisor.binary_path();

        bool posted = ctx.worker.post([&ctx, import_token, content = std::string(trimmed), source_name = std::move(source_name), data_dir, secrets_dir, bin_path, en]() mutable {
            if (!ctx.ovpn_import_token.is_current(import_token)) return;
            auto staged_dir_exp = desktop::create_unique_private_subdir(secrets_dir, "ovpn");
            auto staged_secrets = std::make_shared<ScopedPrivateDir>(
                staged_dir_exp ? std::move(*staged_dir_exp) : std::filesystem::path{});
            ScopedTempFile ovpn_tmp{};
            if (staged_dir_exp) {
                (void)ovpn_tmp.create_private_exclusive(next_temp_runtime_path(data_dir, "import-ovpn", ".ovpn"), content);
            }
            desktop::OvpnConvertResult res{};
            if (!ctx.ovpn_import_token.is_current(import_token)) {
                ovpn_tmp.wipe_and_remove();
                staged_secrets->cleanup();
                return;
            }
            if (!staged_dir_exp) {
                res.errors.push_back(tr(en, "创建密钥目录失败", "Secret dir failed"));
            } else if (ovpn_tmp.ok) {
                res = desktop::convert_ovpn_via_core(bin_path, ovpn_tmp.path, staged_secrets->path);
            } else {
                res.errors.push_back(tr(en, "写入临时文件失败", "Temp file write failed"));
            }
            ovpn_tmp.wipe_and_remove();
            if (!ctx.ovpn_import_token.is_current(import_token)) {
                staged_secrets->cleanup();
                return;
            }
            if (!res.ok || res.nodes.empty()) {
                staged_secrets->cleanup();
            }

            on_ui_thread(ctx.weak_ui, [&ctx, import_token, res = std::move(res), source_name = std::move(source_name), staged_secrets = std::move(staged_secrets), en](auto& s) mutable {
                if (!ctx.ovpn_import_token.is_current(import_token)) {
                    staged_secrets->cleanup();
                    return;
                }
                auto const& g = s->template global<nexus_ui::WorkspaceState>();
                g.set_ovpn_importing(false);
                if (!res.ok || res.nodes.empty()) {
                    staged_secrets->cleanup();
                    auto err = res.errors.empty() ? tr(en, ".ovpn 导入失败", ".ovpn import failed") : res.errors.front();
                    s->set_diagnostic_ok(false);
                    s->set_diagnostic_message(slint::SharedString(err));
                    push_toast(*s, err, "error");
                    return;
                }
                auto next_doc = ctx.doc;
                std::unordered_set<std::string> ids;
                for (auto const& o : next_doc.outbounds) ids.insert(o.id);
                auto items = build_outbounds_from_ovpn_result(res, source_name, ids);
                if (items.empty()) {
                    staged_secrets->cleanup();
                    push_toast(*s, tr(en, "未找到 OpenVPN 出站", "No OpenVPN outbounds"), "error");
                    return;
                }
                std::string last_id = items.back().id;
                std::size_t added = items.size();
                for (auto& ob : items) next_doc.outbounds.push_back(std::move(ob));
                if (active_proxy_selected_id(next_doc).empty()) set_canonical_proxy_selected(next_doc, last_id);
                ++next_doc.revision;
                if (!commit_ovpn_staging_transfer(
                        *staged_secrets, added, ctx.doc,
                        [&] { return commit_workspace_mutation(ctx, std::move(next_doc)); })) {
                    return;
                }
                g.set_ovpn_import_path(slint::SharedString(""));
                g.set_ovpn_import_text(slint::SharedString(""));
                s->set_outbound_modal_open(false);
                sync_workspace_to_ui(ctx);
                if (ctx.sync_tray) ctx.sync_tray();
                auto msg = std::format("{} ({})", tr(en, "已导入 OpenVPN", "Imported OpenVPN"), added);
                s->set_diagnostic_ok(true);
                s->set_diagnostic_message(slint::SharedString(msg));
                push_toast(*s, msg, "success");
                recompose_active_workspace(ctx, last_id);
            });
        });
        if (!posted && ctx.ovpn_import_token.is_current(import_token)) {
            ws.set_ovpn_importing(false);
        }
    }

    inline auto import_ovpn_file_async(WorkspaceUiContext& ctx, std::string path_str) -> void {
        bool const en = is_en_ui(ctx.ui);
        auto trimmed = std::string(trim_ascii_ws(path_str));
        if (trimmed.empty()) {
            push_toast(ctx.ui, tr(en, "请输入 .ovpn 路径", "Enter .ovpn path"), "warn");
            return;
        }
        std::filesystem::path p(std::u8string_view(
            reinterpret_cast<char8_t const*>(trimmed.data()), trimmed.size()));
        std::error_code ec;
        if (!std::filesystem::is_regular_file(p, ec) || ec) {
            push_toast(ctx.ui, tr(en, "找不到 .ovpn 文件", ".ovpn file not found"), "error");
            return;
        }
        auto sz = std::filesystem::file_size(p, ec);
        if (ec || sz == 0 || sz > 4ULL * 1024ULL * 1024ULL) {
            push_toast(ctx.ui, tr(en, ".ovpn 文件大小无效", "Invalid .ovpn file size"), "error");
            return;
        }
        std::ifstream in(p, std::ios::binary);
        if (!in) {
            push_toast(ctx.ui, tr(en, "无法读取 .ovpn", "Cannot read .ovpn"), "error");
            return;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        auto stem = p.stem().u8string();
        std::string fallback_name(reinterpret_cast<char const*>(stem.data()), stem.size());
        import_ovpn_content_async(ctx, ss.str(), std::move(fallback_name));
    }

    inline auto cancel_in_flight_ovpn_import(WorkspaceUiContext& ctx) -> void {
        ctx.ovpn_import_token.invalidate();
        ctx.ui.global<nexus_ui::WorkspaceState>().set_ovpn_importing(false);
    }

    inline auto bind_ovpn_import_callbacks(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.on_cancel_ovpn_import([&ctx] { cancel_in_flight_ovpn_import(ctx); });
        ws.on_request_import_ovpn([&ctx] {
            cancel_in_flight_ovpn_import(ctx);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            g.set_editor_kind(slint::SharedString("ovpn"));
            g.set_ovpn_import_path(slint::SharedString(""));
            g.set_ovpn_import_text(slint::SharedString(""));
            ctx.ui.set_outbound_modal_open(true);
        });
        ws.on_import_ovpn_text([&ctx](slint::SharedString text) {
            import_ovpn_content_async(ctx, std::string(text), "ovpn");
        });
        ws.on_import_ovpn_file([&ctx](slint::SharedString path) {
            import_ovpn_file_async(ctx, std::string(path));
        });
    }
}
