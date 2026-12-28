module desktop.window;

import std;
import crypto;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;

namespace desktop_ui_helpers {
    static auto start_ovpn_import(WorkspaceUiContext& ctx, std::string content,
                                  std::string source_name, std::filesystem::path file = {}) -> void {
        bool const en = is_en_ui(ctx.ui);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        if (ws.get_ovpn_importing() || !require_writable_db(ctx)) return;
        if (file.empty() && trim_ascii_ws(content).empty()) {
            push_toast(ctx.ui, tr(en, ".ovpn 内容为空", ".ovpn content empty"), "warn");
            return;
        }
        auto const token = ctx.ovpn_import_token.begin();
        ws.set_ovpn_importing(true);
        ctx.ui.set_diagnostic_ok(true);
        ctx.ui.set_diagnostic_message(slint::SharedString(tr(en, "正在转换 .ovpn…", "Converting .ovpn…")));

        bool posted = ctx.worker.post([&ctx, token, content = std::move(content), file = std::move(file),
                                       source_name = std::move(source_name), en,
                                       secrets_dir = ctx.secrets_dir.empty() ? ctx.paths.secrets_dir() : ctx.secrets_dir]() mutable {
            if (!ctx.ovpn_import_token.is_current(token)) return;
            auto staged = std::make_shared<ScopedPrivateDir>();
            auto convert = [&]() -> std::expected<desktop::OvpnImport, std::string> {
                if (!file.empty()) {
                    auto text = desktop::read_ovpn_file(file);
                    if (!text) return std::unexpected(std::move(text.error()));
                    content = std::move(*text);
                }
                if (!ctx.ovpn_import_token.is_current(token)) return std::unexpected("cancelled");
                std::error_code ec;
                std::filesystem::create_directories(secrets_dir, ec);
                if (ec || !desktop::os::secure_verify_private_dir(secrets_dir, "OpenVPN secrets"))
                    return std::unexpected(tr(en, "密钥目录不可用", "Secret directory unavailable"));
                auto dir = desktop::create_unique_private_subdir(secrets_dir, "ovpn");
                if (!dir) return std::unexpected(tr(en, "创建密钥目录失败", "Cannot create secret directory"));
                staged->path = std::move(*dir);
                return desktop::convert_ovpn(trim_ascii_ws(content), staged->path);
            };
            std::expected<desktop::OvpnImport, std::string> res;
            try {
                res = convert();
            } catch (...) {
                res = std::unexpected(tr(en, ".ovpn 导入失败", ".ovpn import failed"));
            }
            if (!content.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(content.data()), content.size()});
            if (!ctx.ovpn_import_token.is_current(token)) return;
            if (!res) staged->cleanup();
            on_ui_thread(ctx.weak_ui, [&ctx, token, res = std::move(res), source_name = std::move(source_name),
                                       staged = std::move(staged), en](auto& s) mutable {
                if (!ctx.ovpn_import_token.is_current(token)) return;
                auto const& g = s->template global<nexus_ui::WorkspaceState>();
                g.set_ovpn_importing(false);
                if (!res) {
                    s->set_diagnostic_ok(false);
                    s->set_diagnostic_message(slint::SharedString(res.error()));
                    push_toast(*s, res.error(), "error");
                    return;
                }
                auto next_doc = ctx.doc;
                auto const added = res->outbounds.size();
                bool const needs_selection = active_proxy_selected_id(next_doc).empty();
                for (auto& item : res->outbounds) {
                    if (item.name.empty()) item.name = source_name;
                    item.id = "ob-" + desktop::sanitize_workspace_id(item.name);
                    item.tag = desktop::make_outbound_tag(item.id);
                }
                append_share_outbounds(next_doc, std::move(res->outbounds));
                auto const last_id = next_doc.outbounds.back().id;
                if (needs_selection) set_canonical_proxy_selected(next_doc, last_id);
                ++next_doc.revision;
                if (!commit_ovpn_staging_transfer(
                        *staged, added, ctx.doc, [&] { return commit_workspace_mutation(ctx, std::move(next_doc)); }))
                    return;
                g.set_ovpn_import_path(slint::SharedString(""));
                g.set_ovpn_import_text(slint::SharedString(""));
                s->set_outbound_modal_open(false);
                sync_workspace_to_ui(ctx);
                if (ctx.sync_tray) ctx.sync_tray();
                auto msg = std::format("{} ({})", tr(en, "已导入 OpenVPN", "Imported OpenVPN"), added);
                s->set_diagnostic_ok(true);
                s->set_diagnostic_message(slint::SharedString(msg));
                push_toast(*s, msg, "success");
                if (!res->warnings.empty()) push_toast(*s, res->warnings.front(), "warn");
                recompose_active_workspace(ctx, last_id);
            });
        });
        if (!posted && ctx.ovpn_import_token.is_current(token)) {
            ws.set_ovpn_importing(false);
            auto msg = tr(en, "无法启动导入", "Cannot start import");
            ctx.ui.set_diagnostic_ok(false);
            ctx.ui.set_diagnostic_message(slint::SharedString(msg));
            push_toast(ctx.ui, msg, "error");
        }
    }

    auto import_ovpn_content_async(WorkspaceUiContext& ctx, std::string ovpn_text, std::string source_name) -> void {
        start_ovpn_import(ctx, std::move(ovpn_text), std::move(source_name));
    }

    static auto import_ovpn_file_async(WorkspaceUiContext& ctx, std::string_view path_str) -> void {
        auto path = trim_ascii_ws(path_str);
        if (path.empty() || path.contains('\0')) {
            push_toast(ctx.ui, tr(is_en_ui(ctx.ui), "请输入 .ovpn 路径", "Enter .ovpn path"), "warn");
            return;
        }
        std::filesystem::path file(std::u8string_view(reinterpret_cast<char8_t const*>(path.data()), path.size()));
        auto name = desktop::os::path_to_utf8(file.stem());
        start_ovpn_import(ctx, {}, std::move(name), std::move(file));
    }

    auto cancel_in_flight_ovpn_import(WorkspaceUiContext& ctx) -> void {
        ctx.ovpn_import_token.invalidate();
        ctx.ui.global<nexus_ui::WorkspaceState>().set_ovpn_importing(false);
    }

    auto bind_ovpn_import_callbacks(WorkspaceUiContext& ctx) -> void {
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
            import_ovpn_file_async(ctx, std::string_view(path));
        });
    }
}
