module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;

namespace desktop_ui_helpers {
    auto storage_error_text(WorkspaceUiContext const& ctx, std::string_view detail) -> std::string {
        bool const en = is_en_ui(ctx.ui);
        auto const& d = !detail.empty() ? std::string(detail) : ctx.db_open_error;
        if (d.empty()) return tr(en, "存储不可用，未保存", "Storage unavailable");
        auto low = lower_ascii(d);
        if (low.contains("sqlite") || low.contains("wal") || low.contains("host_kv") || low.contains("database") || low.contains("constraint")) {
            return tr(en, "本地存储写入失败", "Storage write failed");
        }
        return tr(en, "保存失败: ", "Save failed: ") + d;
    }

    auto require_writable_db(WorkspaceUiContext& ctx) -> bool {
        if (ctx.db) return true;
        auto msg = storage_error_text(ctx);
        ctx.ui.set_diagnostic_ok(false);
        ctx.ui.set_diagnostic_message(slint::SharedString(msg));
        push_toast(ctx.ui, msg, "error");
        return false;
    }

    auto commit_workspace_mutation(
        WorkspaceUiContext& ctx, desktop::WorkspaceDocument candidate, std::string* err_out) -> bool {
        std::string err;
        if (try_commit_workspace_change(ctx.db, ctx.doc, std::move(candidate), &err)) return true;
        auto msg = storage_error_text(ctx, ctx.db ? err : ctx.db_open_error);
        if (err_out) *err_out = msg;
        ctx.ui.set_diagnostic_ok(false);
        ctx.ui.set_diagnostic_message(slint::SharedString(msg));
        push_toast(ctx.ui, msg, "error");
        return false;
    }

    auto release_host_transition(WorkspaceUiContext& ctx) -> void {
        ctx.host_transition_busy.store(false, std::memory_order_release);
        auto pending = std::move(ctx.deferred_host_commits);
        ctx.deferred_host_commits.clear();
        for (auto& fn : pending) {
            if (fn) fn();
        }
        if (!ctx.host_transition_busy.load(std::memory_order_acquire)) {
            if (auto req = ctx.deferred_recompose.take(); req && ctx.run_deferred_recompose) {
                ctx.run_deferred_recompose(std::move(req->target_id), req->reset_mode_rule);
            }
        }
    }

    auto commit_host_mutation(
        WorkspaceUiContext& ctx, desktop::DesktopHostConfig candidate, std::string* err_out) -> bool {
        std::string err;
        if (try_commit_host_change(
                ctx.db, ctx.secrets_dir, ctx.host, std::move(candidate), &err, &ctx.host_transition_busy)) {
            return true;
        }
        bool const busy = ctx.host_transition_busy.load(std::memory_order_acquire);
        bool const en = is_en_ui(ctx.ui);
        auto msg = busy
            ? tr(en, "TUN 切换中，请稍候", "TUN busy; retry shortly")
            : storage_error_text(ctx, ctx.db ? err : ctx.db_open_error);
        if (err_out) *err_out = msg;
        ctx.ui.set_diagnostic_ok(false);
        ctx.ui.set_diagnostic_message(slint::SharedString(msg));
        push_toast(ctx.ui, msg, busy ? "warn" : "error");
        return false;
    }
}
