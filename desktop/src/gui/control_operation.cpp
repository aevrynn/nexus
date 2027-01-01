module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;
import :controls;

namespace desktop_ui_helpers {
    namespace {
        struct PendingOperation {
            WorkspaceUiContext& ctx;
            OperationCallback done;
            std::stop_token stop;
            std::uint64_t endpoint;
            std::uint64_t id = 0;
            std::chrono::steady_clock::time_point deadline =
                std::chrono::steady_clock::now() + std::chrono::seconds(30);
        };

        auto follow(std::shared_ptr<PendingOperation> pending, desktop::HttpReply reply) -> void {
            if (pending->stop.stop_requested()) return;
            auto& ctx = pending->ctx;
            auto op = desktop::parse_reload_json(reply.body, reply.status_code);
            auto fail = [&](std::string message) {
                desktop::ReloadResult error{};
                error.error = std::move(message);
                pending->done(std::move(error));
            };
            if (pending->endpoint != ctx.http_ctrl.endpoint_generation()) return fail("operation-interrupted");
            if (pending->id && reply.ok && pending->id != op.operation_id) return fail("unexpected-operation");
            if (!reply.ok || op.state != "pending") {
                if (!op.restart_required && (!reply.ok || op.state != "succeeded")) {
                    op.ok = false;
                    if (op.error.empty() || op.error.size() > 256 || op.error.find_first_of("\r\n") != op.error.npos)
                        op.error = "operation-unconfirmed";
                }
                return pending->done(std::move(op));
            }
            if (!op.operation_id || std::chrono::steady_clock::now() >= pending->deadline)
                return fail("operation-unconfirmed");
            pending->id = op.operation_id;
            // A 202 may include provisional restart reasons. Keep polling until
            // the core records a final outcome, without occupying the worker.
            on_ui_thread(ctx.weak_ui, [pending = std::move(pending)](auto&) {
                auto weak = pending->ctx.weak_ui;
                slint::Timer::single_shot(std::chrono::milliseconds(250), [weak, pending] {
                    if (pending->stop.stop_requested() || !weak.lock()) return;
                    // A rejected post means the application is shutting down.
                    (void)pending->ctx.worker.post([pending] {
                        if (pending->stop.stop_requested()) return;
                        auto& ctx = pending->ctx;
                        if (!ctx.supervisor.running() || pending->endpoint != ctx.http_ctrl.endpoint_generation())
                            return follow(pending, {false, 409, "operation-interrupted"});
                        auto path = std::format("/v1/operations/{}", pending->id);
                        follow(pending, ctx.http_ctrl.request("GET", path));
                    });
                });
            });
        }
    }

    auto follow_operation(WorkspaceUiContext& ctx, desktop::HttpReply reply,
                          OperationCallback done, std::stop_token stop) -> void {
        auto pending = std::make_shared<PendingOperation>(
            PendingOperation{ctx, std::move(done), stop, ctx.http_ctrl.endpoint_generation()});
        follow(std::move(pending), std::move(reply));
    }
}
