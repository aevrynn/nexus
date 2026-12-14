module;
#include <csignal>

module cli.watch_signal_arm;
import std;
import capy;
import corosio;

namespace cli::rule_fetch_detail {
    namespace {
        using WakePtr = std::shared_ptr<capy::BoundWake<corosio::io_context>>;

        struct ArmRegistry {
            std::mutex mu;
            std::uint64_t next_id = 1;
            std::vector<std::pair<std::uint64_t, WakePtr>> arms;
        };

        auto arm_registry() noexcept -> ArmRegistry& {
            static ArmRegistry reg;
            return reg;
        }

        auto register_arm(WakePtr const& wake) -> std::uint64_t {
            std::uint64_t id = 0;
            {
                auto& reg = arm_registry();
                std::lock_guard lk(reg.mu);
                id = reg.next_id++;
                reg.arms.emplace_back(id, wake);
            }
            if (interrupted.load(std::memory_order_acquire)) (void)wake->notify();
            return id;
        }

        auto unregister_arm(std::uint64_t id) noexcept -> void {
            if (id == 0) return;
            auto& reg = arm_registry();
            std::lock_guard lk(reg.mu);
            std::erase_if(reg.arms, [id](auto const& entry) { return entry.first == id; });
        }

        auto notify_all_arms() noexcept -> void {
            std::vector<WakePtr> snapshot;
            {
                auto& reg = arm_registry();
                std::lock_guard lk(reg.mu);
                snapshot.reserve(reg.arms.size());
                for (auto const& [_, wake] : reg.arms) snapshot.push_back(wake);
            }
            for (auto const& wake : snapshot) {
                if (wake) (void)wake->notify();
            }
        }
    }

    Signals::Signals() noexcept {
        try {
            auto ec_int = set_.add(SIGINT, corosio::signal_set::dont_care);
            auto ec_term = set_.add(SIGTERM, corosio::signal_set::dont_care);
            if (ec_int || ec_term) return;
            installed_ = true;
            auto wait_signals = [](corosio::signal_set& s) -> capy::task<> {
                for (;;) {
                    auto [ec, signo] = co_await s.wait();
                    if (ec) co_return;
                    (void)signo;
                    interrupted.store(1, std::memory_order_release);
                    notify_all_arms();
                }
            };
            capy::run_async(io_.get_executor())(wait_signals(set_));
            worker_ = std::jthread([this] { io_.run(); });
        } catch (...) {
            installed_ = false;
        }
    }

    Signals::~Signals() {
        if (!installed_) return;
        try {
            auto cancel_task = [](corosio::signal_set& s) -> capy::task<> {
                s.cancel();
                co_return;
            };
            capy::run_async(io_.get_executor())(cancel_task(set_));
        } catch (...) {
            io_.stop();
        }
        if (worker_.joinable()) worker_.join();
    }

    WatchSignalArm::WatchSignalArm(corosio::io_context& ctx, std::stop_source& stop, bool watch_mode)
        : ctx_(&ctx) {
        if (!watch_mode) return;
        try {
            wake_ = std::make_shared<capy::BoundWake<corosio::io_context>>();
            wake_->attach(ctx);
            reg_id_ = register_arm(wake_);
            if (interrupted.load(std::memory_order_acquire)) {
                stop.request_stop();
                return;
            }
            active_ = true;
            auto waiter = [](WakePtr w, std::stop_source& s) -> capy::task<> {
                (void)co_await w->event().wait();
                if (interrupted.load(std::memory_order_acquire)) s.request_stop();
            };
            capy::run_async(ctx.get_executor(),
                [this]() noexcept { active_ = false; },
                [this](std::exception_ptr) noexcept { active_ = false; })(waiter(wake_, stop));
        } catch (...) {
            disarm();
            if (wake_) {
                wake_->close();
                wake_.reset();
            }
        }
    }

    auto WatchSignalArm::disarm() noexcept -> void {
        unregister_arm(std::exchange(reg_id_, 0));
        if (wake_) (void)wake_->notify();
    }

    WatchSignalArm::~WatchSignalArm() {
        disarm();
        while (active_ && ctx_) {
            if (ctx_->stopped()) ctx_->restart();
            if (!ctx_->poll() && !ctx_->run_one()) break;
        }
        if (wake_) {
            wake_->close();
            wake_.reset();
        }
    }

    auto wait_watch_interval_on(corosio::io_context* client_ctx,
                                std::chrono::steady_clock::time_point next) -> void {
        if (interrupted.load(std::memory_order_acquire) || std::chrono::steady_clock::now() >= next) return;
        auto run_on = [&](corosio::io_context& ctx) {
            auto wake = std::make_shared<capy::BoundWake<corosio::io_context>>();
            wake->attach(ctx);
            auto const reg_id = register_arm(wake);
            struct CleanupGuard {
                std::uint64_t id;
                WakePtr const& w;
                ~CleanupGuard() {
                    unregister_arm(id);
                    w->close();
                }
            } cleanup{reg_id, wake};
            if (interrupted.load(std::memory_order_acquire)) return;
            bool done = false;
            auto waiter = [](WakePtr w, std::chrono::steady_clock::time_point dl) -> capy::task<> {
                (void)co_await corosio::timeout(w->event().wait(), dl);
            };
            ctx.restart();
            capy::run_async(ctx.get_executor(),
                [&]() noexcept { done = true; ctx.stop(); },
                [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(waiter(wake, next));
            while (!done) {
                if (ctx.stopped()) ctx.restart();
                if (!ctx.run() && !ctx.stopped()) break;
            }
        };
        if (client_ctx) {
            run_on(*client_ctx);
            return;
        }
        auto local_io = corosio::make_io_context(false);
        run_on(local_io);
    }
}
