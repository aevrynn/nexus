export module relay.quic_worker;
import std;
import capy;
import corosio;
import relay;
import platform.socket_options;

export namespace relay {
    // One executor per listener shard. Only maintenance crosses the table.
    // Packet, stream and socket callbacks keep their concrete types.
    class QuicWorker {
    public:
        virtual ~QuicWorker() = default;
        virtual auto prepare(corosio::endpoint, unsigned index, unsigned count)
            -> std::expected<std::uint16_t, std::string> = 0;
        virtual auto start() -> void = 0;
        virtual auto run_loop() noexcept -> void = 0;

        using Clock = std::chrono::steady_clock;
        struct Activity { bool sessions, tasks; };
        enum class Progress { idle, ready, stop };
        Server routing{RoutingOnly{}};
        std::shared_ptr<capy::BoundWake<corosio::io_context>> wake =
            std::make_shared<capy::BoundWake<corosio::io_context>>();

        auto attach_wake() noexcept -> void {
            wake->attach(routing.executor_context());
            routing.set_traffic_close_wake(this, [](void* ctx) noexcept { static_cast<QuicWorker*>(ctx)->post_wake(); });
        }
        auto post_wake() noexcept -> void { (void)wake->notify(); }
        auto close_wake() noexcept -> void { wake->close(); }
        auto try_queue_probe(std::shared_ptr<OutboundProbe> const& probe) -> bool {
            return wake->with_lock_and_notify([&] {
                if (!routing.queue_outbound_probe(probe)) return false;
                probe_pending_.store(true, std::memory_order_release);
                return true;
            });
        }

    private:
        struct Operations {
            bool (*stopping)(QuicWorker&) noexcept;
            Activity (*dispatch)(QuicWorker&);
            void (*expire)(QuicWorker&, Clock::time_point);
            Progress (*maintain)(QuicWorker&);
            bool (*begin_shutdown)(QuicWorker&) noexcept;
            bool (*quiescent)(QuicWorker&) noexcept;
            void (*end_shutdown)(QuicWorker&) noexcept;
            void (*stop)(QuicWorker&) noexcept;
            bool (*drained)(QuicWorker&) noexcept;
            void (*drain)(QuicWorker&) noexcept;
            void (*failure)(QuicWorker&, std::exception_ptr) noexcept;
        };
        std::atomic_bool probe_pending_{false};
        bool done_ = false;

        auto maintain(Operations const& ops) -> capy::task<> {
            using namespace std::chrono_literals;
            auto due = Clock::now();
            auto last_tasks = due;
            bool reclaim = false;
            auto& event = wake->event();
            while (!ops.stopping(*this)) {
                event.clear();
                if (ops.stopping(*this)) break;
                if (probe_pending_.exchange(false, std::memory_order_acq_rel)) routing.start_pending_probe();
                routing.process_traffic_closes();
                auto const [sessions, tasks] = ops.dispatch(*this);
                auto const now = Clock::now();
                bool const active = sessions || tasks;
                if (tasks) { reclaim = true; last_tasks = now; }
                if (active) due = std::min(due, now + 50ms);
                if (now >= due) {
                    routing.start_pending_probe();
                    routing.maintain_dns_transports();
                    routing.process_traffic_closes();
                    ops.expire(*this, now);
                    if (!tasks && reclaim && now - last_tasks >= 500ms) {
                        reclaim = false;
                        platform::reclaim_thread_buffers();
                    }
                    due = now + ((active || reclaim) ? 50ms : 2000ms);
                }
                auto progress = ops.maintain(*this);
                if (progress == Progress::stop) break;
                if (progress == Progress::ready || event.is_set() || probe_pending_.load(std::memory_order_acquire)) continue;
                (void)co_await corosio::timeout(event.wait(), due);
            }
            close_wake();
            if (ops.begin_shutdown(*this)) {
                auto const deadline = Clock::now() + 250ms;
                while (!ops.quiescent(*this)) {
                    auto now = Clock::now();
                    if (now >= deadline) break;
                    event.clear();
                    ops.drain(*this);
                    if (ops.quiescent(*this)) break;
                    (void)co_await corosio::timeout(event.wait(), std::min(deadline, now + 10ms));
                }
                ops.drain(*this);
                ops.end_shutdown(*this);
            }
            ops.stop(*this);
            while (!ops.drained(*this)) {
                event.clear();
                ops.drain(*this);
                if (ops.drained(*this)) break;
                (void)co_await corosio::timeout(event.wait(), Clock::now() + 10ms);
            }
            ops.drain(*this);
        }

        // The operations have static lifetime. On an executor exception, stop
        // admissions and finish the same root task before releasing the owner.
        auto run(Operations const& ops) noexcept -> void {
            auto& context = routing.executor_context();
            bool launched = false;
            try {
                context.restart();
                capy::run_async(context.get_executor(),
                    [this, &context]() noexcept { done_ = true; context.stop(); },
                    [this, &context, &ops](std::exception_ptr ex) noexcept {
                        ops.failure(*this, std::move(ex));
                        ops.stop(*this);
                        done_ = true;
                        context.stop();
                    })(maintain(ops));
                launched = true;
                if (!done_) (void)context.run();
            } catch (...) { ops.failure(*this, std::current_exception()); }
            close_wake();
            if ((!launched || done_) && ops.drained(*this)) return;
            ops.stop(*this);
            wake->event().set();
            // Only startup failures and exceptions reach this path. Dispatch
            // pending cancellations instead of polling a fixed time slice.
            while ((launched && !done_) || !ops.drained(*this)) {
                ops.drain(*this);
                if ((!launched || done_) && ops.drained(*this)) break;
                try {
                    context.restart();
                    if (!context.run_one()) break;
                } catch (...) { ops.failure(*this, std::current_exception()); }
            }
        }

    protected:
        template<class Worker>
        static auto run_worker(Worker& w) noexcept -> void {
            static constexpr Operations ops{
                [](QuicWorker& s) noexcept { return static_cast<Worker&>(s).stopping(); },
                [](QuicWorker& s) { return static_cast<Worker&>(s).dispatch(); },
                [](QuicWorker& s, Clock::time_point now) { static_cast<Worker&>(s).expire(now); },
                [](QuicWorker& s) { return static_cast<Worker&>(s).update(); },
                [](QuicWorker& s) noexcept { return static_cast<Worker&>(s).begin_shutdown(); },
                [](QuicWorker& s) noexcept { return static_cast<Worker&>(s).quiescent(); },
                [](QuicWorker& s) noexcept { static_cast<Worker&>(s).end_shutdown(); },
                [](QuicWorker& s) noexcept { static_cast<Worker&>(s).begin_stop(); },
                [](QuicWorker& s) noexcept { return static_cast<Worker&>(s).drained(); },
                [](QuicWorker& s) noexcept { static_cast<Worker&>(s).drain(); },
                [](QuicWorker& s, std::exception_ptr e) noexcept { static_cast<Worker&>(s).failure(std::move(e)); }
            };
            w.run(ops);
        }
    };
}
