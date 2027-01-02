module relay:http_connection_pool;
import std;
import net.connection_pool;
import net.operation_token;
import capy;
import corosio;
import :types;
import :relay_pool;
import :session_interface;

namespace relay::http_outbound {
    template<class Conn>
    struct HttpConnectionPool {
        using Pool = net::ConnectionPool<Conn, true>;

        OutboundContext env_;
        Pool pool;
        capy::async_mutex starting;
        PoolReaper reaper_;
        Conn* starting_conn = nullptr;
        bool stopped = false;

        HttpConnectionPool(OutboundContext const& env, std::size_t max_sessions, std::uint32_t rotation_ms = 0, std::uint32_t idle_ms = 30000)
            : env_(env),
              pool(net::PoolOptions{.max_sessions = max_sessions, .min_idle = 0,
                                    .idle_timeout = std::chrono::milliseconds(idle_ms), .max_leases = std::size_t{0},
                                    .rotation_interval = std::chrono::milliseconds(rotation_ms)}) {}

        auto environment() const noexcept -> OutboundContext const& { return env_; }
        auto start_reaper() -> void { reaper_.start(env_.context,pool); }
        auto drained() const noexcept -> bool { return !reaper_.active() && !starting_conn && pool.drained(); }
        auto stop() noexcept -> void {
            stopped = true;
            reaper_.stop();
            if (auto* active = starting_conn) active->stop();
            pool.stop();
        }
    };

    template<class Worker>
    auto acquire_pooled_connection(Worker& w, std::stop_source& caller_stop, Clock::time_point deadline,
                                   std::uint64_t exclude_seq = 0)
        -> capy::task<typename Worker::AcquireResult> {
        using Result = typename Worker::AcquireResult;
        if (w.stopped || caller_stop.stop_requested()) co_return Result{.error = TunnelConnectResult::failed};
        if (Clock::now() >= deadline) co_return Result{.error = TunnelConnectResult::timeout};
        w.pool.reap(Clock::now());
        if (auto reused = w.pool.acquire(exclude_seq)) co_return Result{.lease = std::move(*reused), .reused = true};
        auto waiting = w.starting.is_locked();
        auto lock_op = w.starting.scoped_lock();
        auto [lock_ec, lock] = waiting
            ? co_await net::OperationToken(corosio::timeout(std::move(lock_op), deadline), caller_stop)
            : co_await std::move(lock_op);
        if (lock_ec || caller_stop.stop_requested() || w.stopped || Clock::now() >= deadline)
            co_return Result{.error = Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed};
        if (waiting) {
            if (auto reused = w.pool.acquire(exclude_seq)) co_return Result{.lease = std::move(*reused), .reused = true};
            w.pool.reap(Clock::now());
        }
        auto slot = w.pool.reserve();
        if (!slot) co_return Result{.error = TunnelConnectResult::failed};
        auto result = co_await w.dial(*slot, caller_stop, deadline);
        if (result.lease) w.reaper_.added(w.pool.size());
        co_return result;
    }

}
