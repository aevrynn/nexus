module;
#include "../../../include/nexus/protocol_http.h"
module relay:http_outbound_common;
import std;
import :http_stream;
import net.connection_pool;
import net.operation_token;
import platform.ip_address;
import capy;
import corosio;
import :types;
import :relay_pool;
import :session_interface;

namespace relay::http_outbound {
    inline auto format_authority(corosio::endpoint const& ep) -> std::string {
        return ep.is_v6()
            ? "[" + ep.address().to_v6().to_string() + "]:" + std::to_string(ep.port())
            : ep.address().to_v4().to_string() + ":" + std::to_string(ep.port());
    }

    inline auto format_domain_authority(std::string_view host, std::uint16_t port) -> std::string {
        auto ip = platform::parse_ip_address(host);
        if (ip && ip->size == 16 && !host.starts_with('['))
            return "[" + std::string(host) + "]:" + std::to_string(port);
        return std::string(host) + ":" + std::to_string(port);
    }

    inline auto stream_timeout(http_stream::Profile const& profile, bool closing = false) noexcept -> std::chrono::milliseconds {
        return std::chrono::milliseconds(closing ? profile.plan.close_ms : profile.plan.io_ms);
    }

    template<class Conn>
    struct HttpConnectionPool {
        using Pool = net::ConnectionPool<Conn, true>;

        OutboundContext env_;
        Pool pool;
        capy::async_mutex starting;
        PoolReaper reaper_;
        Conn* starting_conn = nullptr;
        bool stopped = false;

        HttpConnectionPool(OutboundContext const& env, std::size_t max_sessions, std::uint32_t rotation_ms, std::uint32_t idle_ms)
            : env_(env),
              pool(net::PoolOptions{.max_sessions = max_sessions, .min_idle = 0,
                                    .idle_timeout = std::chrono::milliseconds(idle_ms), .max_leases = std::size_t{0},
                                    .rotation_interval = std::chrono::milliseconds(rotation_ms)}) {}

        auto environment() const noexcept -> OutboundContext const& { return env_; }
        auto start_reaper() -> void { reaper_.start(env_.context,pool); }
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
        auto wait = corosio::timeout(w.starting.scoped_lock(), deadline);
        auto [lock_ec, lock] = co_await net::OperationToken(std::move(wait), caller_stop);
        if (lock_ec || caller_stop.stop_requested() || w.stopped || Clock::now() >= deadline)
            co_return Result{.error = Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed};
        if (auto reused = w.pool.acquire(exclude_seq)) co_return Result{.lease = std::move(*reused), .reused = true};
        w.pool.reap(Clock::now());
        auto slot = w.pool.reserve();
        if (!slot) co_return Result{.error = TunnelConnectResult::failed};
        auto result = co_await w.dial(*slot, caller_stop, deadline);
        if (result.lease) w.reaper_.added(w.pool.size());
        co_return result;
    }

    template<class Worker, class Profile, class LeaseOpt, class StreamPtr, class FallbackFn = std::nullptr_t>
    auto connect_auth_pooled(Worker& worker, Profile const& profile, Session& session, std::stop_source& stop,
                             bool const& canceled, bool& ready, LeaseOpt& lease, StreamPtr& stream,
                             std::string authority, Clock::time_point deadline, FallbackFn on_fallback = nullptr)
        -> capy::task<TunnelConnectResult> {
        if (ready || canceled || session.closed) co_return TunnelConnectResult::failed;
        std::uint64_t skip_seq = 0;
        for (int attempt = 0; attempt < 2; ++attempt) {
            auto res = co_await acquire_pooled_connection(worker, stop, deadline, skip_seq);
            if constexpr (requires { res.h1_fallback; }) {
                if (res.h1_fallback)
                    co_return co_await on_fallback(std::move(res.h1_fallback), std::string_view(authority), deadline);
            }
            if (!res.lease) co_return res.error;
            lease.emplace(std::move(*res.lease));
            auto open_dl = deadline;
            if (attempt == 0 && res.reused) {
                auto ms = profile.http->plan.reused_open_ms;
                open_dl = std::min(deadline, Clock::now() + std::chrono::milliseconds(ms));
            }
            auto open_op = lease->connection().open_connect(authority, *profile.http, open_dl);
            auto st = co_await net::OperationToken(std::move(open_op), stop);
            if (st && !canceled && !session.closed) {
                stream = std::move(*st);
                ready = true;
                co_return TunnelConnectResult::connected;
            }
            if (st) (*st)->release();
            auto now = Clock::now();
            bool usable = lease->connection().usable();
            auto leases = lease->connection().leased_count();
            auto action = profile.http->retry({leases, attempt != 0, res.reused, usable,
                st.has_value() || canceled || session.closed, now >= open_dl, now >= deadline});
            if (canceled || session.closed || st || now >= deadline) {
                lease.reset();
                co_return action == http_stream::Retry::expired || now >= deadline
                    ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
            if (action == http_stream::Retry::retire) lease->connection().stop();
            else if (action == http_stream::Retry::skip) skip_seq = lease->sequence();
            lease.reset();
            if (action != http_stream::Retry::retire && action != http_stream::Retry::skip)
                co_return action == http_stream::Retry::expired ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
        }
        co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
    }
}
