module relay:naive_outbound_common;
import std;
import crypto;
import net.connection_pool;
import net.operation_token;
import platform.ip_address;
import capy;
import corosio;
import :types;
import :session_interface;

namespace relay::naive_out_detail {
    inline auto cleanse_secret(std::string& s) noexcept -> void {
        if (!s.empty())
            crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size()));
    }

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

    template<class Conn>
    struct NaivePoolBase {
        using Pool = net::ConnectionPool<Conn, true>;

        OutboundContext environment;
        Pool pool;
        capy::async_mutex starting;
        capy::async_event stop_ev_;
        Conn* starting_conn = nullptr;
        bool stopped = false;
        bool reaper_active_ = false;

        NaivePoolBase(OutboundContext const& env, std::size_t max_sessions, std::uint32_t rotation_ms)
            : environment(env),
              pool(net::PoolOptions{.max_sessions = max_sessions, .min_idle = 0,
                                    .idle_timeout = std::chrono::seconds(120), .max_leases = std::size_t{0},
                                    .rotation_interval = std::chrono::milliseconds(rotation_ms)}) {}

        auto reap_loop() -> capy::task<> {
            struct Done { bool& flag; ~Done() { flag = false; } } done{reaper_active_};
            while (!stopped) {
                stop_ev_.clear();
                if (stopped) break;
                auto [ec] = co_await corosio::timeout(stop_ev_.wait(), Clock::now() + std::chrono::seconds(10));
                if (stopped || ec != capy::cond::timeout) break;
                pool.reap(Clock::now());
            }
        }

        auto start_reaper() -> void {
            if (stopped || reaper_active_) return;
            reaper_active_ = true;
            capy::run_async(environment.context.get_executor(), [] {}, [this](std::exception_ptr) noexcept {
                reaper_active_ = false;
            })(reap_loop());
        }

        auto stop() noexcept -> void {
            stopped = true;
            stop_ev_.set();
            if (auto* active = starting_conn) active->stop();
            pool.stop();
        }
    };

    template<class Result, class Worker, class DialFn>
    auto acquire_pooled_connection(Worker& w, std::stop_source& caller_stop, Clock::time_point deadline,
                                   bool allow_reuse, std::uint64_t exclude_seq, DialFn&& dial_fn)
        -> capy::task<Result> {
        if (w.stopped || caller_stop.stop_requested()) co_return Result{.error = TunnelConnectResult::failed};
        if (Clock::now() >= deadline) co_return Result{.error = TunnelConnectResult::timeout};
        w.pool.reap(Clock::now());
        if (allow_reuse) {
            if (auto reused = w.pool.acquire(exclude_seq)) co_return Result{.lease = std::move(*reused), .reused = true};
        }
        auto wait = corosio::timeout(w.starting.scoped_lock(), deadline);
        auto [lock_ec, lock] = co_await net::OperationToken(std::move(wait), caller_stop);
        if (lock_ec || caller_stop.stop_requested() || w.stopped || Clock::now() >= deadline)
            co_return Result{.error = Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed};
        if (allow_reuse) {
            if (auto reused = w.pool.acquire(exclude_seq)) co_return Result{.lease = std::move(*reused), .reused = true};
        }
        w.pool.reap(Clock::now());
        auto slot = w.pool.reserve();
        if (!slot) co_return Result{.error = TunnelConnectResult::failed};
        co_return co_await dial_fn(*slot);
    }

    template<class Worker, class Profile, class LeaseOpt, class StreamPtr, class FallbackFn>
    auto connect_auth_pooled(Worker& worker, Profile const& profile, Session& session, std::stop_source& stop,
                             bool const& canceled, bool& ready, LeaseOpt& lease, StreamPtr& stream,
                             std::string const& authority, Clock::time_point deadline, FallbackFn&& on_fallback)
        -> capy::task<TunnelConnectResult> {
        if (ready || canceled || session.closed) co_return TunnelConnectResult::failed;
        std::uint64_t skip_seq = 0;
        for (int attempt = 0; attempt < 2; ++attempt) {
            auto res = co_await worker.acquire(stop, deadline, true, skip_seq);
            if constexpr (requires { res.h1_fallback; }) {
                if (res.h1_fallback) co_return co_await on_fallback(std::move(res.h1_fallback));
            }
            if (!res.lease) co_return res.error;
            lease.emplace(std::move(*res.lease));
            auto open_dl = (attempt == 0 && res.reused) ? std::min(deadline, Clock::now() + std::chrono::seconds(3)) : deadline;
            auto open_op = lease->connection().open_connect(
                authority, profile.auth_header, profile.extra_headers, profile.padding, open_dl);
            auto st = co_await net::OperationToken(std::move(open_op), stop);
            if (st && !canceled && !session.closed) {
                stream = std::move(*st);
                ready = true;
                co_return TunnelConnectResult::connected;
            }
            if (st) (*st)->release();
            bool const retry = !st && attempt == 0 && res.reused &&
                (!lease->connection().usable() || Clock::now() >= open_dl) &&
                !canceled && !session.closed && Clock::now() < deadline;
            skip_seq = 0;
            if (retry) {
                if (!lease->connection().usable() || lease->connection().leased_count() <= 1)
                    lease->connection().stop();
                else
                    skip_seq = lease->sequence();
            }
            lease.reset();
            if (retry) continue;
            co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
        }
        co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
    }
}
