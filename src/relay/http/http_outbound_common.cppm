module;
#include "../../../include/nexus/protocol_http.h"
module relay:http_outbound_common;
import std;
import :http_stream;
import :http_connection_pool;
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
