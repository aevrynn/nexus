// Shared by native streams and host TCP calls. The caller owns candidates,
// options and preparation_failed until the timed operation has completed.
module relay:physical_dial;
import std;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :internal_decls;

namespace relay {
    inline auto physical_dial(corosio::tcp_socket& socket, std::span<corosio::endpoint const> candidates,
                              TcpSocketOptions const& options, bool& preparation_failed, Clock::time_point deadline,
                              std::uint32_t* selected_interface = nullptr) {
        return corosio::timeout(connect_valid_destinations(socket, candidates, options, preparation_failed, deadline, selected_interface), deadline);
    }

    inline auto dial_result(std::error_code error, bool preparation_failed, Clock::time_point deadline,
                            bool cancelled) noexcept -> TunnelConnectResult {
        if (cancelled) return TunnelConnectResult::failed;
        if (capy::is_timeout(error) || error == std::errc::timed_out || Clock::now() >= deadline)
            return TunnelConnectResult::timeout;
        if (!error) return TunnelConnectResult::connected;
        return preparation_failed ? TunnelConnectResult::failed : TunnelConnectResult::retryable;
    }
}
