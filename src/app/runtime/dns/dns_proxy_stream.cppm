export module cli.dns_proxy_stream;
import std;
import dns.corosio_query;
import relay;
import cli.routed_tls;
import tls.connector;
import tls.profiles;

export namespace cli::dns_proxy_detail {
    using Clock=std::chrono::steady_clock;
    using Error=dns::detail::UdpError;
    using Io=dns::detail::dns_io::io_context;
    using Endpoint=dns::detail::dns_io::endpoint;
    using ConnectResult=tls::detail::ConnectResult;
    namespace capy=dns::detail::dns_capy;

    struct Dial {
        relay::Server& server;
        RoutedStream stream;
        std::size_t outbound;
        Endpoint endpoint;

        struct Candidates {};

        auto connect(Clock::time_point deadline,Candidates&) -> capy::task<ConnectResult> {
            switch (co_await server.open_stream(stream.session,outbound,endpoint,deadline)) {
            case relay::PacketConnectResult::connected: co_return ConnectResult::connected;
            case relay::PacketConnectResult::retryable: co_return ConnectResult::retryable;
            case relay::PacketConnectResult::timeout: co_return ConnectResult::timeout;
            case relay::PacketConnectResult::failed: co_return ConnectResult::failed;
            }
            std::unreachable();
        }

        // The DNS bootstrap caller owns endpoint selection and retry.
        auto retry() noexcept -> bool { return false; }
        auto cancel() noexcept -> void { stream.cancel(); }
    };

    using Connector = tls::detail::LayerConnector<Dial, tls::ClientProfile>;
}
