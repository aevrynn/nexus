// Physical and detoured TLS dials share resolution, deadlines and retries.
// Hosts and pre-parsed endpoints belong to the connection's profile.
module relay:tls_dial;
import std;
import capy;
import corosio;
import functional;
import proxy.v4;
import tls.profiles;
import tls.connector;
import quic.ech_config;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;

namespace relay::tls_dial {
    struct Resolver {
        Session& session;
        corosio::io_context& context;
        std::string_view host;
        std::uint16_t port;
        std::optional<std::size_t> bootstrap;
        corosio::endpoint const* fixed=nullptr;
        DnsSlot slot{};

        auto static_endpoint() const noexcept -> corosio::endpoint const* { return fixed; }
        auto operator()(Clock::time_point deadline) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
            if (bootstrap)
                return resolve_bootstrap_owned(session,context,slot,*bootstrap,std::string(host),port,deadline);
            return resolve_local_owned(session,context,slot,std::string(host),port,deadline);
        }
        auto connected(corosio::endpoint const& endpoint) noexcept -> void {
            if (session.physical_peer || session.physical_peers) session.record_physical_peer(endpoint);
        }
        auto cancel() noexcept -> void { slot.cancel(); }
    };

    struct Lower {
        using Candidates=LowerConnector::Candidates;
        Session& session;
        LowerConnector connector;
        Lower(Session& state,corosio::io_context& context,TunnelFactory const& detour,
              std::string_view host,std::uint16_t port,std::optional<std::size_t> bootstrap)
            : session(state),connector{{},&context,&detour,host,port,bootstrap} {}

        auto connect(Clock::time_point deadline,Candidates& candidates) -> capy::task<tls::detail::ConnectResult> {
            using Result=tls::detail::ConnectResult;
            switch (co_await connector.connect(session,deadline,candidates)) {
            case TunnelConnectResult::connected: co_return Result::connected;
            case TunnelConnectResult::retryable: co_return Result::retryable;
            case TunnelConnectResult::failed: co_return Result::failed;
            case TunnelConnectResult::timeout: co_return Result::timeout;
            }
            std::terminate();
        }
        auto retry() noexcept -> bool { return connector.retry(); }
        auto read(std::span<std::uint8_t> bytes) { return connector.tunnel->read(bytes); }
        auto send(std::span<std::uint8_t const> bytes) { return connector.tunnel->send(bytes); }
        auto close_output() { return connector.tunnel->close_output(); }
        auto cancel() noexcept -> void { connector.cancel(); }
    };

    using Connector=tls::detail::UnifiedConnector<Resolver,Lower,tls::ShapedClientProfile>;
}

template auto tls::detail::UnifiedConnector<relay::tls_dial::Resolver,relay::tls_dial::Lower,tls::ShapedClientProfile>::start(
    tls::detail::ConnectClock::time_point,quic::EchConfig const*,
    functional::move_only_function<std::optional<quic::EchConfig>(std::span<std::uint8_t const>)>)
    -> capy::task<tls::detail::ConnectResult>;
