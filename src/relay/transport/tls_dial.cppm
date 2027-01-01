// Physical and detoured TLS dials share resolution, deadlines and retries.
// Hosts and pre-parsed endpoints belong to the connection's profile.
module relay:tls_dial;
import std;
import net.connect_stage;
import capy;
import corosio;
import proxy.v5;
import tls.profiles;
import tls.connector;
import quic.ech_config;
import :types;
import :reality_client;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;

namespace relay::tls_dial {
    struct Resolver {
        Session& session;
        auto connect_stage() noexcept -> net::ConnectStage& { return session.connect_stage; }
        corosio::io_context& context;
        std::string_view host;
        std::uint16_t port;
        std::optional<std::size_t> bootstrap;
        corosio::endpoint const* fixed=nullptr;
        DnsSlot slot{};
        std::optional<corosio::endpoint>* connected_peer = nullptr;

        auto static_endpoint() const -> corosio::endpoint const* {
            return fixed && valid_bootstrap_endpoint(session, *fixed) ? fixed : nullptr;
        }
        auto resolve(Clock::time_point deadline) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
            if (bootstrap)
                return resolve_bootstrap_owned(session,context,slot,*bootstrap,std::string(host),port,deadline);
            return resolve_local_owned(session,context,slot,std::string(host),port,deadline);
        }
        auto resolve_for_routes(Clock::time_point deadline) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
            auto result = co_await resolve(deadline);
            if (result) session.record_physical_candidates(*result);
            co_return result;
        }
        auto operator()(Clock::time_point deadline) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
            return session.physical_peers ? resolve_for_routes(deadline) : resolve(deadline);
        }
        auto connected(corosio::endpoint const& endpoint) noexcept -> void {
            if (connected_peer) *connected_peer = endpoint;
            if (session.physical_peer || session.physical_peers) session.record_physical_peer(endpoint);
        }
        auto cancel() noexcept -> void { slot.cancel(); }
    };

    struct Lower {
        using Candidates=LowerConnector::Candidates;
        Session& session;
        auto connect_stage() noexcept -> net::ConnectStage& { return session.connect_stage; }
        LowerConnector connector;
        corosio::endpoint const* fixed;
        Lower(Session& state,corosio::io_context& context,TunnelFactory const& detour,
              std::string_view host,std::uint16_t port,std::optional<std::size_t> bootstrap,
              corosio::endpoint const* address = nullptr)
            : session(state),connector{{},&context,&detour,host,port,bootstrap},fixed(address) {}

        auto connect(Clock::time_point deadline, Candidates& candidates) -> capy::task<TunnelConnectResult> {
            return connector.connect(session, deadline, candidates, fixed);
        }
        auto retry() noexcept -> bool { return connector.retry(); }
        auto read(std::span<std::uint8_t> bytes) { return connector.tunnel->read(bytes); }
        auto send(std::span<std::uint8_t const> bytes) { return connector.tunnel->send(bytes); }
        auto close_output() { return connector.tunnel->close_output(); }
        auto cancel() noexcept -> void { connector.cancel(); }
    };

    class Connector {
        using Transport = tls::detail::UnifiedConnector<Resolver, Lower, Attempt>;
        using Result = tls::detail::ConnectResult;
        using Retry = tls::detail::EchRetry;
        Attempt identity_;
        Transport transport_;

        auto start_authenticated(this Connector& self, Clock::time_point deadline) -> capy::task<Result> {
            auto result = co_await self.transport_.start(deadline);
            if (result != Result::connected || self.identity_.verified()) co_return result;
            auto* app = self.transport_.application();
            if (!app) co_return Result::failed;
            auto const* negotiated = self.transport_.negotiated();
            auto until = std::min(deadline, Clock::now() + std::chrono::seconds(2));
            if (!negotiated || !negotiated->alpn || !std::ranges::equal(*negotiated->alpn, std::string_view("h2"))) {
                auto request = std::format("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                                           self.identity_.custom->profile().server_name);
                (void)co_await app->send({reinterpret_cast<std::uint8_t const*>(request.data()), request.size()}, until);
            }
            (void)co_await app->close_notify(until);
            co_return Result::failed;
        }
    public:
        using Socket = Transport::Socket;
        template<class Config>
        Connector(tls::detail::TransportMode mode, corosio::io_context& context, Resolver resolver,
                  Config const& profile, TcpSocketOptions options)
            : identity_(profile), transport_(mode, context, std::move(resolver), identity_, std::move(options)) {}
        template<class Config, class... Args>
        Connector(corosio::io_context& context, Config const& profile, std::in_place_t, Args&&... args)
            : identity_(profile), transport_(context, identity_, std::in_place, std::forward<Args>(args)...) {}
        auto start(this Connector& self, Clock::time_point deadline, quic::EchConfig const* ech = nullptr,
                   Retry retry = {}) -> capy::task<Result> {
            if (self.identity_.custom) return self.start_authenticated(deadline);
            return self.transport_.start(deadline, ech, std::move(retry));
        }
        auto cancel(this Connector& self) noexcept -> void { self.transport_.cancel(); }
        [[nodiscard]] auto application(this Connector& self) noexcept { return self.transport_.application(); }
        [[nodiscard]] auto negotiated(this Connector const& self) noexcept { return self.transport_.negotiated(); }
    };
}
