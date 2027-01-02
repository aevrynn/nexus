module;
#include "../../../include/nexus/protocol_http_record.h"
module relay:grpc_pool;
import std;
import grpc.headers;
import grpc.limits;
import http2.client_channel;
import tls.connector;
import quic.ech_config;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :quic_ech;
import :tls_dial;
import :reality_client;
import :grpc_client;
import :transport_helpers;
import :http_record_io;
import :http_h2_connection;
import :http_connection_pool;

namespace relay::grpc_pool {
    namespace g = grpc;
    using Mode = tls::detail::TransportMode;

    struct EndpointSpec {
        std::string_view host;
        std::uint16_t port;
        std::optional<std::size_t> bootstrap;
        tls_dial::Profile const* tls;
        g::RequestProfile const& request;
        g::ResponsePolicy response;
        g::Limits limits;
        std::size_t max_sessions;
        quic_ech::Profile const* ech = nullptr;
        std::optional<corosio::endpoint> fixed = bootstrap ? std::nullopt : parse_static_endpoint(host, port);
    };

    class Node {
        using Connector = tls_dial::Connector;
        corosio::io_context& context_;
        std::uint16_t port_;
        std::optional<std::size_t> bootstrap_;
        quic_ech::Profile const* ech_;
        bool authenticated_;
        DnsSlot ech_dns_;
        Session state_;
        std::optional<Connector> connector_;
    public:
        using Socket = typename Connector::Socket;
        inline Node(OutboundContext const& environment, EndpointSpec const& spec, TunnelFactory const* detour,
             TcpSocketOptions const& options, Mode mode)
            : context_(environment.context), port_(spec.port), bootstrap_(spec.bootstrap), ech_(spec.ech),
              authenticated_(spec.tls->authenticated() != nullptr), state_(environment.context) {
            environment.init_session(state_);
            auto* fixed = spec.fixed ? &*spec.fixed : nullptr;
            if (mode == Mode::layered)
                connector_.emplace(environment.context, *spec.tls, std::in_place, state_, environment.context, *detour,
                                   spec.host, spec.port, spec.bootstrap, fixed);
            else
                connector_.emplace(mode, environment.context,
                                   tls_dial::Resolver{state_, environment.context, spec.host, spec.port, spec.bootstrap, fixed},
                                   *spec.tls, options);
        }
        inline ~Node() { state_.close(); }
        auto connect(Clock::time_point deadline) -> capy::task<bool> {
            std::optional<quic::EchConfig> resolved_ech;
            if (ech_ && !authenticated_) {
                auto loaded = co_await ech_->resolve(state_, context_, ech_dns_, bootstrap_, port_, deadline, quic_ech::Transport::tcp);
                if (state_.closed) co_return false;
                if (!loaded) co_return false;
                resolved_ech = std::move(*loaded);
            }
            auto result = co_await connector_->start(deadline, resolved_ech ? &*resolved_ech : nullptr,
                [&](std::span<std::uint8_t const> wire) {
                    return ech_ ? ech_->record_retry_configs(port_, wire, quic_ech::Transport::tcp) : std::nullopt;
                });
            co_return result == tls::detail::ConnectResult::connected;
        }
        inline auto application() noexcept { return connector_->application(); }
        inline auto negotiated_alpn() const noexcept -> std::string_view {
            auto* selected = connector_->negotiated();
            if (!selected) return {};
            if (selected->alpn) return {reinterpret_cast<char const*>(selected->alpn->data()), selected->alpn->size()};
            return authenticated_ ? std::string_view("h2") : std::string_view{};
        }
        inline auto cancel() noexcept -> void { ech_dns_.cancel(); connector_->cancel(); state_.close(); }
    };

    using Connection = http_stream::OwnedH2Connection<Node, false>;
    using Rpc = grpc_transport::ClientStream<Connection::Channel>;

    struct PoolWorker : http_outbound::HttpConnectionPool<Connection> {
        using Base = http_outbound::HttpConnectionPool<Connection>;
        struct AcquireResult {
            std::optional<Pool::Lease> lease;
            bool reused = false;
            TunnelConnectResult error = TunnelConnectResult::failed;
        };

        EndpointSpec spec;
        TunnelFactory const* detour;
        TcpSocketOptions options;
        Mode mode;
        http2::ClientLimits h2;
        http_record::Limits records;

        PoolWorker(OutboundContext const& env, EndpointSpec value, TunnelFactory const* lower,
            TcpSocketOptions selected, Mode m)
            : Base(env, value.max_sessions), spec(value), detour(lower), options(std::move(selected)), mode(m),
              h2(transport_detail::grpc_h2_limits(value.limits)), records(transport_detail::grpc_record_limits(value.limits)) {}

        auto reap(bool network) noexcept -> void {
            if (network) pool.reset_network();
            else pool.trim_idle();
        }
        ~PoolWorker() { stop(); if (!drained()) std::terminate(); }

        auto open(Connection& connection) {
            std::array<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> scratch;
            auto fields = http_record::fields(*spec.request.tunnel(), spec.request.context(),
                NX_HTTP_TUNNEL_REQUEST, scratch);
            return connection.channel()->submit(fields, {{}, false});
        }

        auto dial(Pool::Creation& creation, std::stop_source& caller_stop, Clock::time_point deadline)
            -> capy::task<AcquireResult> {
            auto connection = std::make_unique<Connection>(env_, spec, detour, options, mode);
            struct Starting {
                PoolWorker& worker;
                Starting(PoolWorker& owner, Connection* value) noexcept : worker(owner) { worker.starting_conn = value; }
                ~Starting() { worker.starting_conn = nullptr; }
            } registration(*this, connection.get());
            Connection::StartResult connected;
            {
                std::stop_callback stop(caller_stop.get_token(), [pointer = connection.get()]() noexcept { pointer->stop(); });
                connected = co_await connection->start(deadline, h2);
            }
            if (connected != Connection::StartResult::connected || caller_stop.stop_requested() || stopped)
                co_return AcquireResult{.error = Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed};
            auto accepted = creation.commit(std::move(connection));
            if (!accepted || !accepted->connection().run(env_.context)) co_return AcquireResult{};
            co_return AcquireResult{.lease = std::move(*accepted)};
        }

        auto acquire(std::stop_source& caller_stop, Clock::time_point deadline, std::uint64_t exclude_seq) {
            return http_outbound::acquire_pooled_connection(*this, caller_stop, deadline, exclude_seq);
        }
    };
}
