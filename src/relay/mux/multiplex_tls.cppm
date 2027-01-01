module;
#include "../../../include/nexus/protocol_multiplex.h"

module relay:multiplex_tls;
import std;
import capy;
import corosio;
import relay.plugin;
import grpc.headers;
import grpc.session;
import grpc.stream;
import grpc.multiplex;
import grpc.multiplex_channel;
import grpc.connection;
import net.connection_pool;
import httpupgrade;
import websocket.stream;
import tls.byte_stream;
import tls.profiles;
import tls.connector;
import quic.ech_config;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :tls_dial;
import :reality_client;
import :transport_helpers;
import :secure_proxy;
import :grpc_pool;
import :quic_ech;

namespace relay::multiplex {
    struct SecureOptions {
        tcp_proxy_detail::SecureProfile tls;
        std::optional<transport_detail::GrpcSettings> rpc;

        auto endpoint(this SecureOptions const& self, DialTarget const& target) noexcept -> grpc_pool::EndpointSpec {
            auto const& settings = *self.rpc;
            return {target.host, target.port, target.bootstrap, &self.tls.tls, settings.request,
                    settings.response, settings.limits, settings.max_sessions, &self.tls.ech};
        }
    };

    class SecureCarrier {
        using Connector = tls_dial::Connector;
        using Stream = websocket::TlsByteStream<Connector::Socket>;
        using Mode = tls::detail::TransportMode;
        corosio::io_context& context_;
        DialTarget const& target_;
        tcp_proxy_detail::SecureProfile const& profile_;
        DnsSlot ech_;
        Session session_;
        std::optional<Connector> lower_;
        std::optional<Stream> stream_;
        bool const direct_;

    public:
        SecureCarrier(OutboundContext const& env, DialTarget const& target, SecureOptions const& options,
                      TcpSocketOptions const& socket, Mode mode, TunnelFactory const* detour)
            : context_(env.context), target_(target), profile_(options.tls),
              session_(env.context), direct_(mode != Mode::layered) {
            env.init_session(session_);
            if (direct_) {
                tls_dial::Resolver resolver{session_, context_, target.host, target.port, target.bootstrap, target.address()};
                lower_.emplace(mode, context_, std::move(resolver), profile_.tls, socket);
            } else {
                lower_.emplace(context_, profile_.tls, std::in_place, session_, context_, *detour,
                               target.host, target.port, target.bootstrap, target.address());
            }
        }
        ~SecureCarrier() { session_.close(); }

        auto connect(this SecureCarrier& self, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            using Result = TunnelConnectResult;
            using TlsResult = tls::detail::ConnectResult;
            auto fail = [&]() { return Clock::now() >= deadline ? Result::timeout : Result::failed; };
            auto const& target = self.target_;
            auto const& profile = self.profile_;
            auto ech = co_await profile.ech.resolve(self.session_, self.context_, self.ech_, target.bootstrap,
                                                    target.port, deadline, quic_ech::Transport::tcp);
            if (!ech || self.session_.closed) co_return fail();
            auto rc = co_await self.lower_->start(deadline, *ech ? &**ech : nullptr, [&](plugin::Input wire) {
                return profile.ech.record_retry_configs(target.port, wire, quic_ech::Transport::tcp);
            });
            if (rc != TlsResult::connected || self.session_.closed || !self.lower_->application())
                co_return rc == TlsResult::timeout ? Result::timeout : fail();
            if (profile.transport) {
                auto* selected = self.lower_->negotiated();
                if (!selected || (selected->alpn && !std::ranges::equal(*selected->alpn, std::string_view("http/1.1"))))
                    co_return Result::failed;
            }
            auto& application = *self.lower_->application();
#ifdef NEXUS_ENABLE_KTLS
            if (!profile.transport && self.direct_) (void)application.try_enable_ktls();
#endif
            auto& stream = self.stream_.emplace(application);
            if (profile.transport && !co_await transport_detail::handshake_ws_or_hu(stream, *profile.transport, deadline))
                co_return fail();
            co_return Result::connected;
        }
        auto io(this SecureCarrier& self) noexcept -> plugin::StreamIo { return plugin::StreamIo(*self.stream_); }
        auto cancel(this SecureCarrier& self) noexcept -> void {
            self.ech_.cancel();
            self.lower_->cancel();
            self.session_.close();
        }
    };

    class RpcCarrier {
        using Rpc = grpc_pool::Connection::Protocol::Stream;
        using Lease = grpc_pool::PoolWorker::Pool::Lease;
        grpc_pool::PoolWorker& worker_;
        std::stop_source stop_;
        std::optional<Lease> lease_;
        std::optional<Rpc> rpc_;
        std::optional<transport_detail::GrpcByteStream<Rpc>> stream_;
        bool reused_ = false;
    public:
        explicit RpcCarrier(grpc_pool::PoolWorker& worker) : worker_(worker) {}
        ~RpcCarrier() { cancel(); }
        auto connect(this RpcCarrier& self, Clock::time_point deadline, std::uint64_t skip)
            -> capy::task<TunnelConnectResult> {
            auto lease = co_await self.worker_.acquire(self.stop_, deadline, skip, &self.reused_);
            if (!lease) co_return lease.error();
            if (self.stop_.stop_requested()) co_return TunnelConnectResult::failed;
            auto& owner = self.lease_.emplace(std::move(*lease)).connection();
            auto& protocol = *owner.protocol();
            auto id = protocol.open();
            if (!id) co_return TunnelConnectResult::failed;
            self.stream_.emplace(self.rpc_.emplace(protocol, *id), nullptr);
            co_return TunnelConnectResult::connected;
        }
        auto io(this RpcCarrier& self) noexcept -> plugin::StreamIo { return plugin::StreamIo(*self.stream_); }
        auto cancel(this RpcCarrier& self) noexcept -> void {
            self.stop_.request_stop();
            if (self.rpc_) self.rpc_->cancel();
        }
        auto retry(this RpcCarrier& self, plugin::Profile const& p) -> std::uint64_t {
            if (!self.lease_ || !self.reused_ || self.stop_.stop_requested()) return 0;
            auto& owner = self.lease_->connection();
            nx_multiplex_attempt attempt{NX_MULTIPLEX_CARRIER, 0, 1, self.rpc_.has_value(), owner.usable(),
                                         self.rpc_ && static_cast<bool>(self.rpc_->failure())};
            auto action = p.multiplex->retry(p.configuration, &attempt);
            if (action == NX_MULTIPLEX_RETIRE) owner.stop();
            else if (action != NX_MULTIPLEX_RETRY) return 0;
            return self.lease_->sequence();
        }
    };
}
