// TLS, HTTP Upgrade, WebSocket, HTTP CONNECT and setup-only stream protocols
// share a dial, traffic accounting and shutdown. Only the negotiated codec
// (if any) participates after the first exchange.
module;
#include "../../../include/nexus/protocol_packet_stream.h"
module relay;
import :tls_auth_client;
import std;
import capy;
import corosio;
import config;
import proxy.v5;
import httpupgrade;
import websocket.stream;
import net.datagram_frame;
import net.connect_stage;
import tls.byte_stream;
import tls.profiles;
import tls.connector;
import quic.ech_config;
import relay.plugin;
import :transport_helpers;
import :quic_ech;
import :tls_dial;
import :tcp_proxy_handshake;
import :secure_proxy;
#ifdef MCPP_FEATURE_STREAM_POOL
import :plugin_pool;
#endif

namespace relay::tcp_proxy_detail {
    namespace {
        using Connected=tls::detail::ConnectResult;
        auto result(Connected value) -> TunnelConnectResult {
            switch (value) {
            case Connected::connected: return TunnelConnectResult::connected;
            case Connected::retryable: return TunnelConnectResult::retryable;
            case Connected::failed: return TunnelConnectResult::failed;
            case Connected::timeout: return TunnelConnectResult::timeout;
            }
            std::terminate();
        }
        using Profile = BasicTcpProxyProfile<SecureProfile>;
        using Connector=tls_dial::Connector;
        class Tunnel : protected StreamLayer {
            using Socket=typename Connector::Socket;
            using WsStream=websocket::TlsByteStream<Socket>;
            Session& session_;
            corosio::io_context& context_;
            Profile const& profile_;
            bool relay_local_,ready_=false;
            std::stop_source stop_;
            DnsSlot ech_dns_;
            Connector connector_;
            std::optional<WsStream> client_;
            std::string buffered_;
            std::size_t offset_ = 0;
        public:
            template<class... Args>
            Tunnel(Session& session,corosio::io_context& context,Profile const& profile,bool relay_local,Args&&... args)
                : session_(session),context_(context),profile_(profile),relay_local_(relay_local),
                  connector_(std::forward<Args>(args)...) {}
            ~Tunnel() { cancel(); }
            auto cancel() noexcept -> void {
                if (stop_.stop_requested()) return;
                stop_.request_stop();
                if (codec_) codec_->cancel_wait();
                ech_dns_.cancel();
                if (client_) client_->cancel();
                connector_.cancel();
                if (ready_ && relay_local_) session_.client.cancel();
            }
            auto connect_until(corosio::endpoint endpoint,Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                return start(endpoint,false,deadline);
            }
            auto connect_domain(std::string_view domain,std::uint16_t port,Clock::time_point deadline)
                -> capy::task<TunnelConnectResult> {
                return start(corosio::endpoint(corosio::ipv4_address{},port),false,deadline,domain);
            }
            auto packet_transport() const noexcept -> net::PacketTransport {
                if (!profile_.udp || !profile_.plugin_profile) return {};
                return profile_.plugin_profile->packet_transport(codec_ ? codec_->state() : nullptr);
            }
            auto connect_packets(net::ProxyAddress const& peer,Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                return start({},true,deadline,{},&peer);
            }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return start({},true,deadline); }
        private:
            auto start(corosio::endpoint endpoint,bool packets,Clock::time_point deadline,
                       std::string_view domain={},net::ProxyAddress const* packet_peer=nullptr) -> capy::task<TunnelConnectResult> {
                if (ready_ || client_ || stop_.stop_requested() || session_.closed ||
                    (packets && (!profile_.udp || !profile_.plugin_profile))) co_return TunnelConnectResult::failed;
                struct Guard { Tunnel& owner; bool done=false; ~Guard() { if (!done) owner.cancel(); } } guard{*this};
                auto const& secure = *profile_.tls_profile;
                session_.connect_stage = net::ConnectStage::bootstrap;
                auto ech=co_await secure.ech.resolve(session_,context_,ech_dns_,profile_.bootstrap,profile_.port,deadline,quic_ech::Transport::tcp);
                if (session_.closed || stop_.stop_requested()) co_return TunnelConnectResult::failed;
                if (!ech) co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                auto connected=co_await connector_.start(deadline,*ech ? &**ech : nullptr,
                    [&](std::span<std::uint8_t const> wire) { return secure.ech.record_retry_configs(profile_.port,wire,quic_ech::Transport::tcp); });
                if (session_.closed || stop_.stop_requested()) co_return TunnelConnectResult::failed;
                if (connected!=Connected::connected) co_return result(connected);
                session_.connect_stage = net::ConnectStage::protocol;
                auto* application=connector_.application();
                if (!application) co_return TunnelConnectResult::failed;
#ifdef NEXUS_ENABLE_KTLS
                auto const& handle = profile_.plugin_profile;
                if (!secure.transport && (!handle || !(handle->requirements & NX_REQUIRE_DETACHABLE)))
                    (void)application->try_enable_ktls();
#endif
                client_.emplace(*application);
                if (secure.transport) {
                    auto const* tls = connector_.negotiated();
                    if (!tls || (tls->alpn && !std::ranges::equal(*tls->alpn, std::string_view{"http/1.1"})))
                        co_return TunnelConnectResult::failed;
                    if (!co_await transport_detail::handshake_ws_or_hu(*client_,*secure.transport,deadline) || session_.closed || stop_.stop_requested())
                        co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                }
                bool sent = false;
                if (auto const& handle = profile_.plugin_profile) {
                    Exchange handshake(*this, *handle, *client_);
                    sent = co_await codec_->connect(endpoint, domain, packets, deadline, stop_.get_token(), packet_peer,
                                                    profile_.timeout_ms);
                } else {
                    sent = co_await http_connect(*client_, profile_, endpoint, buffered_, deadline, domain);
                }
                if (!sent || session_.closed || stop_.stop_requested()) co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                ready_=true; guard.done=true; co_return TunnelConnectResult::connected;
            }
        public:
            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (!ready_ || stop_.stop_requested()) co_return false;
                auto sent = codec_ ? co_await codec_->send(bytes) : co_await client_->send(bytes);
                if (sent) session_.touched=Clock::now();
                else cancel();
                co_return sent;
            }
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t,std::string>> {
                if (!ready_ || stop_.stop_requested()) co_return std::unexpected("tunnel closed");
                if (codec_) {
                    auto count = co_await codec_->read(bytes);
                    if (!count) cancel();
                    else if (*count) session_.touched = Clock::now();
                    co_return count;
                }
                if (offset_ < buffered_.size()) {
                    auto n = std::min(buffered_.size() - offset_, bytes.size());
                    std::memcpy(bytes.data(), buffered_.data() + offset_, n);
                    if ((offset_ += n) == buffered_.size()) {
                        std::string{}.swap(buffered_);
                        offset_ = 0;
                    }
                    if (n) session_.touched = Clock::now();
                    co_return n;
                }
                auto value=co_await client_->read(bytes);
                if (!value) { cancel(); co_return std::unexpected("TLS stream read failed"); }
                if (*value) session_.touched=Clock::now();
                co_return *value;
            }
            auto close_output() -> capy::task<bool> {
                if (!ready_ || stop_.stop_requested()) co_return false;
                if (codec_) co_return co_await codec_->close_output();
                co_return co_await client_->close_output();
            }
            auto upload() -> capy::task<bool> {
                if (!ready_ || stop_.stop_requested()) return Session::unavailable_transfer();
                if (codec_) return session_.upload_stream(*codec_, relay_local_);
                return session_.upload_stream(*client_, relay_local_);
            }
            auto download() -> capy::task<bool> {
                if (!ready_ || stop_.stop_requested()) return Session::unavailable_transfer();
                if (codec_) return session_.download_stream(*codec_, relay_local_);
                if (!buffered_.empty()) return session_.download_stream(*this, relay_local_);
                return session_.download_stream(*client_, relay_local_);
            }
        };
    }
    auto secure_factory(std::unique_ptr<BasicTcpProxyProfile<SecureProfile>> profile) -> TunnelFactory {
        auto const timeout_ms = profile->timeout_ms;
        auto* layered=profile.get();
#ifdef MCPP_FEATURE_STREAM_POOL
        if (layered->plugin_profile && layered->plugin_profile->cache.idle_limit) {
            return plugin_pool::factory(layered->options, layered->plugin_profile, layered->udp, timeout_ms,
                [p = std::move(profile)](Session& s, corosio::io_context& ctx, TcpSocketOptions const& options,
                                         TunnelFactory const* lower) {
                    auto fixed = p->fixed ? &*p->fixed : nullptr;
                    if (lower) return plugin_pool::bind<Tunnel>(s, ctx, *p, false, ctx, p->tls_profile->tls,
                        std::in_place, s, ctx, *lower, p->host, p->port, p->bootstrap, fixed);
                    auto mode = options.tcp_fast_open.value_or(false) ? tls::detail::TransportMode::fast_open
                                                                     : tls::detail::TransportMode::physical;
                    return plugin_pool::bind<Tunnel>(s, ctx, *p, false, mode, ctx,
                        tls_dial::Resolver{s, ctx, p->host, p->port, p->bootstrap, fixed}, p->tls_profile->tls, options);
                });
        }
#endif
        TunnelFactory factory{[profile=std::move(profile)](Session& session,corosio::io_context& context,bool relay_local,TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
            auto mode=(inherited ? inherited->tcp_fast_open.value_or(false) : profile->options.tcp_fast_open.value_or(false)) ?
                tls::detail::TransportMode::fast_open : tls::detail::TransportMode::physical;
            return make_stream_tunnel<Tunnel>(profile->plugin_profile,session,context,*profile,relay_local,mode,context,tls_dial::Resolver{
                session,context,profile->host,profile->port,profile->bootstrap,
                profile->fixed ? &*profile->fixed : nullptr},profile->tls_profile->tls,inherited ? *inherited : profile->options);
        },timeout_ms,[layered](Session& session,corosio::io_context& context,TunnelFactory const& detour,bool relay_local) {
            return make_stream_tunnel<Tunnel>(layered->plugin_profile,session,context,*layered,relay_local,context,layered->tls_profile->tls,std::in_place,session,context,detour,
                layered->host,layered->port,layered->bootstrap,layered->fixed ? &*layered->fixed : nullptr);
        }, std::nullopt, layered->options.configured()};
        factory.pinned_egress = PinnedEgress::from(layered->options.binding);
        factory.plugin_profile = layered->plugin_profile;
        if (layered->udp && layered->plugin_profile) {
            auto packets = layered->plugin_profile->packet_transport();
            factory.packet_fixed_peer = packets.framing.connected;
            factory.packet_dual_family = packets.kind == net::PacketTransportKind::framed && !packets.framing.connected;
        }
        return factory;
    }
}
