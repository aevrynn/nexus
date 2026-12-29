// Shared TCP proxy outbound tunnel and Server::add_tcp_proxy template implementation.
module relay:tcp_proxy_impl;
import std;
import capy;
import corosio;
import config;
import relay.plugin;
import http.connect;
import http.header;
import net.datagram_frame;
import net.socket_stream;
import net.stream_relay;
import net.tcp_fast_open_stream;
import net.udp_connect;
import platform.socket_options;
import relay.dns_routing;
import proxy.v4;
import rulefile;
import socks5;
import utility;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :probe_wire;
import :tcp_proxy_handshake;
import :tcp_proxy_udp;

namespace relay::tcp_proxy_detail {
    enum class UpstreamCarrier { tcp, fast_open, detour };

    template<UpstreamCarrier Carrier, class TlsOps>
    class TcpProxyTunnel {
        using Profile = typename TlsOps::Profile;
        using TcpProxyProfile = BasicTcpProxyProfile<Profile>;
        using LayeredSocket = net::ByteStreamAdapter<probe_detail::ProxyLowerStream>;
        using Socket = std::conditional_t<Carrier == UpstreamCarrier::detour, LayeredSocket, corosio::tcp_socket>;
        using Stream = std::conditional_t<Carrier == UpstreamCarrier::fast_open,
            net::FastOpenStream, net::SocketByteStream<Socket>>;
        static constexpr bool kFastOpen = (Carrier == UpstreamCarrier::fast_open);

        Session& session_;
        corosio::io_context& context_;
        TcpProxyProfile const& profile_;
        TcpSocketOptions const& options_;
        bool relay_local_;
        DnsSlot dns_;
        LowerConnector lower_;
        probe_detail::ProxyLowerStream lower_stream_{lower_.tunnel};
        struct Transport {
            std::optional<Socket> socket;
            std::optional<Stream> stream;
            typename TlsOps::State tls;
        };
        std::shared_ptr<Transport> transport_ = std::make_shared<Transport>();
        std::shared_ptr<SocksUdpRelay> udp_;
        std::unique_ptr<plugin::Stream<Stream>> codec_;
        corosio::endpoint peer_;
        std::uint32_t interface_index_ = 0;
        std::string buffered_;
        std::size_t buffered_offset_ = 0;
        bool starting_ = false, ready_ = false, canceled_ = false;

        auto prepare(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if constexpr (Carrier == UpstreamCarrier::detour) {
                LowerConnector::Candidates candidates;
                auto connected = co_await lower_.connect(session_, deadline, candidates);
                if (connected != TunnelConnectResult::connected) co_return connected;
                transport_->socket.emplace(lower_stream_);
                transport_->stream.emplace(*transport_->socket);
            } else {
                auto endpoints = profile_.bootstrap ?
                    co_await resolve_bootstrap_owned(session_, context_, dns_, *profile_.bootstrap, profile_.host, profile_.port, deadline) :
                    co_await resolve_local_owned(session_, context_, dns_, profile_.host, profile_.port, deadline);
                if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                if (!endpoints || endpoints->empty()) co_return TunnelConnectResult::retryable;
                if constexpr (Carrier == UpstreamCarrier::fast_open) {
                    transport_->stream.emplace(context_, std::move(*endpoints), deadline, options_);
                } else {
                    transport_->socket.emplace(context_);
                    bool preparation_failed = false;
                    auto operation = connect_valid_destinations(*transport_->socket, *endpoints,
                        options_, preparation_failed, deadline, &interface_index_);
                    auto [error, selected] = co_await corosio::timeout(std::move(operation), deadline);
                    if (error) {
                        if (capy::is_timeout(error) || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                        co_return preparation_failed ? TunnelConnectResult::failed : TunnelConnectResult::retryable;
                    }
                    peer_ = selected;
                    transport_->stream.emplace(*transport_->socket);
                }
            }
            co_return TunnelConnectResult::connected;
        }

    public:
        TcpProxyTunnel(Session& session, corosio::io_context& context, TcpProxyProfile const& profile,
            TcpSocketOptions const& options, bool relay_local) requires (Carrier != UpstreamCarrier::detour)
            : session_(session), context_(context), profile_(profile), options_(options), relay_local_(relay_local) {}

        TcpProxyTunnel(Session& session, corosio::io_context& context, TcpProxyProfile const& profile,
            TunnelFactory const& detour, bool relay_local) requires (Carrier == UpstreamCarrier::detour)
            : session_(session), context_(context), profile_(profile), options_(profile.options), relay_local_(relay_local),
              lower_{{}, &context, &detour, profile.host, profile.port, profile.bootstrap} {}

        ~TcpProxyTunnel() { if (udp_) cancel(); }

        auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            return connect_until(corosio::endpoint(corosio::ipv4_address{}, port), deadline, domain);
        }

        auto connect_until(corosio::endpoint target, Clock::time_point deadline, std::string_view domain = {}, bool packets = false) -> capy::task<TunnelConnectResult> {
            if ((!packets && domain.empty() && !valid_destination(target)) || starting_ || ready_ || canceled_ || session_.closed)
                co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            starting_ = true;
            struct Guard {
                TcpProxyTunnel& tunnel;
                ~Guard() { tunnel.starting_ = false; if (!tunnel.ready_) tunnel.cancel(); }
            } guard{*this};
            if constexpr (TlsOps::supported) {
                if (profile_.tls_profile) {
                    auto ech_ready = co_await TlsOps::resolve_ech(session_, context_, transport_->tls, profile_, deadline, canceled_);
                    if (ech_ready != TunnelConnectResult::connected) co_return ech_ready;
                }
            }
            bool accepted = false;
            for (int attempt = 0; attempt < 2; ++attempt) {
                auto prepared = co_await prepare(deadline);
                if (prepared != TunnelConnectResult::connected) co_return prepared;
                if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                if (profile_.plugin_profile && !profile_.tls_profile) {
                    codec_ = std::make_unique<plugin::Stream<Stream>>(*profile_.plugin_profile, *transport_->stream);
                    accepted = co_await codec_->connect(target, domain, packets, deadline, session_.stop.get_token());
                } else if (profile_.protocol == config::TcpProxyProtocol::socks5) {
                    auto result = co_await socks5_command(*transport_->stream, profile_, target, false, deadline, domain);
                    accepted = result.has_value();
                } else if (profile_.tls_profile) {
                    if constexpr (TlsOps::supported) {
                        if constexpr (kFastOpen) transport_->tls.socket.bind(*transport_->stream);
                        else if constexpr (Carrier == UpstreamCarrier::detour) transport_->tls.socket.bind(lower_stream_);
                        else transport_->tls.socket.bind(*transport_->socket);
                        accepted = co_await TlsOps::handshake_and_connect(session_, transport_->tls,
                            profile_, target, buffered_, deadline, domain, canceled_, packets);
                        if (!accepted && attempt == 0 && !canceled_ && !session_.closed && Clock::now() < deadline &&
                            TlsOps::take_ech_retry(transport_->tls)) {
                            transport_->stream.reset();
                            transport_->socket.reset();
                            if constexpr (Carrier == UpstreamCarrier::detour) {
                                if (!lower_.retry()) co_return TunnelConnectResult::failed;
                            }
                            continue;
                        }
                    }
                } else {
                    accepted = co_await http_connect(*transport_->stream, profile_, target, buffered_, deadline, domain);
                }
                break;
            }
            if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (!accepted) co_return TunnelConnectResult::failed;
            ready_ = true;
            co_return TunnelConnectResult::connected;
        }

        auto cancel() noexcept -> void {
            canceled_ = true;
            if (codec_) codec_->cancel_wait();
            dns_.cancel();
            if (udp_) udp_->stop();
            if constexpr (TlsOps::supported) {
                if (TlsOps::cancel(transport_->tls)) return;
            }
            if (transport_->stream) transport_->stream->cancel();
            else if (transport_->socket) transport_->socket->cancel();
            else lower_.cancel();
        }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!ready_ || canceled_) co_return false;
            bool sent = false;
            if (codec_) sent = co_await codec_->send(bytes);
            else if (udp_) sent = co_await udp_->send(bytes);
            else if (TlsOps::active(transport_->tls)) sent = co_await TlsOps::send(transport_->tls, bytes);
            else sent = co_await transport_->stream->send(bytes);
            if (sent) session_.touched = Clock::now();
            co_return sent;
        }

        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!ready_ || canceled_) co_return std::unexpected("TCP proxy stream closed");
            if (codec_ || udp_) {
                auto count = codec_ ? co_await codec_->read(bytes) : co_await udp_->read(bytes);
                if (count && *count) session_.touched = Clock::now();
                co_return count;
            }
            if (buffered_offset_ < buffered_.size()) {
                auto count = std::min(bytes.size(), buffered_.size() - buffered_offset_);
                std::copy_n(buffered_.data() + buffered_offset_, count, bytes.begin());
                buffered_offset_ += count;
                if (buffered_offset_ == buffered_.size()) {
                    std::string{}.swap(buffered_);
                    buffered_offset_ = 0;
                }
                if (count) session_.touched = Clock::now();
                co_return count;
            }
            if (TlsOps::active(transport_->tls)) {
                auto count = co_await TlsOps::read(transport_->tls, bytes);
                if (!count) co_return std::unexpected("HTTP CONNECT TLS stream read failed");
                if (*count) session_.touched = Clock::now();
                co_return *count;
            }
            auto count = co_await transport_->stream->read(bytes);
            if (!count) co_return std::unexpected("TCP proxy read failed");
            if (*count) session_.touched = Clock::now();
            co_return *count;
        }

        auto close_output() -> capy::task<bool> {
            if (!ready_ || canceled_ || udp_) co_return false;
            if (codec_) co_return co_await codec_->close_output();
            if (TlsOps::active(transport_->tls)) co_return co_await TlsOps::close_output(transport_->tls);
            co_return co_await transport_->stream->close_output();
        }

        auto upload() -> capy::task<bool> {
            return net::stream_relay::upload(session_.byte_relay(*this, relay_local_));
        }

        auto download() -> capy::task<bool> {
            return net::stream_relay::download(session_.byte_relay(*this, relay_local_));
        }

        auto packet_transport() const noexcept -> net::PacketTransport {
            if (profile_.udp && profile_.plugin_profile)
                return {net::PacketTransportKind::framed, profile_.plugin_profile->framing(), false};
            if (profile_.udp && Carrier != UpstreamCarrier::detour) return {net::PacketTransportKind::framed, {}, false};
            return {};
        }

        auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (profile_.plugin_profile && profile_.udp)
                co_return co_await connect_until(corosio::endpoint{}, deadline, {}, true);
            if constexpr (Carrier == UpstreamCarrier::detour) co_return TunnelConnectResult::failed;
            else {
                if (!profile_.udp || starting_ || ready_ || canceled_ || session_.closed)
                    co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                starting_ = true;
                struct Guard {
                    TcpProxyTunnel& tunnel;
                    ~Guard() { tunnel.starting_ = false; if (!tunnel.ready_) tunnel.cancel(); }
                } guard{*this};
                auto prepared = co_await prepare(deadline);
                if (prepared != TunnelConnectResult::connected) co_return prepared;
                auto bound = co_await socks5_command(*transport_->stream, profile_,
                    corosio::endpoint(corosio::ipv4_address{}, 0), true, deadline);
                if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                if (!bound) co_return TunnelConnectResult::failed;
                if constexpr (Carrier == UpstreamCarrier::fast_open) {
                    peer_ = transport_->stream->remote_endpoint();
                    interface_index_ = transport_->stream->interface_index();
                }
                auto binding = options_.binding;
                if (binding.network) {
                    binding.interface_index = interface_index_;
                    binding.network.reset();
                }
                auto relay = std::make_shared<SocksUdpRelay>(context_);
                if (!relay->start(*bound, peer_, binding, deadline))
                    co_return TunnelConnectResult::failed;
                auto transport = transport_;
                capy::run_async(context_.get_executor(), [relay] noexcept { relay->stop(); },
                    [relay](std::exception_ptr) noexcept { relay->stop(); })(relay->monitor(std::move(transport)));
                udp_ = std::move(relay);
                ready_ = true;
                co_return TunnelConnectResult::connected;
            }
        }
    };

    template<class TlsOps>
    auto add_tcp_proxy_impl(config::TcpProxyOutbound const& config, std::vector<TunnelFactory>& outbounds,
        std::optional<DnsRouting> const& dns_routing, std::optional<std::size_t>& max_bootstrap_index,
        bool server_busy) -> std::expected<std::size_t, std::string> {
        using Profile = typename TlsOps::Profile;
        using TcpProxyProfile = BasicTcpProxyProfile<Profile>;
        if (server_busy)
            return std::unexpected("stop the server before changing the outbound");
        if (config.transport && (config.protocol != config::TcpProxyProtocol::plugin || !config.tls))
            return std::unexpected("plugin transport requires authenticated TLS");
        if (config.protocol == config::TcpProxyProtocol::http_connect && config.http_version != config::HttpProxyVersion::h1) {
#ifdef NEXUS_ENABLE_NAIVE
            if (config.bootstrap_index && (!dns_routing || *config.bootstrap_index >= dns_routing->resolver_count()))
                return std::unexpected("invalid TCP proxy bootstrap resolver");
            auto factory = make_http_modern_factory(config, dns_routing.has_value());
            if (!factory) return std::unexpected(factory.error());
            auto index = outbounds.size() + 2;
            outbounds.push_back(std::move(*factory));
            if (config.bootstrap_index && (!max_bootstrap_index || *config.bootstrap_index > *max_bootstrap_index))
                max_bootstrap_index = config.bootstrap_index;
            return index;
#else
            return std::unexpected("HTTP/2 and HTTP/3 proxy outbounds require naive build feature");
#endif
        }
        if (config.host.empty() || config.host.size() > 253 || !config.port ||
            !config.connect_timeout_ms || config.connect_timeout_ms > 3600000 || !config.tcp_options.valid())
            return std::unexpected("invalid TCP proxy outbound options");
        if (config.bootstrap_index && (!dns_routing || *config.bootstrap_index >= dns_routing->resolver_count()))
            return std::unexpected("invalid TCP proxy bootstrap resolver");
        if ((config.protocol == config::TcpProxyProtocol::plugin) != config.plugin.has_value())
            return std::unexpected("invalid plugin specification");
        if (!config.plugin && config.protocol != config::TcpProxyProtocol::socks5 && (config.udp || config.protocol != config::TcpProxyProtocol::http_connect))
            return std::unexpected("invalid TCP proxy outbound protocol");
        if (config.tls && !config.plugin && config.protocol != config::TcpProxyProtocol::http_connect)
            return std::unexpected("TLS requires HTTP CONNECT or plugin outbound");
        if (config.username.size() > 255 || config.username.empty() != config.password_file.empty() ||
            std::ranges::any_of(config.username, [](unsigned char c) { return c < 32 || c == 127; }) ||
            (config.protocol == config::TcpProxyProtocol::http_connect && config.username.contains(':')))
            return std::unexpected("invalid TCP proxy authentication");
        auto profile = std::unique_ptr<TcpProxyProfile>(new TcpProxyProfile{
            config.host, config.username, {}, config.port, config.protocol, config.udp, config.bootstrap_index,
            config.connect_timeout_ms, config.tcp_options});
        if (config.plugin) {
            auto loaded = plugin::load(*config.plugin, false, config.udp);
            if (!loaded) return std::unexpected(loaded.error());
            profile->plugin_profile = std::move(*loaded);
        }
        if (config.tls) {
            auto loaded = TlsOps::load(config, dns_routing.has_value());
            if (!loaded) return std::unexpected(loaded.error());
            profile->tls_profile.emplace(std::move(*loaded));
        }
        if (!config.password_file.empty()) {
            auto password = rulefile::read_password_file(config.password_file);
            if (!password) return std::unexpected("invalid TCP proxy password-file");
            struct WipePassword {
                std::string& value;
                ~WipePassword() { utility::secure_zero(value.data(), value.size()); }
            } wipe{*password};
            profile->password = *password;
        }
        auto* borrowed = profile.get();
        auto index = outbounds.size() + 2;
        TunnelFactory factory{
            [profile = std::move(profile)](Session& session, corosio::io_context& context, bool relay_local,
                TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
                auto const& options = inherited ? *inherited : profile->options;
                if (options.tcp_fast_open.value_or(false))
                    return pro::make_proxy<TunnelFacade, TcpProxyTunnel<UpstreamCarrier::fast_open, TlsOps>>(
                        session, context, *profile, options, relay_local);
                return pro::make_proxy<TunnelFacade, TcpProxyTunnel<UpstreamCarrier::tcp, TlsOps>>(
                    session, context, *profile, options, relay_local);
            },
            config.connect_timeout_ms,
            [borrowed](Session& session, corosio::io_context& context, TunnelFactory const& detour, bool relay_local)
                -> pro::proxy<TunnelFacade> {
                return pro::make_proxy<TunnelFacade, TcpProxyTunnel<UpstreamCarrier::detour, TlsOps>>(
                    session, context, *borrowed, detour, relay_local);
            },
            std::nullopt, config.tcp_options.configured()};
        factory.plugin_profile = borrowed->plugin_profile;
        factory.packet_dual_family = config.udp;
        factory.pinned_egress = PinnedEgress::from(config.tcp_options.binding);
        outbounds.push_back(std::move(factory));
        if (config.bootstrap_index && (!max_bootstrap_index || *config.bootstrap_index > *max_bootstrap_index))
            max_bootstrap_index = config.bootstrap_index;
        return index;
    }
}
