// Shared TCP proxy tunnel and configuration factory for every byte-stream carrier.
module;
#include "../../../include/nexus/protocol_plugin.h"
module relay:tcp_proxy_impl;
import std;
import capy;
import corosio;
import config;
import relay.plugin;
import http.connect;
import http.header;
import net.datagram_frame;
import net.tcp_fast_open_stream;
import net.udp_connect;
import platform.socket_options;
import platform.wall_clock;
import relay.dns_routing;
import proxy.v5;
import rulefile;
import utility;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :tcp_proxy_handshake;
#ifdef MCPP_FEATURE_STREAM_POOL
import :plugin_pool;
#endif
import :tcp_proxy_udp;
import :stream_dial;
import :tcp_proxy_stream;
import :stream_constraints;
#ifdef NEXUS_PLUGIN_TLS
import httpupgrade;
import :secure_proxy;
import relay.stream_transform;
import :transport_helpers;
#endif
#ifdef MCPP_FEATURE_PACKET_FILTER
import :packet_filter;
#endif
#ifdef MCPP_FEATURE_MULTIPLEX_CLIENT
import :multiplex_client;
#endif

namespace relay::tcp_proxy_detail {
#ifdef NEXUS_PLUGIN_TLS
    using TcpProxyProfile = BasicTcpProxyProfile<SecureProfile>;
#else
    using TcpProxyProfile = BasicTcpProxyProfile<>;
#endif
    class TcpProxyTunnel : protected StreamLayer {
        using UdpRelay = DatagramSocketRelay<TcpProxyStream>;

        Session& session_;
        corosio::io_context& context_;
        TcpProxyProfile const& profile_;
        TcpSocketOptions const& options_;
        bool relay_local_;
        TunnelFactory const* detour_;
#ifdef MCPP_FEATURE_PACKET_FILTER
        std::unique_ptr<packet_filter::Connection> packets_;
#endif
        TcpProxyStream stream_;
        std::shared_ptr<UdpRelay> udp_;
        std::string buffered_;
        std::size_t buffered_offset_ = 0;
        bool starting_ = false, ready_ = false, canceled_ = false;

    public:
        TcpProxyTunnel(Session& session, corosio::io_context& context, TcpProxyProfile const& profile,
            TcpSocketOptions const& options, bool relay_local, TunnelFactory const* detour = nullptr)
            : session_(session), context_(context), profile_(profile), options_(options), relay_local_(relay_local),
              detour_(detour) {}

        ~TcpProxyTunnel() { if (udp_) cancel(); }

        auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            return connect_until(corosio::endpoint(corosio::ipv4_address{}, port), deadline, domain);
        }

        auto connect_until(corosio::endpoint target, Clock::time_point deadline, std::string_view domain = {},
                           bool packets = false, net::ProxyAddress const* first = nullptr) -> capy::task<TunnelConnectResult> {
            if ((!packets && domain.empty() && !valid_destination(target)) || starting_ || ready_ || canceled_ || session_.closed)
                co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            starting_ = true;
            utility::scope_exit guard{[this]() noexcept { starting_ = false; if (!ready_) cancel(); }};
            auto prepared = co_await stream_.connect(session_, context_, profile_, options_, detour_, deadline);
            if (prepared != TunnelConnectResult::connected) co_return prepared;
            if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
            bool accepted = false;
            if (profile_.plugin_profile) {
                Exchange handshake(*this, *profile_.plugin_profile, stream_);
                accepted = co_await codec_->connect(target, domain, packets, deadline, session_.stop.get_token(), first,
                                                    profile_.timeout_ms);
            } else {
                accepted = co_await http_connect(stream_, profile_, target, buffered_, deadline, domain);
            }
            if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (!accepted) co_return TunnelConnectResult::failed;
            if (session_.physical_peer || session_.physical_peers) {
                if (auto* fast = stream_.fast()) session_.record_physical_peer(fast->remote_endpoint());
            }
            ready_ = true;
            co_return TunnelConnectResult::connected;
        }

        auto cancel() noexcept -> void {
            if (std::exchange(canceled_, true)) return;
            if (codec_) codec_->cancel_wait();
#ifdef MCPP_FEATURE_PACKET_FILTER
            if (packets_) packets_->cancel();
#endif
            if (udp_) udp_->stop();
            stream_.cancel();
        }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> { return send_stream(bytes); }

        auto send_stream(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!stream_ready()) co_return false;
            bool sent = false;
            if (codec_) sent = co_await codec_->send(bytes);
            else sent = co_await stream_.send(bytes);
            if (sent) session_.touched = Clock::now();
            co_return sent;
        }

        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            return read_stream(bytes);
        }

        auto read_stream(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!stream_ready()) co_return std::unexpected("TCP proxy stream closed");
            if (codec_) {
                auto count = co_await codec_->read(bytes);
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
            auto count = co_await stream_.read(bytes);
            if (!count) co_return std::unexpected("TCP proxy read failed");
            if (*count) session_.touched = Clock::now();
            co_return *count;
        }

        auto stream_ready() const noexcept -> bool {
#ifdef MCPP_FEATURE_PACKET_FILTER
            if (packets_) return false;
#endif
            return ready_ && !canceled_ && !udp_;
        }

        auto close_output() -> capy::task<bool> {
            if (!stream_ready()) return Session::unavailable_transfer();
            return codec_ ? codec_->close_output() : stream_.close_output();
        }

        auto upload() -> capy::task<bool> {
            if (!stream_ready()) return Session::unavailable_transfer();
            if (codec_) return session_.upload_stream(*codec_, relay_local_);
            return session_.upload_stream(stream_, relay_local_);
        }

        auto download() -> capy::task<bool> {
            if (!stream_ready()) return Session::unavailable_transfer();
            if (codec_) return session_.download_stream(*codec_, relay_local_);
            if (!buffered_.empty()) return session_.download_stream(*this, relay_local_);
            return session_.download_stream(stream_, relay_local_);
        }

        auto send_packet(net::ProxyAddress const& address, std::span<std::uint8_t const> payload) -> capy::task<bool> {
#ifdef MCPP_FEATURE_PACKET_FILTER
            if (packets_) return packets_->send(address, payload);
#endif
            return udp_->send(address, payload, session_.touched);
        }

        auto receive_packet() -> capy::task<std::optional<net::DatagramView>> {
#ifdef MCPP_FEATURE_PACKET_FILTER
            if (packets_) return packets_->receive();
#endif
            return udp_->receive(session_.touched);
        }

        auto packet_transport() noexcept -> net::PacketTransport {
            if (!profile_.udp || !profile_.plugin_profile || (detour_ && profile_.plugin_profile->datagram_socket))
                return {};
            if (profile_.plugin_profile->datagram_socket || profile_.plugin_profile->filter)
                return net::PacketTransport::addressed(*this);
            return profile_.plugin_profile->packet_transport(codec_ ? codec_->state() : nullptr);
        }

        auto connect_packets(net::ProxyAddress const& first, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            return connect_packets_impl(deadline, &first);
        }
        auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            return connect_packets_impl(deadline, nullptr);
        }
        auto connect_packets_impl(Clock::time_point deadline, net::ProxyAddress const* first) -> capy::task<TunnelConnectResult> {
            if (profile_.plugin_profile && profile_.udp && !profile_.plugin_profile->filter &&
                !profile_.plugin_profile->datagram_socket)
                return connect_until({}, deadline, {}, true, first);
            return associate_udp(deadline);
        }
        auto associate_udp(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (!profile_.plugin_profile || !profile_.udp || starting_ || ready_ || canceled_ || session_.closed)
                co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            starting_ = true;
            utility::scope_exit guard{[this]() noexcept { starting_ = false; if (!ready_) cancel(); }};
            auto const& plugin = *profile_.plugin_profile;
            if (plugin.filter) {
#ifdef MCPP_FEATURE_PACKET_FILTER
                packets_ = std::make_unique<packet_filter::Connection>(session_, context_, profile_.host,
                    profile_.port, profile_.address(), profile_.bootstrap, *profile_.plugin_profile, options_.binding, detour_);
                auto result = co_await packets_->start(deadline);
                if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                ready_ = result == TunnelConnectResult::connected;
                co_return result;
#else
                co_return TunnelConnectResult::failed;
#endif
            }
            if (!plugin.datagram_socket || detour_) co_return TunnelConnectResult::failed;
            udp_ = std::make_shared<UdpRelay>(context_, *plugin.datagram_socket);
            PhysicalPeer peer;
            auto prepared = co_await udp_->control.connect(session_, context_, profile_, options_, nullptr, deadline, &peer);
            if (prepared != TunnelConnectResult::connected) co_return prepared;
            nx_socket_address bound{};
            bool accepted;
            {
                Exchange handshake(*this, plugin, udp_->control);
                accepted = co_await codec_->associate(bound, deadline, session_.stop.get_token());
            }
            if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (!accepted) co_return TunnelConnectResult::failed;
            if (auto* fast = udp_->control.fast()) {
                peer.endpoint = fast->remote_endpoint();
                peer.interface_index = fast->interface_index();
                if (session_.physical_peer || session_.physical_peers) session_.record_physical_peer(peer.endpoint);
            }
            auto binding = options_.binding;
            if (binding.network) {
                binding.interface_index = peer.interface_index;
                binding.network.reset();
            }
            if (!udp_->set_peer(bound, peer.endpoint)) co_return TunnelConnectResult::failed;
            auto error = binding.protect_path.empty() ? udp_->bind(binding, deadline)
                                                      : co_await udp_->bind_protected(std::move(binding), deadline);
            if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (error) co_return TunnelConnectResult::failed;
            capy::run_async(context_.get_executor(), [] noexcept {}, [](std::exception_ptr) noexcept {})(
                UdpRelay::monitor(udp_));
            ready_ = true;
            co_return TunnelConnectResult::connected;
        }
    };

    auto build_tcp_factory(std::unique_ptr<TcpProxyProfile> profile)
        -> TunnelFactory {
        auto* borrowed = profile.get();
#ifdef MCPP_FEATURE_STREAM_POOL
        if (borrowed->plugin_profile && borrowed->plugin_profile->cache.idle_limit) {
            return plugin_pool::factory(borrowed->options, borrowed->plugin_profile, borrowed->udp, borrowed->timeout_ms,
                [profile = std::move(profile)](Session& session, corosio::io_context& context,
                                               TcpSocketOptions const& options, TunnelFactory const* detour) {
                    return plugin_pool::bind<TcpProxyTunnel>(session, context, *profile, options, false, detour);
                });
        }
#endif
        TunnelFactory factory{
            [profile = std::move(profile)](Session& session, corosio::io_context& context, bool relay_local,
                TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
                auto const& options = inherited ? *inherited : profile->options;
                return make_stream_tunnel<TcpProxyTunnel>(profile->plugin_profile,
                    session, context, *profile, options, relay_local);
            },
            borrowed->timeout_ms,
            [borrowed](Session& session, corosio::io_context& context, TunnelFactory const& detour, bool relay_local)
                -> pro::proxy<TunnelFacade> {
                return make_stream_tunnel<TcpProxyTunnel>(borrowed->plugin_profile,
                    session, context, *borrowed, borrowed->options, relay_local, &detour);
            },
            std::nullopt, borrowed->options.configured()};
        factory.plugin_profile = borrowed->plugin_profile;
        if (borrowed->udp && borrowed->plugin_profile) {
            auto& handle = *borrowed->plugin_profile;
            auto packets = handle.packet_transport();
            factory.packet_fixed_peer = packets.framing.connected;
            factory.packet_dual_family = handle.filter ? !handle.split_families :
                packets.kind == net::PacketTransportKind::framed && !packets.framing.connected;
        } else factory.packet_dual_family = borrowed->udp;
        factory.pinned_egress = PinnedEgress::from(borrowed->options.binding);
        return factory;
    }

    [[gnu::cold]] auto make_tcp_proxy_factory(config::TcpProxyOutbound const& config, bool dns_available,
                                plugin::ConfigurationBatch* batch, std::shared_ptr<platform::WallClock> const& clock = {})
        -> std::expected<TunnelFactory, std::string> {
        using Protocol = config::TcpProxyProtocol;
        if (config.tls) {
            using Key = config::TlsKeyExchange;
            auto key = config.tls->key_exchange;
            if (key != Key::x25519 && key != Key::x25519_mlkem768 && key != Key::x25519_mlkem768_only)
                return std::unexpected("invalid TLS key exchange");
        }
        if (config.protocol != Protocol::http_connect && config.http_version != config::HttpProxyVersion::h1)
            return std::unexpected("HTTP version requires an HTTP proxy");
        if ((config.transport || config.http_tunnel || config.http_channel || config.finalmask) && config.protocol != Protocol::plugin)
            return std::unexpected("custom transports require a plugin outbound");
        if (config.protocol == Protocol::http_connect && config.http_version != config::HttpProxyVersion::h1) {
#ifdef NEXUS_HTTP_STREAM
            return make_http_modern_factory(config, dns_available, clock);
#else
            return std::unexpected("HTTP/2 and HTTP/3 proxy outbounds are unavailable in this build");
#endif
        }
        if (config.host.empty() || config.host.size() > 253 || !config.port ||
            !config.connect_timeout_ms || config.connect_timeout_ms > 3600000 || !config.tcp_options.valid())
            return std::unexpected("invalid TCP proxy outbound options");
        if ((!config.plugin && config.protocol != Protocol::http_connect) ||
            (config.plugin && (!config.username.empty() || !config.password_file.empty())))
            return std::unexpected("invalid plugin specification");
        if (!config.plugin && config.udp) return std::unexpected("HTTP/1 proxy outbound requires TCP");
        if (config.username.size() > 255 || config.username.empty() != config.password_file.empty() ||
            std::ranges::any_of(config.username, [](unsigned char c) { return c < 32 || c == 127; }) ||
            (config.protocol == config::TcpProxyProtocol::http_connect && config.username.contains(':')))
            return std::unexpected("invalid TCP proxy authentication");
        plugin::Handle handle;
#ifdef NEXUS_PLUGIN_TLS
        std::unique_ptr<httpupgrade::Profile> transport;
        if (config.transport) {
            auto const& authority = config.tls ? config.tls->server_name : config.host;
            auto compiled = transport_detail::compile_httpupgrade(*config.transport, true, authority);
            if (!compiled) return std::unexpected(std::move(compiled.error()));
            transport = std::make_unique<httpupgrade::Profile>(std::move(*compiled));
        }
#endif
        if (config.plugin) {
            auto const& tls = config.tls;
            auto loaded = plugin::load(*config.plugin, false, config.udp, tls.has_value(),
                                       tls ? &*tls : nullptr, nullptr, batch, &config, clock);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
            handle = std::move(*loaded);
            if (handle->datagram_socket && (tls || config.detour_index.value_or(0) || config.transport ||
                config.http_tunnel || config.http_channel || config.finalmask ||
                (config.multiplex && config.multiplex->enabled)))
                return std::unexpected("datagram socket associations require a direct TCP carrier");
            auto check = check_stream_constraints(handle->requirements, {
                .tls = tls.has_value(), .tls13 = tls && tls->fingerprint != config::TlsFingerprint::tls12,
                .upgrade = bool(config.transport),
#ifdef NEXUS_PLUGIN_TLS
                .framed_upgrade = transport && transport->framed(),
#endif
                .http_tunnel = bool(config.http_tunnel), .channel = bool(config.http_channel),
                .multiplex = config.multiplex && config.multiplex->enabled,
                .masked = config.finalmask && config.finalmask->has_tcp()
            });
            if (!check) return std::unexpected(std::move(check.error()));
            if (handle->exchange && (config.transport || config.http_tunnel || config.http_channel || config.finalmask ||
                                     (config.multiplex && config.multiplex->enabled)))
                return std::unexpected("stream exchange owns the TLS handshake and requires a direct byte stream");
            if (handle->filter && (config.transport || config.http_channel || config.finalmask))
                return std::unexpected("native datagrams cannot use a stream transport");
            if (config.http_channel) {
#ifdef MCPP_FEATURE_HTTP_CHANNEL_OUTBOUND
                if (handle->multiplex || handle->setup || handle->pool)
                    return std::unexpected("HTTP channel requires a stream filter");
                return make_http_channel_factory(std::move(handle), config, dns_available, clock);
#else
                return std::unexpected("HTTP channels are unavailable in this build");
#endif
            }
            if (handle->multiplex && config.multiplex && config.multiplex->enabled)
                return std::unexpected("cannot nest multiplexing on this stream");
            if (handle->multiplex && !tls) {
#ifdef MCPP_FEATURE_MULTIPLEX_CLIENT
                if (config.transport || config.finalmask)
                    return std::unexpected("unsupported raw multiplex transport");
                return make_multiplex_tcp(std::move(handle), config.host, config.port, config.bootstrap_index,
                    config.connect_timeout_ms, config.tcp_options, config.tcp_options.tcp_fast_open.value_or(false), config.udp);
#else
                return std::unexpected("multiplexing unavailable in this build");
#endif
            }
            if (config.http_tunnel && handle->cache.idle_limit)
                return std::unexpected("HTTP tunnel cannot reuse sequential stream leases");
        }
        auto profile = std::unique_ptr<TcpProxyProfile>(new TcpProxyProfile{
            {config.host, config.port, config.bootstrap_index}, config.username, {},
            config.udp, config.connect_timeout_ms, config.tcp_options, {}, std::move(handle)});
        if (!config.password_file.empty()) {
            auto password = rulefile::read_password_file(config.password_file);
            if (!password) return std::unexpected("invalid TCP proxy password-file");
            utility::scope_exit wipe{[&]() noexcept { utility::secure_zero(password->data(), password->size()); }};
            profile->password = *password;
        }
        auto setup = profile->plugin_profile ? profile->plugin_profile->setup : nullptr;
        auto make = [&]() -> std::expected<TunnelFactory, std::string> {
#ifdef NEXUS_PLUGIN_TLS
            if (config.tls && !(profile->plugin_profile && profile->plugin_profile->exchange))
                return prepare_secure(std::move(profile), config, std::move(transport), dns_available, clock);
            if (config.transport || config.finalmask) {
                profile->plain = std::make_unique<PlainTransport>();
                if (config.finalmask) {
                    if (!config.finalmask->has_tcp()) return std::unexpected("missing stream transform options");
                    auto transform = stream_transform::load(config.finalmask->tcp);
                    if (!transform) return std::unexpected(std::move(transform.error()));
                    profile->plain->transform = std::move(*transform);
                }
                profile->plain->upgrade = std::move(transport);
            }
#else
            if (config.tls || config.transport || config.http_tunnel || config.finalmask)
                return std::unexpected("TCP stream transport unavailable in this build");
#endif
            return build_tcp_factory(std::move(profile));
        };
        auto factory = make();
        if (factory && setup && (setup->requirements & NX_SETUP_REMOTE_DOMAIN)) factory->remote_domain_dial = true;
        return factory;
    }
}
