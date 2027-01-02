module relay:http_channel_http1_dial;
import std;
import platform.wall_clock;
import config;
import platform.ip_address;
import platform.socket_options;
import tls.certificate_trust;
import tls.connector;
import tls.corosio_application;
import tls.fingerprint;
import tls.profiles;
import quic.ech_config;
import quic.http3_client_profile;
import http.channel.config;
import http.channel.wire;
import relay.plugin;
import :tls_auth_client;
import :tls_dial;
import net.unified_stream;
import capy;
import corosio;
import :types;
import :route_interface;
import :session_interface;
import :internal_decls;
import :quic_ech;
import :http_channel_http1;

namespace relay::http_channel {
    struct Peer {
        std::string host;
        std::uint16_t port;
        http::channel::Endpoint endpoint;
        std::optional<tls_dial::Profile> tls;
        quic_ech::Profile ech{};
        std::shared_ptr<quic::Http3TicketCache> h3_tickets;
        auto secure(this Peer const& self) noexcept -> bool { return self.tls.has_value(); }
    };

    struct Profile {
        Peer up;
        std::optional<Peer> down;
        http::channel::Channel transport;
        plugin::Handle filter;
        http::channel::Wire const* wire;
        bool udp;
        std::optional<std::size_t> bootstrap;
        std::uint32_t timeout;
        TcpSocketOptions options;
    };

    class CarrierDns {
        std::optional<std::string> inbound_, user_, interface_;
    public:
        Session session;
        CarrierDns(Session const& original, corosio::io_context& context) : session(context) {
            session.dns = original.dns;
            session.local_dns = original.local_dns;
            session.route_snapshot = original.route_snapshot;
            session.dns_transport_override = original.dns_transport_override;
            if (original.inbound) session.inbound = inbound_.emplace(*original.inbound);
            if (original.auth_user) session.auth_user = user_.emplace(*original.auth_user);
            if (original.source_interface) session.source_interface = interface_.emplace(*original.source_interface);
        }
    };

    class Connection {
        Session& session_;
        corosio::io_context& context_;
        Peer const& peer_;
        std::optional<std::size_t> bootstrap_;
        DnsSlot ech_dns_;
        Socket socket_;
        std::optional<corosio::tcp_socket> raw_;
        std::optional<tls_dial::Resolver> resolver_;
        std::optional<tls_dial::Connector> tls_;
        TcpSocketOptions options_;
        bool canceled_ = false;
    public:
        std::optional<corosio::endpoint> connected_peer;
        Lower stream;
        Connection(Session& session, corosio::io_context& context, Peer const& peer,
                   std::optional<std::size_t> bootstrap, TcpSocketOptions const& options)
            : session_(session), context_(context), peer_(peer), bootstrap_(bootstrap),
              options_(options), stream(socket_) {
            tls_dial::Resolver resolver{session, context, peer.host, peer.port, bootstrap};
            resolver.connected_peer = &connected_peer;
            if (peer.tls) {
                tls_.emplace(tls::detail::TransportMode::physical, context, std::move(resolver), *peer.tls, options_);
            } else {
                resolver_.emplace(std::move(resolver));
                socket_.bind(raw_.emplace(context));
            }
        }
        auto connect(Clock::time_point deadline) -> capy::task<bool> {
            if (tls_) {
                auto ech = co_await peer_.ech.resolve(session_, context_, ech_dns_, bootstrap_, peer_.port, deadline, quic_ech::Transport::tcp);
                if (canceled_ || session_.closed || !ech) co_return false;
                auto connected = co_await tls_->start(deadline, *ech ? &**ech : nullptr, [&](plugin::Input wire) {
                    return peer_.ech.record_retry_configs(peer_.port, wire, quic_ech::Transport::tcp);
                });
                if (connected != tls::detail::ConnectResult::connected || !tls_->application()) co_return false;
                auto negotiated = tls_->negotiated();
                if (!negotiated) co_return false;
                if (peer_.endpoint.version == http::channel::HttpVersion::http2) {
                    // REALITY listeners may start HTTP/2 without an ALPN selection.
                    if (negotiated->alpn) {
                        if (!std::ranges::equal(*negotiated->alpn, std::string_view("h2"))) co_return false;
                    } else if (!peer_.tls->authenticated()) co_return false;
                } else if (negotiated->alpn && !std::ranges::equal(*negotiated->alpn, std::string_view("http/1.1")))
                    co_return false;
                stream.attach(*tls_->application());
                co_return true;
            }
            auto endpoints = co_await (*resolver_)(deadline);
            if (!endpoints || endpoints->empty()) co_return false;
            bool preparation_failed = false;
            auto [error, endpoint] = co_await corosio::timeout(
                connect_valid_destinations(*raw_, *endpoints, options_, preparation_failed, deadline), deadline);
            if (!error) resolver_->connected(endpoint);
            co_return !error;
        }
        auto cancel() noexcept -> void {
            canceled_ = true;
            ech_dns_.cancel();
            if (resolver_) resolver_->cancel();
            if (tls_) tls_->cancel();
            stream.cancel();
        }
    };

    inline auto make_peer(std::string_view host, std::uint16_t port, http::channel::Endpoint endpoint,
                          config::TcpProxyTls const* settings, bool dns_available, std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<Peer, std::string> {
        if (endpoint.authority.empty()) {
            endpoint.authority = settings ? std::string_view{settings->server_name} : host;
            if (auto ip = platform::parse_ip_address(endpoint.authority); ip && ip->size == 16)
                endpoint.authority = "[" + endpoint.authority + "]";
        }
        Peer peer{std::string(host), port, std::move(endpoint), {}, {}, {}};
        if (!settings) return peer;
        auto protocol = peer.endpoint.version == http::channel::HttpVersion::http3 ? "h3" :
                        peer.endpoint.version == http::channel::HttpVersion::http2 ? "h2" : "http/1.1";
        if (!settings->alpn.empty() && (settings->alpn.size() != 1 || settings->alpn.front() != protocol))
            return std::unexpected("HTTP channel ALPN does not match its version");
        if (settings->authentication) {
            if (peer.endpoint.version == http::channel::HttpVersion::http3)
                return std::unexpected("HTTP/3 cannot use this TLS authentication interface");
            auto authenticated = tls_dial::AuthenticatedProfile::load(*settings, protocol);
            if (!authenticated) return std::unexpected(std::move(authenticated.error()));
            authenticated->set_wall_clock(clock);
            peer.tls.emplace(std::move(*authenticated));
            return peer;
        }
        auto ech = quic_ech::Profile::load(settings->ech, settings->server_name, dns_available);
        if (!ech) return std::unexpected(std::move(ech.error()));
        peer.ech = std::move(*ech);
        auto tls = plugin::load_tls(plugin::TlsSettings{*settings}, protocol, settings->record_size_limit);
        if (!tls) return std::unexpected(std::move(tls.error()));
        tls->set_wall_clock(clock);
        peer.tls.emplace(std::move(*tls));
        if (peer.endpoint.version == http::channel::HttpVersion::http3)
            peer.h3_tickets = std::make_shared<quic::Http3TicketCache>();
        return peer;
    }
}
