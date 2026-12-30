// TLS-capable TCP proxy outbound implementation (SOCKS5 and HTTPS CONNECT).
module relay;
import :tcp_proxy_handshake;
import :tcp_proxy_impl;
import :quic_ech;
import :transport_helpers;
import std;
import capy;
import config;
import relay.plugin;
import corosio;
import httpupgrade;
import httpupgrade.stream;
import websocket.stream;
import net.unified_stream;
import quic.ech_config;
import tls.byte_stream;
import tls.client_handshake_io;
import tls.corosio_client;
import tls.fingerprint;
import tls.profiles;

namespace relay {
    static auto plugin_upgrade(config::TcpProxyOutbound const& cfg)
        -> std::expected<httpupgrade::Profile, std::string> {
        if (!cfg.tls) return std::unexpected("plugin transport requires authenticated TLS");
        auto const& alpn = cfg.tls->alpn;
        if (!alpn.empty() && (alpn.size() != 1 || alpn.front() != "http/1.1"))
            return std::unexpected("plugin transport requires HTTP/1.1 ALPN");
        return transport_detail::compile_httpupgrade(*cfg.transport, true, cfg.tls->server_name);
    }

    auto validate_plugin_transport(config::TcpProxyOutbound const& cfg) -> std::expected<void, std::string> {
        if (cfg.transport) {
            if (auto profile = plugin_upgrade(cfg); !profile) return std::unexpected(std::move(profile.error()));
        }
        return {};
    }

    namespace tcp_proxy_detail {
        struct HttpConnectTlsOps {
            struct Profile {
                tls::ShapedClientProfile tls;
                quic_ech::Profile ech;
                std::unique_ptr<httpupgrade::Profile> transport;
            };
            static constexpr bool supported = true;

            // All carriers share the same TLS and framing instantiations.
            using TlsSocket = net::UnifiedStreamSocket;
            using TlsStream = websocket::VlessByteStream<TlsSocket>;
            // Allocate only on the TLS path. Reverse member destruction drops
            // the plugin before the stream, and the stream before its client.
            struct Connection {
                std::optional<tls::detail::ClientConnection<TlsSocket>> client;
                std::optional<TlsStream> stream;
                std::optional<plugin::Stream<TlsStream>> codec;
            };
            struct State {
                DnsSlot ech_dns;
                std::optional<quic::EchConfig> ech;
                std::optional<quic::EchConfig> retry_ech;
                TlsSocket socket;
                std::unique_ptr<Connection> connection;
            };

            static auto load(config::TcpProxyOutbound const& cfg, bool dns_available) -> std::expected<Profile, std::string> {
                auto const& tls_cfg = *cfg.tls;
                std::unique_ptr<httpupgrade::Profile> transport;
                if (cfg.transport) {
                    auto compiled = plugin_upgrade(cfg);
                    if (!compiled) return std::unexpected(compiled.error());
                    transport = std::make_unique<httpupgrade::Profile>(std::move(*compiled));
                }
                if ((tls_cfg.ech.dns || !tls_cfg.ech.config_file.empty()) && tls_cfg.fingerprint == config::TlsFingerprint::tls12)
                    return std::unexpected("HTTP CONNECT ECH requires TLS 1.3");
                auto ech = quic_ech::Profile::load(tls_cfg.ech, tls_cfg.server_name, dns_available);
                if (!ech) return std::unexpected(ech.error());
                auto shaped = plugin::load_tls(tls_cfg, !cfg.plugin || transport);
                if (!shaped) return std::unexpected(shaped.error());
                return Profile{std::move(*shaped), std::move(*ech), std::move(transport)};
            }

            static auto resolve_ech(Session& session, corosio::io_context& context, State& state,
                BasicTcpProxyProfile<Profile> const& profile, Clock::time_point deadline, bool const& canceled)
                -> capy::task<TunnelConnectResult> {
                if (!profile.tls_profile) co_return TunnelConnectResult::connected;
                auto resolved = co_await profile.tls_profile->ech.resolve(
                    session, context, state.ech_dns, profile.bootstrap, profile.port, deadline, quic_ech::Transport::tcp);
                if (canceled || session.closed) co_return TunnelConnectResult::failed;
                if (!resolved) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                state.ech = std::move(*resolved);
                co_return TunnelConnectResult::connected;
            }

            static auto handshake_and_connect(Session& session, State& state,
                BasicTcpProxyProfile<Profile> const& profile,
                corosio::endpoint target, std::string& buffered, Clock::time_point deadline,
                std::string_view domain, bool const& canceled, bool packets) -> capy::task<bool> {
                state.connection = std::make_unique<Connection>();
                auto& connection = *state.connection;
                if (transport_detail::prepare_client(connection.client, state.socket, profile.tls_profile->tls,
                                                       deadline, state.ech ? &*state.ech : nullptr)) co_return false;
                auto authenticated = co_await connection.client->start();
                if (!authenticated || canceled || session.closed) {
                    if (!canceled && !session.closed && state.ech) {
                        if (auto rc = connection.client->ech_retry_configs(); !rc.empty())
                            state.retry_ech = profile.tls_profile->ech.record_retry_configs(profile.port, rc, quic_ech::Transport::tcp);
                    }
                    co_return false;
                }
                auto* application = connection.client->application();
                if (!application) co_return false;
#ifdef NEXUS_ENABLE_KTLS
                if (!profile.tls_profile->transport) (void)application->try_enable_ktls();
#endif
                connection.stream.emplace(*application);
                if (auto const& upgrade = profile.tls_profile->transport) {
                    if (!co_await transport_detail::handshake_ws_or_hu(*connection.stream, *upgrade, deadline) ||
                        canceled || session.closed) co_return false;
                }
                if (profile.plugin_profile) {
                    connection.codec.emplace(*profile.plugin_profile, *connection.stream);
                    co_return co_await connection.codec->connect(target, domain, packets, deadline, session.stop.get_token());
                }
                co_return co_await http_connect(*connection.stream, profile, target, buffered, deadline, domain);
            }

            static auto take_ech_retry(State& state) noexcept -> bool {
                if (!state.retry_ech) return false;
                state.ech = std::move(state.retry_ech);
                state.retry_ech.reset();
                state.connection.reset();
                state.socket.reset();
                return true;
            }

            static auto active(State const& state) noexcept -> bool {
                return state.connection && state.connection->stream;
            }

            static auto cancel(State& state) noexcept -> bool {
                state.ech_dns.cancel();
                if (!state.connection) return false;
                auto& connection = *state.connection;
                if (connection.codec) connection.codec->cancel_wait();
                if (connection.stream) {
                    connection.stream->cancel();
                    return true;
                }
                if (connection.client) {
                    connection.client->cancel();
                    return true;
                }
                return false;
            }

            static auto send(State& state, std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                auto& connection = *state.connection;
                return connection.codec ? connection.codec->send(bytes) : connection.stream->send(bytes);
            }

            static auto read_plain(TlsStream& stream, std::span<std::uint8_t> bytes)
                -> capy::task<std::expected<std::size_t, std::string>> {
                auto count = co_await stream.read(bytes);
                if (!count) co_return std::unexpected("HTTP CONNECT TLS stream read failed");
                co_return *count;
            }

            static auto read(State& state, std::span<std::uint8_t> bytes)
                -> capy::task<std::expected<std::size_t, std::string>> {
                auto& connection = *state.connection;
                return connection.codec ? connection.codec->read(bytes) : read_plain(*connection.stream, bytes);
            }

            static auto close_output(State& state) -> capy::task<bool> {
                auto& connection = *state.connection;
                return connection.codec ? connection.codec->close_output() : connection.stream->close_output();
            }
        };
    }

    auto Server::add_tcp_proxy(config::TcpProxyOutbound const& config) -> std::expected<std::size_t, std::string> {
        bool busy = !can_mutate_outbounds();
        return tcp_proxy_detail::add_tcp_proxy_impl<tcp_proxy_detail::HttpConnectTlsOps>(
            config, outbounds, dns_routing, max_bootstrap_index, busy);
    }
}
