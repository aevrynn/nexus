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
import platform.wall_clock;
import quic.ech_config;
import tls.byte_stream;
import tls.client_handshake_io;
import tls.corosio_client;
import tls.fingerprint;
import tls.profiles;

namespace relay {
    auto validate_plugin_transport(config::TcpProxyOutbound const& cfg) -> std::expected<void, std::string> {
        if (cfg.transport) {
            if (!cfg.tls) return std::unexpected("plugin transport requires authenticated TLS");
            auto profile = transport_detail::compile_httpupgrade(*cfg.transport, true, cfg.tls->server_name);
            if (!profile) return std::unexpected(std::move(profile.error()));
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
            struct State {
                DnsSlot ech_dns;
                std::optional<quic::EchConfig> ech;
                std::optional<quic::EchConfig> retry_ech;
                TlsSocket socket;
                std::unique_ptr<tls::detail::ClientConnection<TlsSocket>> tls_client;
                std::unique_ptr<TlsStream> tls_stream;
                std::unique_ptr<plugin::Stream<TlsStream>> codec;
            };

            static auto load(config::TcpProxyOutbound const& cfg, bool dns_available) -> std::expected<Profile, std::string> {
                auto const& tls_cfg = *cfg.tls;
                std::unique_ptr<httpupgrade::Profile> transport;
                if (cfg.transport) {
                    if (!tls_cfg.alpn.empty() && (tls_cfg.alpn.size() != 1 || tls_cfg.alpn.front() != "http/1.1"))
                        return std::unexpected("plugin transport requires HTTP/1.1 ALPN");
                    auto compiled = transport_detail::compile_httpupgrade(*cfg.transport, true, tls_cfg.server_name);
                    if (!compiled) return std::unexpected(compiled.error());
                    transport = std::make_unique<httpupgrade::Profile>(std::move(*compiled));
                }
                if ((tls_cfg.ech.dns || !tls_cfg.ech.config_file.empty()) && tls_cfg.fingerprint == config::TlsFingerprint::tls12)
                    return std::unexpected("HTTP CONNECT ECH requires TLS 1.3");
                auto ech = quic_ech::Profile::load(tls_cfg.ech, tls_cfg.server_name, dns_available);
                if (!ech) return std::unexpected(ech.error());
                constexpr std::array<std::string_view, 1> default_protocols{"http/1.1"};
                std::vector<std::string_view> custom_protocols;
                custom_protocols.reserve(tls_cfg.alpn.size());
                for (auto const& proto : tls_cfg.alpn) custom_protocols.emplace_back(proto);
                auto protocols = (!cfg.plugin || transport) && custom_protocols.empty()
                    ? std::span<std::string_view const>(default_protocols)
                    : std::span<std::string_view const>(custom_protocols);
                auto identity = tls::ClientProfile::load(tls_cfg.server_name, tls_cfg.ca_file,
                    tls_cfg.key_exchange == config::TlsKeyExchange::x25519 ? std::uint16_t{0x001d} : std::uint16_t{0x11ec},
                    tls_cfg.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, protocols);
                if (!identity) return std::unexpected(identity.error());
                identity->certificate_pins = tls_cfg.certificate_sha256;
                identity->tls_fragment = {
                    .enabled = tls_cfg.tls_fragment.enabled,
                    .record_fragment = tls_cfg.tls_fragment.record_fragment,
                    .min_bytes = tls_cfg.tls_fragment.min_bytes,
                    .max_bytes = tls_cfg.tls_fragment.max_bytes,
                    .fallback_delay_ms = tls_cfg.tls_fragment.fallback_delay_ms,
                };
                auto shaped = tls::ShapedClientProfile::create(std::move(*identity), tls_cfg.fingerprint);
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
                using std::chrono::duration_cast;
                using std::chrono::milliseconds;
                auto start = duration_cast<milliseconds>(Clock::now().time_since_epoch()).count();
                auto end = duration_cast<milliseconds>(deadline.time_since_epoch()).count();
                auto verified = platform::calibrated_wall_seconds();
                if (start < 0 || verified < 0 || end <= start) co_return false;
                auto handshake = profile.tls_profile->tls.handshake(static_cast<std::uint64_t>(start),
                    static_cast<std::uint64_t>(end), verified, std::span<std::uint8_t const>{},
                    state.ech ? &*state.ech : nullptr);
                if (!handshake) co_return false;
                state.tls_client = std::make_unique<tls::detail::ClientConnection<TlsSocket>>(
                    state.socket, std::move(*handshake));
                auto authenticated = co_await state.tls_client->start();
                if (!authenticated || canceled || session.closed) {
                    if (!canceled && !session.closed && state.ech && state.tls_client) {
                        if (auto rc = state.tls_client->ech_retry_configs(); !rc.empty())
                            state.retry_ech = profile.tls_profile->ech.record_retry_configs(profile.port, rc, quic_ech::Transport::tcp);
                    }
                    co_return false;
                }
                auto* application = state.tls_client->application();
                if (!application) co_return false;
#ifdef NEXUS_ENABLE_KTLS
                if (!profile.tls_profile->transport) (void)application->try_enable_ktls();
#endif
                state.tls_stream = std::make_unique<TlsStream>(*application);
                if (auto const& upgrade = profile.tls_profile->transport) {
                    if (!co_await transport_detail::handshake_ws_or_hu(*state.tls_stream, *upgrade, deadline) ||
                        canceled || session.closed) co_return false;
                }
                if (profile.plugin_profile) {
                    state.codec = std::make_unique<plugin::Stream<TlsStream>>(
                        *profile.plugin_profile, *state.tls_stream);
                    co_return co_await state.codec->connect(target, domain, packets, deadline, session.stop.get_token());
                }
                co_return co_await http_connect(*state.tls_stream, profile, target, buffered, deadline, domain);
            }

            static auto take_ech_retry(State& state) noexcept -> bool {
                if (!state.retry_ech) return false;
                state.ech = std::move(state.retry_ech);
                state.retry_ech.reset();
                state.codec.reset();
                state.tls_stream.reset();
                state.tls_client.reset();
                state.socket.reset();
                return true;
            }

            static auto active(State const& state) noexcept -> bool {
                return static_cast<bool>(state.tls_stream);
            }

            static auto cancel(State& state) noexcept -> bool {
                state.ech_dns.cancel();
                if (state.codec) state.codec->cancel_wait();
                if (state.tls_stream) {
                    state.tls_stream->cancel();
                    return true;
                }
                if (state.tls_client) {
                    state.tls_client->cancel();
                    return true;
                }
                return false;
            }

            static auto send(State& state, std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                return state.codec ? state.codec->send(bytes) : state.tls_stream->send(bytes);
            }

            static auto read(State& state, std::span<std::uint8_t> bytes)
                -> capy::task<std::expected<std::size_t, std::string>> {
                if (state.codec) co_return co_await state.codec->read(bytes);
                auto count = co_await state.tls_stream->read(bytes);
                if (!count) co_return std::unexpected("HTTP CONNECT TLS stream read failed");
                co_return *count;
            }

            static auto close_output(State& state) -> capy::task<bool> {
                return state.codec ? state.codec->close_output() : state.tls_stream->close_output();
            }
        };
    }

    auto Server::add_tcp_proxy(config::TcpProxyOutbound const& config) -> std::expected<std::size_t, std::string> {
        bool busy = !can_mutate_outbounds();
        return tcp_proxy_detail::add_tcp_proxy_impl<tcp_proxy_detail::HttpConnectTlsOps>(
            config, outbounds, dns_routing, max_bootstrap_index, busy);
    }
}
