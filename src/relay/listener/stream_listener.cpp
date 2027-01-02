module;
#include "../../../include/nexus/protocol_packet_stream.h"
module relay;
import std;
import relay.plugin;
import httpupgrade;
import httpupgrade.stream;
import websocket.stream;
import net.packet_ports;
import net.unified_stream;
import net.socket_stream;
import net.stream_transform;
import relay.stream_transform;
import tls.byte_stream;
import tls.profiles;
import tls.server_credential;
import tls.ech_server;
import tls.corosio_application;
import capy;
import corosio;
import config;
import rules;
import :transport_helpers;
import :http_tunnel_profile;
import :stream_constraints;
import :stream_admission;
import :mux_transport;
import :tls_auth_server;

namespace relay {
    namespace {
        struct UpgradedInput {
            net::SocketByteStream<net::UnifiedStreamSocket>& stream;
            std::span<std::uint8_t const> prefix;
            auto cancel(this UpgradedInput& self) noexcept -> void { self.stream.cancel(); }
            auto close_output(this UpgradedInput& self) { return self.stream.close_output(); }
            auto send(this UpgradedInput& self, plugin::Input b, plugin::Deadline d) {
                return self.stream.send(b, d);
            }
            auto read(this UpgradedInput& self, plugin::Bytes b, plugin::Deadline d, bool preserve = false)
                -> capy::task<std::expected<std::size_t, std::error_code>> {
                if (self.prefix.empty()) co_return co_await self.stream.read(b, d, preserve);
                auto n = std::min(b.size(), self.prefix.size());
                std::copy_n(self.prefix.begin(), n, b.begin());
                self.prefix = self.prefix.subspan(n);
                co_return n;
            }
        };

        auto serve(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
                   admission::Profile const& profile) -> capy::task<> {
            struct Close {
                Session& session;
                ~Close() { session.close(); session.done = true; }
            } close{session};
            auto deadline = session.started + std::chrono::seconds(10);
            net::UnifiedStreamSocket lower;
            std::optional<net::StreamTransform> transformed;
            net::UnifiedStreamSocket socket;
            if (!profile.transform) socket.bind(session.client);
            else {
                lower.bind(session.client);
                if (!transformed.emplace(lower, profile.transform)) co_return;
                socket.bind(*transformed);
            }
            if (!profile.authentication && !profile.credential && !profile.atomic_credential) {
                net::SocketByteStream stream(socket);
                if (!profile.transport) {
                    co_await admission::serve_filter(session, context, policy, profile, plugin::StreamIo(stream), deadline);
                    co_return;
                }
                auto response = co_await httpupgrade::accept(stream, *profile.transport, deadline);
                if (!response || session.closed) co_return;
                UpgradedInput upgraded{stream, response->unread};
                co_await admission::serve_filter(session, context, policy, profile, plugin::StreamIo(upgraded), deadline);
                co_return;
            }
            std::string negotiated;
            auto established = co_await admission::establish(session, context, socket, profile, deadline, negotiated);
            if (!established || session.closed) co_return;
            tls::detail::ApplicationConnection connection(
                socket, std::move(established->records), std::move(established->unread));
            if (!established->release_unread_reservation()) co_return;
#ifdef NEXUS_ENABLE_KTLS
            if (!profile.http_tunnel && !profile.transport && !profile.transform &&
                (!profile.policy.filter || !(profile.policy.filter->requirements & NX_REQUIRE_DETACHABLE)))
                (void)connection.try_enable_ktls(tls::ApplicationRole::server);
#endif
            if (profile.http_tunnel) {
                if (!negotiated.empty() && negotiated != "h2") co_return;
                co_await admission::serve_http_tunnel(session, context, policy, profile, connection);
                co_return;
            }
            websocket::TlsByteStream stream(connection);
            if (profile.transport && ((!negotiated.empty() && negotiated != "http/1.1") ||
                !co_await transport_detail::handshake_upgrade(stream, *profile.transport, deadline) || session.closed))
                co_return;
            if (profile.policy.multiplex) {
                co_await admission::serve_multiplex(session, context, policy, profile, plugin::StreamIo(stream), deadline);
                co_return;
            }
            if (profile.policy.filter) {
                co_await admission::serve_filter(session, context, policy, profile, plugin::StreamIo(stream), deadline);
                co_return;
            }
            admission::Incoming incoming(stream, profile);
            auto accepted = co_await incoming.read_request(deadline, negotiated);
            if (!session.closed && accepted)
                co_await admission::serve_stream(session, context, policy, profile, incoming, deadline, *accepted);
        }
    }

    auto admission::load_security(Profile& profile, config::StreamInbound const& cfg,
                                  InboundTlsRuntime const& tls_rt, bool preflight) -> std::expected<void, std::string> {
        // Providers publish the actual credential when a generation starts.
        // Preflight still checks the complete carrier and the declared ECH key.
        bool const dynamic = !cfg.certificate_provider.empty();
        if (dynamic && !preflight && !tls_rt.atomic_credential)
            return std::unexpected("missing dynamic TLS credential");
        bool const secure = cfg.authentication || dynamic || tls_rt.atomic_credential || !cfg.certificate_file.empty();
        if (cfg.transport) {
            auto compiled = transport_detail::compile_httpupgrade(*cfg.transport, false, {});
            if (!compiled) return std::unexpected(std::move(compiled.error()));
            profile.transport = std::move(*compiled);
        }
        auto const& filter = profile.policy.filter;
        auto requirements = filter ? filter->requirements : NX_REQUIRE_TLS;
        if (auto result = check_stream_constraints(requirements, {
                .tls = secure, .tls13 = secure,
                .upgrade = bool(profile.transport), .framed_upgrade = profile.transport && profile.transport->framed(),
                .http_tunnel = bool(cfg.http_tunnel), .channel = bool(cfg.http_channel),
                .multiplex = cfg.multiplex && cfg.multiplex->enabled,
                .masked = cfg.finalmask && cfg.finalmask->has_tcp()
            }); !result) return result;
        if (cfg.finalmask) {
            if (cfg.authentication || cfg.http_channel || !cfg.finalmask->has_tcp())
                return std::unexpected("stream transform requires a compatible byte stream");
            auto transform = stream_transform::load(cfg.finalmask->tcp);
            if (!transform) return std::unexpected(std::move(transform.error()));
            profile.transform = std::move(*transform);
        }
        if (filter && filter->packets && !preflight)
            profile.handover = std::make_unique<net::channel::ServerDirect::Handover>();
        if (cfg.multiplex && cfg.multiplex->enabled) {
            auto mux = mux_transport::Inbound::load(*cfg.multiplex);
            if (!mux) return std::unexpected(std::move(mux.error()));
            profile.multiplex.emplace(std::move(*mux));
        }
        if (!secure) return {};
        if (cfg.authentication) {
            if (dynamic || !tls_rt.ech_key_file.empty() || tls_rt.atomic_credential || !cfg.certificate_file.empty())
                return std::unexpected("conflicting TLS identities");
            auto authenticated = TlsAuthServerProfile::load(*cfg.authentication);
            if (!authenticated) return std::unexpected(std::move(authenticated.error()));
            profile.authentication.emplace(std::move(*authenticated));
            return {};
        }
        if (tls_rt.atomic_credential) {
            profile.atomic_credential = std::static_pointer_cast<tls::AtomicServerCredential>(tls_rt.atomic_credential);
        } else if (!dynamic) {
            auto credential = tls::load_server_credential(cfg.certificate_file, cfg.private_key_file);
            if (!credential) return std::unexpected(credential.error());
            profile.credential.emplace(std::move(*credential));
        }
        if (!tls_rt.ech_key_file.empty()) {
            auto ech = tls::load_ech_server_keys_file(tls_rt.ech_key_file);
            if (!ech) return std::unexpected("inbound ECH key: " + ech.error());
            profile.ech_keys = std::move(*ech);
        }
        return {};
    }

    auto make_admission_factory(plugin::Admission policy,
        config::StreamInbound const& cfg, InboundTlsRuntime const& tls_rt,
        TrafficProtocol tcp, TrafficProtocol udp, bool preflight) -> std::expected<InboundFactory, std::string> {
        if (cfg.http_channel) {
#ifdef MCPP_FEATURE_HTTP_CHANNEL
            if (!policy.filter) return std::unexpected("HTTP channel requires a stream filter");
            return make_http_channel_inbound(std::move(policy.filter), cfg, tls_rt, tcp, udp, preflight);
#else
            return std::unexpected("HTTP channel is unavailable in this build");
#endif
        }
        auto profile = std::make_unique<admission::Profile>();
        profile->policy = std::move(policy);
        profile->tcp = tcp;
        profile->udp = udp;
        if (auto result = admission::load_security(*profile, cfg, tls_rt, preflight); !result)
            return std::unexpected(std::move(result.error()));
        profile->fallback = cfg.fallback;
        profile->overrides.reserve(cfg.fallback_for_alpn.size());
        for (auto const& [alpn, target] : cfg.fallback_for_alpn) profile->overrides.push_back(target);
        if (cfg.http_tunnel) {
            auto compiled = http_tunnel::compile(*cfg.http_tunnel, false, {});
            if (!compiled) return std::unexpected(std::move(compiled.error()));
            profile->http_tunnel = std::move(*compiled);
        }
        profile->names.reserve(cfg.users.size());
        for (auto const& user : cfg.users) profile->names.push_back(user.name);
        if (preflight) return InboundFactory{};
        return InboundFactory{[profile = std::move(profile)](Session& session, corosio::io_context& context,
            rules::RouteProgram const& policy) {
            return serve(session, context, policy, *profile);
        }};
    }

    auto validate_admission(config::StreamInbound const& cfg, config::PluginSpec const& spec,
                            unsigned workers, plugin::ListenerResources& shared)
        -> std::expected<plugin::Handle, std::string> {
        if (cfg.http_channel && workers != 1)
            return std::unexpected("HTTP channel listener requires one worker");
        InboundTlsRuntime settings{.alpn = cfg.alpn, .ech_key_file = cfg.ech_key_file};
        auto policy = plugin::load_admission(spec, cfg, &shared);
        if (!policy) return std::unexpected(std::move(policy.error()));
        auto retained = policy->filter;
        auto result = make_admission_factory(std::move(*policy), cfg, settings,
            TrafficProtocol::plugin, TrafficProtocol::plugin_udp, true);
        if (!result) return std::unexpected(std::move(result.error()));
        return retained;
    }
}
