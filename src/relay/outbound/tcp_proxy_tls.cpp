// Bind the same TLS carriers for installed and explicitly declared roles.
module;
#include "../../../include/nexus/protocol_packet_stream.h"
module relay;
import :tls_auth_client;
import :tcp_proxy_handshake;
import :quic_ech;
import :transport_helpers;
import :secure_proxy;
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
import :setup_http_tunnel;
import :http_tunnel_profile;
import :multiplex_client;
#endif
import std;
import config;
import relay.plugin;
import relay.stream_transform;
import net.stream_transform;
import httpupgrade;
import tls.profiles;
import tls.fingerprint;

namespace relay::tcp_proxy_detail {
    auto prepare_secure(std::unique_ptr<BasicTcpProxyProfile<SecureProfile>> p,
                        config::TcpProxyOutbound const& cfg, bool dns_available)
        -> std::expected<TunnelFactory, std::string> {
        auto const& source = *cfg.tls;
        auto const* tunnel = cfg.http_tunnel ? &*cfg.http_tunnel : nullptr;
        if ((source.ech.dns || !source.ech.config_file.empty()) && source.fingerprint == config::TlsFingerprint::tls12)
            return std::unexpected("ECH requires TLS 1.3");
        std::string_view alpn = tunnel ? "h2" : (!cfg.plugin || cfg.transport) ? "http/1.1" : "";
        if (!alpn.empty() && !source.alpn.empty() && !std::ranges::contains(source.alpn, alpn))
            return std::unexpected("transport requires ALPN " + std::string(alpn));
        auto ech = quic_ech::Profile::load(source.ech, source.server_name, dns_available);
        if (!ech) return std::unexpected(std::move(ech.error()));
        std::unique_ptr<httpupgrade::Profile> transport;
        if (cfg.transport) {
            auto compiled = transport_detail::compile_httpupgrade(*cfg.transport, true, source.server_name);
            if (!compiled) return std::unexpected(std::move(compiled.error()));
            transport = std::make_unique<httpupgrade::Profile>(std::move(*compiled));
        }
        net::StreamTransformProfile transform;
        if (cfg.finalmask) {
            if (!cfg.finalmask->has_tcp()) return std::unexpected("missing stream transform options");
            auto loaded = stream_transform::load(cfg.finalmask->tcp);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
            transform = std::move(*loaded);
        }
        if (source.authentication) {
            auto authenticated = tls_dial::AuthenticatedProfile::load(source, alpn, std::move(transform));
            if (!authenticated) return std::unexpected(std::move(authenticated.error()));
            p->tls_profile.emplace(std::move(*authenticated), std::move(*ech), std::move(transport));
        } else {
            auto shaped = plugin::load_tls(plugin::TlsSettings{source}, alpn, source.record_size_limit, std::move(transform));
            if (!shaped) return std::unexpected(std::move(shaped.error()));
            p->tls_profile.emplace(std::move(*shaped), std::move(*ech), std::move(transport));
        }
        if (p->plugin_profile && (p->plugin_profile->requirements & NX_REQUIRE_TLS13))
            p->tls_profile->tls.require_tls13();
        if (p->plugin_profile && p->plugin_profile->multiplex) {
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
            return make_multiplex_tls(std::move(p), tunnel);
#else
            return std::unexpected("multiplexed TLS streams are unavailable in this build");
#endif
        }
        if (!tunnel) return secure_factory(std::move(p));
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
        if (!p->plugin_profile) return std::unexpected("HTTP tunnel requires a protocol module");
        auto& secure = *p->tls_profile;
        auto settings = http_tunnel::compile(*tunnel, true, secure.tls.profile().server_name);
        if (!settings) return std::unexpected(std::move(settings.error()));
        auto profile = std::make_unique<setup_http_tunnel::Profile>(
            std::move(p->host), p->port, std::move(p->plugin_profile), p->udp, std::move(secure.tls),
            std::move(*settings),
            p->bootstrap, p->timeout_ms, p->options, p->options.tcp_fast_open.value_or(false), std::move(secure.ech));
        return setup_http_tunnel::make_factory(std::move(profile));
#else
        return std::unexpected("HTTP tunnel is unavailable in this build");
#endif
    }
}
