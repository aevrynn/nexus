module;
#include "../../../include/nexus/protocol_http.h"
module relay;
import std;
import platform.wall_clock;
import proxy.v5;
import config;
import :http_stream;
import quic.http3_client_profile;
import quic.transport_options;
import tls.profiles;
import tls.fingerprint;
import :transport_workers;
import corosio;
import :quic_ech;
import :http_outbound_common;
import :http_outbound_h3;
import :http_outbound_h2;

namespace relay::http_outbound {
    auto make_h2_factory(std::unique_ptr<H2Profile> owner) -> TunnelFactory {
        auto timeout = owner->timeout_ms;
        return transport_workers::make_tunnel_factory(std::move(owner), timeout,
            [](Session& session, H2Worker& worker, H2Profile& profile, bool local) {
                return pro::make_proxy<TunnelFacade, H2Tunnel>(session, worker, profile, local);
            },
            [](H2Profile& profile, transport_workers::Mode mode, OutboundContext const& env, TunnelFactory const* detour, bool direct) {
                return transport_workers::install_worker(profile, mode, env, direct, [&](TcpSocketOptions const& opts) {
                    auto worker = std::make_unique<H2Worker>(mode, env, profile, detour, opts,
                        profile.max_sessions, profile.rotation_ms, profile.http->plan.pool_idle_ms);
                    worker->start_reaper();
                    return worker;
                });
            });
    }

    auto make_h3_factory(std::unique_ptr<H3Profile> owner, bool enable_datagrams) -> TunnelFactory {
        auto timeout = owner->timeout_ms;
        auto factory = transport_workers::make_tunnel_factory(std::move(owner), timeout,
            [](Session& session, H3Worker& worker, H3Profile& profile, bool local) {
                return pro::make_proxy<TunnelFacade, H3Tunnel>(session, worker, profile, local);
            },
            [enable_datagrams](H3Profile& profile, transport_workers::Mode mode, OutboundContext const& env,
                               TunnelFactory const* detour, bool direct) {
                return transport_workers::install_worker(profile, mode, env, direct, [&](TcpSocketOptions const& opts) {
                    auto worker = std::make_unique<H3Worker>(env, profile.target,
                        *profile.client_profile, profile.ech, opts, detour, profile.max_sessions,
                        profile.rotation_ms, profile.http->plan.pool_idle_ms, enable_datagrams);
                    worker->start_reaper();
                    return worker;
                });
            });
        factory.packet_dual_family = enable_datagrams;
        factory.packet_fixed_peer = enable_datagrams;
        return factory;
    }

    auto make_h3_client_profile(tls::ClientProfile const& tls_id, std::string_view host, std::uint16_t port,
                                quic::TransportOptions opts, tls::Fingerprint fp)
        -> std::unique_ptr<quic::Http3ClientProfile> {
        return std::unique_ptr<quic::Http3ClientProfile>(new quic::Http3ClientProfile(
            quic::Http3ClientProfile::create(tls_id, format_domain_authority(host, port), std::move(opts), fp,
                std::make_shared<quic::Http3TicketCache>())));
    }
}

namespace relay {

    auto make_http_modern_factory(config::TcpProxyOutbound const& cfg, bool dns_available,
                                  std::shared_ptr<platform::WallClock> const& clock) -> std::expected<TunnelFactory, std::string> {
        using namespace http_outbound;
        if (!cfg.tls) return std::unexpected("HTTP/2 and HTTP/3 proxy outbounds require TLS");
        if ((cfg.tls->ech.dns || !cfg.tls->ech.config_file.empty()) && cfg.tls->fingerprint == config::TlsFingerprint::tls12)
            return std::unexpected("HTTP CONNECT ECH requires TLS 1.3");
        auto ech = quic_ech::Profile::load(cfg.tls->ech, cfg.tls->server_name, dns_available);
        if (!ech) return std::unexpected(ech.error());
        auto profile = http_stream::Profile::client(cfg);
        if (!profile) return std::unexpected(std::move(profile.error()));
        std::vector<std::string_view> alpn;
        if (!cfg.tls->alpn.empty()) {
            alpn.reserve(cfg.tls->alpn.size());
            for (auto const& proto : cfg.tls->alpn) alpn.emplace_back(proto);
        } else if (cfg.http_version == config::HttpProxyVersion::h3) alpn.push_back("h3");
        else if (cfg.http_version == config::HttpProxyVersion::auto_h2) { alpn.push_back("h2"); alpn.push_back("http/1.1"); }
        else alpn.push_back("h2");
        auto tls_id = tls::ClientProfile::load(cfg.tls->server_name, cfg.tls->ca_file,
            cfg.tls->key_exchange == config::TlsKeyExchange::x25519 ? std::uint16_t{0x001d} : std::uint16_t{0x11ec},
            cfg.tls->key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, alpn);
        if (!tls_id) return std::unexpected(tls_id.error());
        tls_id->wall_clock = clock;
        tls_id->certificate_pins = cfg.tls->certificate_sha256;
        tls_id->tls_fragment = {
            .enabled = cfg.tls->tls_fragment.enabled,
            .record_fragment = cfg.tls->tls_fragment.record_fragment,
            .min_bytes = cfg.tls->tls_fragment.min_bytes,
            .max_bytes = cfg.tls->tls_fragment.max_bytes,
            .fallback_delay_ms = cfg.tls->tls_fragment.fallback_delay_ms,
        };
        if (cfg.http_version == config::HttpProxyVersion::h3) {
            quic::TransportOptions opts{std::chrono::milliseconds(cfg.handshake_timeout_ms),
                                        std::chrono::milliseconds(cfg.idle_timeout_ms), cfg.native_bytes, cfg.udp};
            auto const& plan = (*profile)->plan;
            opts.receive_windows = {plan.stream_window, plan.stream_window, plan.connection_window, plan.connection_window};
            if (!opts.valid()) return std::unexpected("invalid HTTP/3 transport settings");
            auto mp = make_h3_client_profile(*tls_id, cfg.tls->server_name, cfg.port, std::move(opts), cfg.tls->fingerprint);
            auto owner = std::make_unique<H3Profile>(
                cfg.host, cfg.port, std::move(*profile),
                cfg.bootstrap_index, cfg.connect_timeout_ms, cfg.max_sessions, cfg.tcp_options, std::move(mp), std::move(*ech));
            owner->rotation_ms = cfg.connection_rotation_ms;
            return make_h3_factory(std::move(owner), cfg.udp);
        }
        auto shaped = tls::ShapedClientProfile::create(std::move(*tls_id), cfg.tls->fingerprint);
        if (!shaped) return std::unexpected(shaped.error());
        bool fo = cfg.tcp_options.tcp_fast_open.value_or(false);
        auto owner = std::make_unique<H2Profile>(
            cfg.host, cfg.port, std::move(*profile),
            cfg.http_version == config::HttpProxyVersion::auto_h2, fo,
            cfg.bootstrap_index, cfg.connect_timeout_ms, cfg.max_sessions, cfg.tcp_options, std::move(*shaped), std::move(*ech));
        owner->rotation_ms = cfg.connection_rotation_ms;
        return make_h2_factory(std::move(owner));
    }
}
