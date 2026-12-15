module relay;
import std;
import config;
import proxy.v4;

namespace relay {
    namespace {
        template<class DnsRoutingOpt, class Make>
        auto register_outbound(std::vector<TunnelFactory>& outbounds, DnsRoutingOpt const& dns_routing,
                               std::optional<std::size_t>& max_bootstrap_index,
                               std::optional<std::size_t> bootstrap, Make&& make)
            -> std::expected<std::size_t, std::string> {
            if (bootstrap && (!dns_routing || *bootstrap >= dns_routing->resolver_count()))
                return std::unexpected("invalid bootstrap resolver");
            auto factory = make();
            if (!factory) return std::unexpected(std::move(factory.error()));
            auto index = outbounds.size() + 2;
            outbounds.push_back(std::move(*factory));
            if (bootstrap && (!max_bootstrap_index || *bootstrap > *max_bootstrap_index))
                max_bootstrap_index = bootstrap;
            return index;
        }
    }

#ifndef NEXUS_ENABLE_SNELL
    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry> { return {}; }
#else
    auto make_snell_factory(config::SnellOutbound const&) -> std::expected<TunnelFactory, std::string>;
    auto make_snell_inbound_factory(config::SnellInbound const&, std::shared_ptr<SnellReplayRegistry>)
        -> std::expected<InboundFactory, std::string>;
#endif

    auto Server::add_trojan(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options, bool fast_open,
        TlsFingerprint fingerprint, std::optional<std::uint16_t> record_size_limit,
        std::span<std::array<std::uint8_t, 32> const> pins, std::optional<HttpUpgradeTransport> transport,
        std::optional<GrpcTransport> grpc, QuicEchOptions const& ech, config::OutboundTlsFragment const& tls_fragment,
        std::span<std::string const> alpn, std::optional<net::finalmask::Config> finalmask)
        -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_TROJAN
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, bootstrap, [&] {
            return make_trojan_factory(host, port, password_file, server_name, ca_file, exchange, bootstrap, timeout_ms,
                options, fast_open, fingerprint, record_size_limit, pins, std::move(transport), std::move(grpc), ech,
                dns_routing.has_value(), tls_fragment, alpn, std::move(finalmask));
        });
#else
        (void)host; (void)port; (void)password_file; (void)server_name; (void)ca_file; (void)exchange; (void)bootstrap;
        (void)timeout_ms; (void)options; (void)fast_open; (void)fingerprint; (void)record_size_limit; (void)pins;
        (void)transport; (void)grpc; (void)ech; (void)tls_fragment; (void)alpn; (void)finalmask;
        return std::unexpected("Trojan outbound is not available in this build");
#endif
    }

    auto Server::prepare_trojan_inbound(std::string_view certificate, std::string_view key,
        std::span<std::string const> passwords, std::span<std::string const> names,
        std::optional<HttpUpgradeTransport> transport, std::optional<GrpcTransport> grpc,
        std::optional<config::InboundMultiplexConfig> multiplex, std::optional<config::FallbackTarget> fallback,
        std::span<std::pair<std::string, config::FallbackTarget> const> fallback_for_alpn)
        -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing authentication");
#ifdef NEXUS_ENABLE_TROJAN
        auto prepared = make_trojan_inbound_factory(certificate, key, passwords, names, std::move(transport),
            std::move(grpc), std::move(multiplex), std::move(fallback), fallback_for_alpn, inbound_tls_runtime);
        if (!prepared) return std::unexpected(prepared.error());
        trojan_inbound = std::move(*prepared);
        return {};
#else
        (void)certificate; (void)key; (void)passwords; (void)names; (void)transport; (void)grpc; (void)multiplex;
        (void)fallback; (void)fallback_for_alpn;
        return std::unexpected("Trojan inbound is not available in this build");
#endif
    }

    auto Server::add_anytls(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options, AnyTlsOptions pool,
        bool fast_open, TlsFingerprint fingerprint, std::optional<std::uint16_t> record_size_limit,
        std::span<std::array<std::uint8_t, 32> const> pins, std::optional<HttpUpgradeTransport> transport,
        std::optional<GrpcTransport> grpc, QuicEchOptions const& ech, config::OutboundTlsFragment const& tls_fragment,
        std::span<std::string const> alpn, std::optional<net::finalmask::Config> finalmask)
        -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_ANYTLS
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, bootstrap, [&] {
            return make_anytls_factory(host, port, password_file, server_name, ca_file, exchange, bootstrap, timeout_ms,
                options, pool, fast_open, fingerprint, record_size_limit, pins, std::move(transport), std::move(grpc),
                ech, dns_routing.has_value(), tls_fragment, alpn, std::move(finalmask));
        });
#else
        (void)host; (void)port; (void)password_file; (void)server_name; (void)ca_file; (void)exchange; (void)bootstrap;
        (void)timeout_ms; (void)options; (void)pool; (void)fast_open; (void)fingerprint; (void)record_size_limit;
        (void)pins; (void)transport; (void)grpc; (void)ech; (void)tls_fragment; (void)alpn; (void)finalmask;
        return std::unexpected("AnyTLS outbound is not available in this build");
#endif
    }

    auto Server::prepare_anytls_inbound(std::string_view certificate, std::string_view key,
        std::span<std::string const> passwords, std::span<std::string const> names,
        std::optional<HttpUpgradeTransport> transport, std::optional<GrpcTransport> grpc)
        -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing authentication");
#ifdef NEXUS_ENABLE_ANYTLS
        auto prepared = make_anytls_inbound_factory(
            certificate, key, passwords, names, std::move(transport), std::move(grpc), inbound_tls_runtime);
        if (!prepared) return std::unexpected(prepared.error());
        anytls_inbound = std::move(*prepared);
        return {};
#else
        (void)certificate; (void)key; (void)passwords; (void)names; (void)transport; (void)grpc;
        return std::unexpected("AnyTLS inbound is not available in this build");
#endif
    }

    auto Server::add_hysteria2(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options,
        std::uint32_t handshake_ms, std::uint32_t idle_ms, std::size_t native_bytes, bool udp,
        std::optional<std::string_view> salamander_file, std::optional<std::size_t> max_udp_payload_size,
        bool disable_path_mtu_discovery, std::uint64_t send_bps, std::uint64_t receive_bps, bool disable_compensation,
        TlsFingerprint fingerprint, bool lazy_tcp_response, QuicEchOptions const& ech, quic::ReceiveWindows windows,
        std::span<std::array<std::uint8_t, 32> const> pins, std::span<config::PortRange const> port_ranges,
        std::uint32_t hop_interval_ms, std::uint32_t hop_interval_max_ms, Hysteria2DialTuning tuning)
        -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_HY2_CLIENT
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, bootstrap, [&] {
            return make_hysteria2_factory(host, port, password_file, server_name, ca_file, exchange, bootstrap,
                timeout_ms, options, handshake_ms, idle_ms, native_bytes, udp, salamander_file, max_udp_payload_size,
                disable_path_mtu_discovery, send_bps, receive_bps, disable_compensation, fingerprint, lazy_tcp_response,
                ech, dns_routing.has_value(), windows, pins, port_ranges, hop_interval_ms, hop_interval_max_ms, tuning);
        });
#else
        (void)host; (void)port; (void)password_file; (void)server_name; (void)ca_file; (void)exchange; (void)bootstrap;
        (void)timeout_ms; (void)options; (void)handshake_ms; (void)idle_ms; (void)native_bytes; (void)udp;
        (void)salamander_file; (void)max_udp_payload_size; (void)disable_path_mtu_discovery; (void)send_bps;
        (void)receive_bps; (void)disable_compensation; (void)fingerprint; (void)lazy_tcp_response; (void)ech;
        (void)windows; (void)pins; (void)port_ranges; (void)hop_interval_ms; (void)hop_interval_max_ms; (void)tuning;
        return std::unexpected("Hysteria2 outbound is not available in this build");
#endif
    }

    auto Server::add_snell(config::SnellOutbound const& cfg) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_SNELL
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, cfg.bootstrap_index, [&] {
            return make_snell_factory(cfg);
        });
#else
        (void)cfg;
        return std::unexpected("Snell outbound is not available in this build");
#endif
    }

    auto Server::prepare_snell_inbound(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing authentication");
#ifdef NEXUS_ENABLE_SNELL
        if (snell_inbound) return std::unexpected("Snell inbound is already configured");
        auto prepared = make_snell_inbound_factory(cfg, std::move(registry));
        if (!prepared) return std::unexpected(prepared.error());
        snell_inbound = std::move(*prepared);
        return {};
#else
        (void)cfg; (void)registry;
        return std::unexpected("Snell inbound is not available in this build");
#endif
    }

    auto Server::add_shadowtls(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options,
        TlsFingerprint fingerprint, bool strict_tls13, std::span<std::array<std::uint8_t, 32> const> pins)
        -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_SHADOWTLS
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, bootstrap, [&] {
            return make_shadowtls_factory(host, port, password_file, server_name, ca_file, exchange, bootstrap,
                timeout_ms, options, fingerprint, strict_tls13, pins);
        });
#else
        (void)host; (void)port; (void)password_file; (void)server_name; (void)ca_file; (void)exchange; (void)bootstrap;
        (void)timeout_ms; (void)options; (void)fingerprint; (void)strict_tls13; (void)pins;
        return std::unexpected("ShadowTLS outbound is not available in this build");
#endif
    }

    auto Server::prepare_shadowtls_inbound(std::string_view handshake_host, std::uint16_t handshake_port,
        std::string_view target_host, std::uint16_t target_port, std::span<std::string const> password_files,
        std::span<std::string const> names, bool strict_tls13,
        std::span<std::pair<std::string, config::FallbackTarget> const> handshake_for_server_name,
        std::string_view wildcard_sni) -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing authentication");
#ifdef NEXUS_ENABLE_SHADOWTLS
        auto prepared = make_shadowtls_inbound_factory(handshake_host, handshake_port, target_host, target_port,
            password_files, names, strict_tls13, handshake_for_server_name, wildcard_sni);
        if (!prepared) return std::unexpected(prepared.error());
        shadowtls_inbound = std::move(*prepared);
        return {};
#else
        (void)handshake_host; (void)handshake_port; (void)target_host; (void)target_port;
        (void)password_files; (void)names; (void)strict_tls13; (void)handshake_for_server_name; (void)wildcard_sni;
        return std::unexpected("ShadowTLS inbound is not available in this build");
#endif
    }

    auto Server::add_tuic(std::string_view host, std::uint16_t port, std::string_view uuid_file,
        std::string_view password_file, std::string_view server_name, std::string_view ca_file,
        TlsKeyExchange exchange, TlsFingerprint fingerprint, std::string_view cc, bool udp_over_stream,
        std::uint32_t heartbeat_ms, std::uint32_t handshake_ms, std::uint32_t idle_ms, std::size_t native_bytes,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options,
        QuicEchOptions const& ech, std::span<std::array<std::uint8_t, 32> const> pins, bool zero_rtt_handshake,
        std::optional<net::finalmask::Config> finalmask) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_TUIC
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, bootstrap, [&] {
            return make_tuic_factory(host, port, uuid_file, password_file, server_name, ca_file, exchange, fingerprint,
                cc, udp_over_stream, heartbeat_ms, handshake_ms, idle_ms, native_bytes, bootstrap, timeout_ms, options,
                ech, dns_routing.has_value(), pins, zero_rtt_handshake, std::move(finalmask));
        });
#else
        (void)host; (void)port; (void)uuid_file; (void)password_file; (void)server_name; (void)ca_file;
        (void)exchange; (void)fingerprint; (void)cc; (void)udp_over_stream; (void)heartbeat_ms; (void)handshake_ms;
        (void)idle_ms; (void)native_bytes; (void)bootstrap; (void)timeout_ms; (void)options; (void)ech; (void)pins;
        (void)zero_rtt_handshake; (void)finalmask;
        return std::unexpected("TUIC outbound is not available in this build");
#endif
    }

    auto Server::add_masque(std::string_view host, std::uint16_t port, std::string_view authority,
        std::string_view bearer_file, std::string_view server_name, std::string_view ca_file,
        TlsKeyExchange exchange, TlsFingerprint fingerprint, std::uint32_t handshake_ms, std::uint32_t idle_ms,
        std::size_t native_bytes, std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms,
        TcpSocketOptions options, MasqueIpOptions ip, QuicEchOptions const& ech,
        std::span<std::array<std::uint8_t, 32> const> pins, std::span<std::uint8_t const> remote_public_key_spki)
        -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_MASQUE_OUTBOUND
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, bootstrap, [&] {
            return make_masque_factory(host, port, authority, bearer_file, server_name, ca_file, exchange, fingerprint,
                handshake_ms, idle_ms, native_bytes, bootstrap, timeout_ms, options, std::move(ip), ech,
                dns_routing.has_value(), pins, remote_public_key_spki);
        });
#else
        (void)host; (void)port; (void)authority; (void)bearer_file; (void)server_name; (void)ca_file;
        (void)exchange; (void)fingerprint; (void)handshake_ms; (void)idle_ms; (void)native_bytes; (void)bootstrap;
        (void)timeout_ms; (void)options; (void)ip; (void)ech; (void)pins; (void)remote_public_key_spki;
        return std::unexpected("MASQUE outbound is not available in this build");
#endif
    }

    auto Server::add_wireguard(config::WireGuardEndpoint const& cfg) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_WIREGUARD
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, cfg.bootstrap_index, [&] {
            return make_wireguard_factory(cfg);
        });
#else
        (void)cfg;
        return std::unexpected("WireGuard outbound is not available in this build");
#endif
    }

    auto Server::add_ssh(std::string_view host, std::uint16_t port, std::string_view user,
        std::optional<std::string_view> password_file, std::optional<std::string_view> private_key_file,
        std::span<std::array<std::uint8_t, 32> const> host_key_sha256, std::string_view cipher,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, std::uint32_t keepalive_ms,
        std::size_t max_sessions, TcpSocketOptions options, bool fast_open,
        std::optional<std::string_view> passphrase_file, std::string_view client_version) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_SSH
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, bootstrap, [&] {
            return make_ssh_factory(host, port, user, password_file, private_key_file, host_key_sha256, cipher,
                bootstrap, timeout_ms, keepalive_ms, max_sessions, options, fast_open, passphrase_file, client_version);
        });
#else
        (void)host; (void)port; (void)user; (void)password_file; (void)private_key_file; (void)host_key_sha256;
        (void)cipher; (void)bootstrap; (void)timeout_ms; (void)keepalive_ms; (void)max_sessions; (void)options;
        (void)fast_open; (void)passphrase_file; (void)client_version;
        return std::unexpected("SSH outbound is not available in this build");
#endif
    }

    auto Server::add_naive(config::NaiveOutbound const& cfg) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_NAIVE
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, cfg.bootstrap_index, [&] {
            return make_naive_factory(cfg, dns_routing.has_value());
        });
#else
        (void)cfg;
        return std::unexpected("NaiveProxy outbound is not available in this build");
#endif
    }

    auto Server::prepare_naive_inbound(config::NaiveInbound const& cfg) -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing inbound");
#ifdef NEXUS_ENABLE_NAIVE
        bool want_tcp = (cfg.protocol == config::NaiveProtocol::h2 || cfg.protocol == config::NaiveProtocol::both);
        bool want_h3 = (cfg.protocol == config::NaiveProtocol::h3 || cfg.protocol == config::NaiveProtocol::both);
        if (want_tcp) {
            auto prepared = make_naive_h2_inbound_factory(cfg, inbound_tls_runtime);
            if (!prepared) return std::unexpected(prepared.error());
            naive_inbound = std::move(*prepared);
        } else {
            naive_inbound = {};
        }
        if (want_h3) {
            if (auto prepared = prepare_modern_h3_naive(cfg); !prepared) {
                naive_inbound = {};
                return prepared;
            }
        } else {
            modern_h3_inbound.reset();
        }
        naive_tcp_enabled = want_tcp;
        naive_h3_enabled = want_h3;
        return {};
#else
        (void)cfg;
        return std::unexpected("NaiveProxy inbound is not available in this build");
#endif
    }

    auto Server::prepare_http_modern_inbound(config::HttpInbound const& cfg) -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing inbound");
#ifdef NEXUS_ENABLE_NAIVE
        if (!cfg.has_tls) {
            http_modern_inbound = {};
            http_modern_tcp_enabled = false;
            http_modern_h3_enabled = false;
            return {};
        }
        bool want_tcp = cfg.http2 || !cfg.http3;
        bool want_h3 = cfg.http3;
        if (want_tcp) {
            auto prepared = make_http_modern_inbound_factory(cfg, credentials, inbound_tls_runtime);
            if (!prepared) return std::unexpected(prepared.error());
            http_modern_inbound = std::move(*prepared);
        } else {
            http_modern_inbound = {};
        }
        if (want_h3) {
            if (auto prepared = prepare_modern_h3_http(cfg, credentials); !prepared) {
                http_modern_inbound = {};
                return prepared;
            }
        } else {
            modern_h3_inbound.reset();
        }
        http_modern_tcp_enabled = want_tcp;
        http_modern_h3_enabled = want_h3;
        return {};
#else
        (void)cfg;
        return std::unexpected("TLS HTTP/2/3 inbound is not available in this build");
#endif
    }

    auto Server::add_openvpn(config::OpenVpnClientEndpoint const& cfg) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_OPENVPN
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, cfg.bootstrap_index, [&] {
            return make_openvpn_factory(cfg);
        });
#else
        (void)cfg;
        return std::unexpected("OpenVPN outbound is not available in this build");
#endif
    }

    auto Server::add_openconnect(config::OpenConnectEndpoint const& cfg) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_OPENCONNECT
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, cfg.bootstrap_index, [&] {
            return make_openconnect_factory(cfg);
        });
#else
        (void)cfg;
        return std::unexpected("OpenConnect outbound is not available in this build");
#endif
    }

    auto Server::add_tor(config::TorServiceConfig const& cfg, std::uint32_t timeout_ms)
        -> std::expected<std::size_t, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing the outbound");
        if (shared_outbounds) {
            if (shared_outbounds->tor_outbound_index_ && shared_outbounds->tor_config_ && *shared_outbounds->tor_config_ == cfg)
                return *shared_outbounds->tor_outbound_index_;
            return std::unexpected("cannot modify shared outbounds; pass tor_service to build_shared_outbounds");
        }
        if (borrowed_outbounds) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_TOR
        auto index = register_outbound(outbounds, dns_routing, max_bootstrap_index, std::nullopt, [&] {
            return make_tor_factory(cfg, timeout_ms);
        });
        if (!index) return index;
        tor_outbound_index = *index;
        tor_config = cfg;
        return index;
#else
        (void)cfg; (void)timeout_ms;
        return std::unexpected("Tor outbound requires the tor build feature");
#endif
    }
}
