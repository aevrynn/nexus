// Distribution-only native adapters use the exact same module graph as their
// host. No C++ objects cross the public third-party protocol ABI.
module relay;
import std;
import config;
import relay.module_loader;
import :raw_l3_host;

namespace relay {

    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry> {
        static auto const fn = module_entry<decltype(create_snell_replay_registry)>("snell", "nx_snell_registry");
        return fn ? (*fn)() : nullptr;
    }
    auto make_snell_factory(config::SnellOutbound const& cfg) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_snell_factory)>("snell", "nx_snell");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg);
    }
    auto make_snell_inbound_factory(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_snell_inbound_factory)>("snell", "nx_snell_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg, std::move(registry));
    }
    auto make_ssh_factory(std::string_view host, std::uint16_t port, std::string_view user,
        std::optional<std::string_view> password_file, std::optional<std::string_view> private_key_file,
        std::span<std::array<std::uint8_t, 32> const> host_key_sha256, std::string_view cipher,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, std::uint32_t keepalive_ms,
        std::size_t max_sessions, TcpSocketOptions options, bool fast_open,
        std::optional<std::string_view> passphrase_file, std::string_view client_version) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_ssh_factory)>("ssh", "nx_ssh");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, user, password_file, private_key_file, host_key_sha256, cipher, bootstrap, timeout_ms, keepalive_ms, max_sessions, options, fast_open, passphrase_file, client_version);
    }
    auto make_shadowtls_factory(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options,
        TlsFingerprint fingerprint, bool strict_tls13, std::span<std::array<std::uint8_t,32> const> pins) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_shadowtls_factory)>("shadowtls", "nx_shadowtls");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, password_file, server_name, ca_file, exchange, bootstrap, timeout_ms, options, fingerprint, strict_tls13, pins);
    }
    auto make_shadowtls_inbound_factory(std::string_view handshake_host, std::uint16_t handshake_port,
        std::string_view target_host, std::uint16_t target_port,
        std::span<std::string const> password_files, std::span<std::string const> names,
        bool strict_tls13,
        std::span<std::pair<std::string, config::FallbackTarget> const> handshake_for_server_name,
        std::string_view wildcard_sni) -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_shadowtls_inbound_factory)>("shadowtls", "nx_shadowtls_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(handshake_host, handshake_port, target_host, target_port, password_files, names, strict_tls13, handshake_for_server_name, wildcard_sni);
    }
    auto make_openvpn_factory(config::OpenVpnClientEndpoint const& cfg) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_openvpn_factory)>("openvpn", "nx_openvpn");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg);
    }
    auto make_openconnect_factory(config::OpenConnectEndpoint const& cfg) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_openconnect_factory)>("openconnect", "nx_openconnect");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg);
    }
    namespace endpoints {
        auto make_openvpn_raw_l3(config::OpenVpnClientEndpoint const& cfg, std::uint64_t generation,
                                     RawL3Callbacks callbacks) -> std::expected<RawL3Session, std::string> {
            static auto const fn = module_entry<decltype(make_openvpn_raw_l3)>("openvpn", "nx_openvpn_raw");
            if (!fn) return std::unexpected(fn.error());
            return (*fn)(cfg, generation, std::move(callbacks));
        }
        auto make_openconnect_raw_l3(config::OpenConnectEndpoint const& cfg, std::uint64_t generation,
                                     RawL3Callbacks callbacks) -> std::expected<RawL3Session, std::string> {
            static auto const fn = module_entry<decltype(make_openconnect_raw_l3)>("openconnect", "nx_openconnect_raw");
            if (!fn) return std::unexpected(fn.error());
            return (*fn)(cfg, generation, std::move(callbacks));
        }
    }

#ifdef NEXUS_ENABLE_ANYTLS
    auto make_anytls_factory(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout, TcpSocketOptions options,
        AnyTlsOptions pool_options, bool fast_open, TlsFingerprint fingerprint,
        std::optional<std::uint16_t> record_size_limit, std::span<std::array<std::uint8_t, 32> const> pins,
        std::optional<HttpUpgradeTransport> transport, std::optional<GrpcTransport> grpc,
        QuicEchOptions const& ech, bool dns_available, config::OutboundTlsFragment const& tls_fragment,
        std::span<std::string const> alpn, std::optional<net::finalmask::Config> finalmask)
        -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_anytls_factory)>("anytls", "nx_anytls");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, password_file, server_name, ca_file, exchange, bootstrap, timeout,
                     std::move(options), std::move(pool_options), fast_open, fingerprint, record_size_limit,
                     pins, std::move(transport), std::move(grpc), ech, dns_available, tls_fragment, alpn, std::move(finalmask));
    }
#ifdef MCPP_FEATURE_ANYTLS
    auto make_anytls_inbound_factory(std::string_view certificate, std::string_view key,
        std::span<std::string const> passwords, std::span<std::string const> names,
        std::optional<HttpUpgradeTransport> transport, std::optional<GrpcTransport> grpc,
        InboundTlsRuntime const& tls_rt) -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_anytls_inbound_factory)>("anytls", "nx_anytls_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(certificate, key, passwords, names, std::move(transport), std::move(grpc), tls_rt);
    }
#endif
#endif
#ifdef NEXUS_ENABLE_NAIVE
    auto make_naive_factory(config::NaiveOutbound const& cfg, bool dns_available)
        -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_naive_factory)>("naive", "nx_naive");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg, dns_available);
    }
#ifdef MCPP_FEATURE_NAIVE
    auto make_naive_h2_inbound_factory(config::NaiveInbound const& cfg, InboundTlsRuntime const& tls_rt)
        -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_naive_h2_inbound_factory)>("naive", "nx_naive_h2_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg, tls_rt);
    }
#endif
#endif
#ifdef NEXUS_ENABLE_MASQUE_OUTBOUND
    auto make_masque_factory(std::string_view host, std::uint16_t port, std::string_view authority,
        std::string_view bearer_file, std::string_view server_name, std::string_view ca_file,
        TlsKeyExchange exchange, TlsFingerprint fingerprint, std::uint32_t handshake_ms,
        std::uint32_t idle_ms, std::size_t native_bytes, std::optional<std::size_t> bootstrap,
        std::uint32_t timeout_ms, TcpSocketOptions options, MasqueIpOptions ip,
        QuicEchOptions const& ech, bool dns_available, std::span<std::array<std::uint8_t, 32> const> pins,
        std::span<std::uint8_t const> remote_public_key_spki) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_masque_factory)>("masque", "nx_masque");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, authority, bearer_file, server_name, ca_file, exchange, fingerprint,
                     handshake_ms, idle_ms, native_bytes, bootstrap, timeout_ms, std::move(options), std::move(ip),
                     ech, dns_available, pins, remote_public_key_spki);
    }
#endif

#ifdef NEXUS_ENABLE_TROJAN
    auto make_trojan_factory(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options, bool fast_open,
        TlsFingerprint fingerprint, std::optional<std::uint16_t> record_size_limit,
        std::span<std::array<std::uint8_t, 32> const> pins, std::optional<HttpUpgradeTransport> transport,
        std::optional<GrpcTransport> grpc, QuicEchOptions const& ech, bool dns_available,
        config::OutboundTlsFragment const& tls_fragment, std::span<std::string const> alpn,
        std::optional<net::finalmask::Config> finalmask) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_trojan_factory)>("trojan", "nx_trojan");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, password_file, server_name, ca_file, exchange, bootstrap, timeout_ms,
                     std::move(options), fast_open, fingerprint, record_size_limit, pins, std::move(transport),
                     std::move(grpc), ech, dns_available, tls_fragment, alpn, std::move(finalmask));
    }
#ifdef MCPP_FEATURE_TROJAN
    auto make_trojan_inbound_factory(std::string_view certificate, std::string_view key,
        std::span<std::string const> passwords, std::span<std::string const> names,
        std::optional<HttpUpgradeTransport> transport, std::optional<GrpcTransport> grpc,
        std::optional<config::InboundMultiplexConfig> multiplex, std::optional<config::FallbackTarget> fallback,
        std::span<std::pair<std::string, config::FallbackTarget> const> fallback_for_alpn, InboundTlsRuntime const& tls_rt)
        -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_trojan_inbound_factory)>("trojan", "nx_trojan_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(certificate, key, passwords, names, std::move(transport), std::move(grpc),
                     std::move(multiplex), std::move(fallback), fallback_for_alpn, tls_rt);
    }
#endif
#endif
#ifdef NEXUS_ENABLE_TUIC
    auto make_tuic_factory(std::string_view host, std::uint16_t port, std::string_view uuid_file,
        std::string_view password_file, std::string_view server_name, std::string_view ca_file,
        TlsKeyExchange exchange, TlsFingerprint fingerprint, std::string_view cc, bool udp_over_stream,
        std::uint32_t heartbeat_ms, std::uint32_t handshake_ms, std::uint32_t idle_ms, std::size_t native_bytes,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options,
        QuicEchOptions const& ech, bool dns_available, std::span<std::array<std::uint8_t, 32> const> pins,
        bool zero_rtt_handshake, std::optional<net::finalmask::Config> finalmask)
        -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_tuic_factory)>("tuic", "nx_tuic");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, uuid_file, password_file, server_name, ca_file, exchange, fingerprint,
                     cc, udp_over_stream, heartbeat_ms, handshake_ms, idle_ms, native_bytes, bootstrap, timeout_ms,
                     std::move(options), ech, dns_available, pins, zero_rtt_handshake, std::move(finalmask));
    }
#endif
#ifdef NEXUS_ENABLE_HY2_CLIENT
    auto make_hysteria2_factory(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options,
        std::uint32_t handshake_ms, std::uint32_t idle_ms, std::size_t native_bytes, bool udp,
        std::optional<std::string_view> salamander_file, std::optional<std::size_t> max_udp_payload_size,
        bool disable_path_mtu_discovery, std::uint64_t send_bps, std::uint64_t receive_bps, bool disable_compensation,
        TlsFingerprint fingerprint, bool lazy_tcp_response, QuicEchOptions const& ech, bool dns_available,
        quic::ReceiveWindows windows, std::span<std::array<std::uint8_t, 32> const> pins,
        std::span<config::PortRange const> port_ranges, std::uint32_t hop_interval_ms,
        std::uint32_t hop_interval_max_ms, Hysteria2DialTuning tuning) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_hysteria2_factory)>("hysteria2", "nx_hysteria2");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, password_file, server_name, ca_file, exchange, bootstrap, timeout_ms, std::move(options),
                     handshake_ms, idle_ms, native_bytes, udp, salamander_file, max_udp_payload_size,
                     disable_path_mtu_discovery, send_bps, receive_bps, disable_compensation, fingerprint, lazy_tcp_response,
                     ech, dns_available, windows, pins, port_ranges, hop_interval_ms, hop_interval_max_ms, tuning);
    }
#endif
}
