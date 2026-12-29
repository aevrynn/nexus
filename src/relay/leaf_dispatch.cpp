module relay;
import std;
import config;
import relay.module_loader;

namespace relay {
#ifdef NEXUS_ENABLE_SS2022
    auto make_shadowsocks_factory(std::string_view host, std::uint16_t port, std::span<std::uint8_t const> key,
        std::optional<std::size_t> bootstrap, bool udp_over_tcp, std::uint32_t timeout, TcpSocketOptions options,
        bool fast_open, std::span<std::array<std::uint8_t, 32> const> identities, ShadowsocksCipher cipher,
        bool udp_native) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_shadowsocks_factory)>("shadowsocks", "nx_shadowsocks");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, key, bootstrap, udp_over_tcp, timeout, std::move(options), fast_open, identities,
                     cipher, udp_native);
    }
#ifdef MCPP_FEATURE_SS2022
    auto make_shadowsocks_inbound_factory(std::span<std::uint8_t const> key, std::span<ShadowsocksUserKey const> users,
        ShadowsocksCipher cipher, std::optional<config::InboundMultiplexConfig> multiplex)
        -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_shadowsocks_inbound_factory)>("shadowsocks", "nx_shadowsocks_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(key, users, cipher, std::move(multiplex));
    }
#endif
#endif

#ifdef NEXUS_ENABLE_VLESS
    namespace {
        using Cache = void*(void*) noexcept;
        auto vless_cache() noexcept -> Cache* {
            static auto const fn = module_entry<Cache>("vless", "nx_vless_cache").value_or(nullptr);
            return fn;
        }
    }
    auto begin_vless_load_cache() noexcept -> void* {
        auto fn = vless_cache();
        return fn ? fn(nullptr) : nullptr;
    }
    auto end_vless_load_cache(void* state) noexcept -> void { vless_cache()(state); }

    auto make_vless_factory(std::string_view host, std::uint16_t port, std::string_view uuid_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::optional<Reality> reality, bool vision,
        std::uint32_t timeout, TcpSocketOptions options, std::optional<HttpUpgradeTransport> transport,
        std::optional<GrpcTransport> grpc, bool fast_open, TlsFingerprint fingerprint,
        std::optional<std::uint16_t> record_size, bool packetaddr, bool fixed_udp,
        std::span<std::array<std::uint8_t, 32> const> pins, QuicEchOptions const& ech, bool dns_available,
        config::OutboundTlsFragment const& tls_fragment, std::span<std::string const> alpn,
        std::string_view encryption, std::optional<net::finalmask::Config> finalmask)
        -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_vless_factory)>("vless", "nx_vless");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, uuid_file, server_name, ca_file, exchange, bootstrap, std::move(reality), vision,
                     timeout, std::move(options), std::move(transport), std::move(grpc), fast_open, fingerprint,
                     record_size, packetaddr, fixed_udp, pins, ech, dns_available, tls_fragment, alpn, encryption,
                     std::move(finalmask));
    }
#ifdef MCPP_FEATURE_VLESS
    auto make_vless_inbound_factory(std::string_view certificate, std::string_view key, std::span<std::string const> users,
        bool vision, std::optional<RealityInbound> reality, std::span<std::string const> names,
        std::optional<HttpUpgradeTransport> transport, std::optional<GrpcTransport> grpc,
        std::optional<config::InboundMultiplexConfig> multiplex, InboundTlsRuntime const& tls_rt,
        std::string_view decryption, std::optional<net::finalmask::Config> finalmask, std::span<std::uint8_t const> user_vision)
        -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_vless_inbound_factory)>("vless", "nx_vless_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(certificate, key, users, vision, std::move(reality), names, std::move(transport), std::move(grpc),
                     std::move(multiplex), tls_rt, decryption, std::move(finalmask), user_vision);
    }
#endif
#ifdef NEXUS_ENABLE_XHTTP_VLESS
    auto make_vless_xhttp_factory(std::string_view host, std::uint16_t port, std::string_view uuid_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout, TcpSocketOptions options, xhttp::Profile transport,
        TlsFingerprint fingerprint, std::optional<std::uint16_t> record_size, std::optional<Reality> reality,
        std::span<std::array<std::uint8_t, 32> const> pins, QuicEchOptions const& ech, bool dns_available)
        -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_vless_xhttp_factory)>("vless", "nx_vless_xhttp");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(host, port, uuid_file, server_name, ca_file, exchange, bootstrap, timeout, std::move(options),
                     std::move(transport), fingerprint, record_size, std::move(reality), pins, ech, dns_available);
    }
#ifdef MCPP_FEATURE_XHTTP_VLESS
    auto make_vless_xhttp_inbound_factory(std::string_view certificate, std::string_view key,
        std::span<std::string const> users, std::span<std::string const> names, xhttp::Profile transport,
        std::optional<RealityInbound> reality, InboundTlsRuntime const& tls_rt) -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_vless_xhttp_inbound_factory)>("vless", "nx_vless_xhttp_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(certificate, key, users, names, std::move(transport), std::move(reality), tls_rt);
    }
    auto make_vless_h3(Server& server, std::string_view certificate, std::string_view key,
        std::span<std::string const> users, std::span<std::string const> names, xhttp::Profile transport,
        InboundTlsRuntime const& tls_rt) -> std::expected<std::shared_ptr<Xhttp3Inbound>, std::string> {
        static auto const fn = module_entry<decltype(make_vless_h3)>("vless", "nx_vless_h3");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(server, certificate, key, users, names, std::move(transport), tls_rt);
    }
#endif
#endif
#endif
}
