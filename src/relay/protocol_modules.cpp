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
}
