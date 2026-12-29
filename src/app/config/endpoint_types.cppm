// Top-level L3 endpoints and certificate-provider configuration types.
export module config.endpoint_types;
import std;
import platform.socket_options;
import config.extra_types;

export namespace config {
    enum class EndpointKind : std::uint8_t {
        wireguard,
        tailscale,
        openvpn_client,
        openvpn_server,
        openconnect,
        masque_client,
        masque_server,
        plugin,
    };

    [[nodiscard]] constexpr auto endpoint_kind_name(EndpointKind k) noexcept -> std::string_view {
        switch (k) {
        case EndpointKind::plugin: return "plugin";
        case EndpointKind::wireguard: return "wireguard";
        case EndpointKind::tailscale: return "tailscale";
        case EndpointKind::openvpn_client: return "openvpn-client";
        case EndpointKind::openvpn_server: return "openvpn-server";
        case EndpointKind::openconnect: return "openconnect";
        case EndpointKind::masque_client: return "masque-client";
        case EndpointKind::masque_server: return "masque-server";
        }
        return "wireguard";
    }

    [[nodiscard]] constexpr auto parse_endpoint_kind(std::string_view s) noexcept -> std::optional<EndpointKind> {
        if (s == "plugin") return EndpointKind::plugin;
        if (s == "wireguard") return EndpointKind::wireguard;
        if (s == "tailscale") return EndpointKind::tailscale;
        if (s == "openvpn-client") return EndpointKind::openvpn_client;
        if (s == "openvpn-server") return EndpointKind::openvpn_server;
        if (s == "openconnect") return EndpointKind::openconnect;
        if (s == "masque-client") return EndpointKind::masque_client;
        if (s == "masque-server") return EndpointKind::masque_server;
        return {};
    }

    [[nodiscard]] constexpr auto is_routable_endpoint(EndpointKind k) noexcept -> bool {
        return k == EndpointKind::plugin || k == EndpointKind::wireguard || k == EndpointKind::tailscale ||
               k == EndpointKind::openvpn_client || k == EndpointKind::openconnect ||
               k == EndpointKind::masque_client;
    }

    struct EndpointL3Options {
        bool system = false;
        std::string interface_name;
        std::uint16_t mtu = 1420;
        bool on_demand = false;
        std::uint32_t idle_timeout_s = 120;
        std::string tag;
        auto operator==(EndpointL3Options const&) const -> bool = default;
    };

    struct WireGuardPeer {
        std::string host;
        std::uint16_t port = 51820;
        std::string peer_public_key_file;
        std::optional<std::string> preshared_key_file;
        std::vector<std::string> allowed_ips;
        std::array<std::uint8_t, 3> reserved{};
        bool warp = false;
        std::uint16_t keepalive_s = 0;
        std::optional<std::uint16_t> mtu;
        std::string tag;
        auto operator==(WireGuardPeer const&) const -> bool = default;
    };

    struct WireGuardEndpoint {
        EndpointL3Options l3{.mtu = 1420};
        std::string host;
        std::uint16_t port = 51820;
        std::string private_key_file, peer_public_key_file;
        std::optional<std::string> preshared_key_file;
        std::array<std::uint8_t, 4> local_v4{10, 0, 0, 2};
        bool has_v4 = true;
        std::array<std::uint8_t, 16> local_v6{};
        bool has_v6 = false;
        std::vector<std::string> addresses;
        std::array<std::uint8_t, 3> reserved{};
        bool warp = false;
        std::uint16_t keepalive_s = 0;
        std::uint32_t connect_timeout_ms = 10000;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        std::vector<WireGuardPeer> peers;
        std::vector<std::string> route_excludes;
        auto select_primary() -> void {
            auto const& peer = peers.front();
            host = peer.host;
            port = peer.port;
            peer_public_key_file = peer.peer_public_key_file;
            preshared_key_file = peer.preshared_key_file;
            reserved = peer.reserved;
            warp = peer.warp;
            keepalive_s = peer.keepalive_s;
        }
        auto operator==(WireGuardEndpoint const&) const -> bool = default;
    };

    struct TailscaleDerp {
        std::uint16_t region = 0;
        std::string host;
        std::uint16_t port = 443;
        std::string authority, server_name, ca_file, public_key;
        auto operator==(TailscaleDerp const&) const -> bool = default;
    };

    [[nodiscard]] constexpr auto valid_exit_node(std::string_view name) noexcept -> bool {
        return name.size() <= 253 && name.find_first_not_of('.') != name.npos &&
            std::ranges::none_of(name, [](unsigned char c) { return c <= 0x20 || c == 0x7f; });
    }

    struct TailscaleEndpoint {
        EndpointL3Options l3{.mtu = 1280};
        std::string control_url = "https://controlplane.tailscale.com";
        std::optional<std::string> control_address;
        std::uint16_t control_port = 443;
        std::string control_server_name;
        std::optional<std::string> control_key;
        std::optional<std::string> ca_file;
        std::optional<TailscaleDerp> derp;
        std::vector<TailscaleDerp> derp_candidates;
        std::string listen_host = "0.0.0.0";
        std::uint16_t listen_port = 0;
        std::string auth_key_file, state_dir, hostname;
        bool ephemeral = false, accept_routes = false, discover_paths = false;
        std::vector<std::string> advertise_routes;
        std::string exit_node;
        bool exit_node_allow_lan_access = true;
        std::optional<std::string> stun_server;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        // Only the parent owns an identity. Views carry the selected exit and parent tag.
        std::vector<std::string> exit_nodes;
        std::string exit_parent;
        auto operator==(TailscaleEndpoint const&) const -> bool = default;
    };

    enum class OpenVpnTransport : std::uint8_t { udp, tcp };
    enum class OpenVpnCipher : std::uint8_t { aes_256_gcm, aes_128_gcm, chacha20_poly1305 };
    enum class OpenVpnTlsAuthMode : std::uint8_t { none, tls_auth, tls_crypt, tls_crypt_v2 };
    enum class OpenVpnPullFilterAction : std::uint8_t { accept, ignore, reject };
    enum class ClientCertVerify : std::uint8_t { require, optional, none };

    struct OpenVpnRemote {
        std::string host;
        std::uint16_t port = 1194;
        std::optional<OpenVpnTransport> transport;
        auto operator==(OpenVpnRemote const&) const -> bool = default;
    };

    struct OpenVpnPullFilter {
        OpenVpnPullFilterAction action = OpenVpnPullFilterAction::accept;
        std::string prefix;
        auto operator==(OpenVpnPullFilter const&) const -> bool = default;
    };

    struct OpenVpnClientEndpoint {
        EndpointL3Options l3{.mtu = 1400};
        OpenVpnTransport transport = OpenVpnTransport::udp;
        OpenVpnCipher cipher = OpenVpnCipher::aes_256_gcm;
        std::vector<OpenVpnCipher> data_ciphers;
        std::string host;
        std::uint16_t port = 1194;
        std::vector<OpenVpnRemote> servers;
        bool remote_random = false;
        std::string server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> certificate_sha256;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        std::optional<std::string> client_cert_file, client_key_file;
        std::optional<std::string> static_key_file;
        OpenVpnTlsAuthMode tls_auth_mode = OpenVpnTlsAuthMode::none;
        std::int8_t key_direction = -1;
        bool tls_auth_sha1 = false;
        std::string username;
        std::optional<std::string> password_file;
        std::uint32_t reneg_sec = 3600;
        std::uint64_t reneg_bytes = 0, reneg_pkts = 0;
        std::uint16_t mss_fix = 0;
        std::vector<OpenVpnPullFilter> pull_filters;
        bool route_no_pull = false;
        std::uint8_t explicit_exit_notify = 0;
        bool has_v4 = true;
        std::array<std::uint8_t, 4> local_v4{10, 8, 0, 2};
        std::uint8_t local_v4_prefix = 32;
        bool has_v6 = false;
        std::array<std::uint8_t, 16> local_v6{};
        std::uint8_t local_v6_prefix = 64;
        std::uint16_t keepalive_s = 10;
        std::uint32_t keepalive_timeout_s = 60;
        std::uint32_t connect_timeout_ms = 10000;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        OutboundTlsFragment tls_fragment{};
        std::vector<std::string> alpn;
        auto operator==(OpenVpnClientEndpoint const&) const -> bool = default;
    };

    struct OpenVpnServerPush {
        std::vector<std::string> routes, dns, search_domains;
        bool redirect_gateway = false;
        std::uint16_t ping_s = 10;
        std::uint32_t ping_restart_s = 60;
        auto operator==(OpenVpnServerPush const&) const -> bool = default;
    };

    struct OpenVpnServerEndpoint {
        EndpointL3Options l3{.mtu = 1400};
        std::string listen_host;
        std::array<std::uint8_t, 16> listen_address{};
        bool listen_ipv6 = false;
        std::uint16_t listen_port = 1194;
        OpenVpnTransport transport = OpenVpnTransport::udp;
        std::uint32_t max_clients = 256;
        std::vector<std::string> addresses;
        std::vector<std::pair<std::string, std::string>> users;
        std::string certificate_file, private_key_file, certificate_provider, client_ca_file;
        ClientCertVerify verify_client_certificate = ClientCertVerify::require;
        std::optional<std::string> static_key_file;
        OpenVpnTlsAuthMode tls_auth_mode = OpenVpnTlsAuthMode::none;
        std::int8_t key_direction = -1;
        bool tls_auth_sha1 = false;
        std::vector<OpenVpnCipher> data_ciphers;
        OpenVpnServerPush push{};
        std::uint32_t reneg_sec = 3600;
        std::uint16_t mss_fix = 0;
        auto operator==(OpenVpnServerEndpoint const&) const -> bool = default;
    };

    enum class OpenConnectTokenMode : std::uint8_t { none, totp, hotp };

    struct OpenConnectEndpoint {
        EndpointL3Options l3{.mtu = 1400};
        std::string host;
        std::uint16_t port = 443;
        std::string server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> certificate_sha256;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        std::optional<std::string> client_cert_file, client_key_file;
        std::string username, group, user_agent{"AnyConnect Linux_64 5.0"};
        std::optional<std::string> password_file, cookie_file;
        OpenConnectTokenMode token_mode = OpenConnectTokenMode::none;
        std::optional<std::string> token_secret_file;
        bool dtls = true, dtls_fallback = true;
        bool has_v4 = true;
        std::array<std::uint8_t, 4> local_v4{10, 99, 0, 2};
        std::uint8_t local_v4_prefix = 32;
        bool has_v6 = false;
        std::array<std::uint8_t, 16> local_v6{};
        std::uint8_t local_v6_prefix = 128;
        std::uint16_t dpd_s = 30, keepalive_s = 20;
        std::uint32_t connect_timeout_ms = 10000;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        OutboundTlsFragment tls_fragment{};
        std::vector<std::string> alpn;
        auto operator==(OpenConnectEndpoint const&) const -> bool = default;
    };

    struct MasqueClientEndpoint {
        EndpointL3Options l3{.mtu = 1280};
        std::string host;
        std::uint16_t port = 443;
        std::string authority, server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> certificate_sha256;
        std::vector<std::uint8_t> remote_public_key_spki;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        std::uint8_t version = 3;
        bool disable_version_fallback = false;
        std::string path = "/.well-known/masque/ip/*/*/", protocol = "connect-ip";
        std::vector<std::pair<std::string, std::string>> headers;
        std::string bearer_file, basic_username, basic_password_file;
        std::optional<std::array<std::uint8_t, 4>> local_v4;
        std::optional<std::array<std::uint8_t, 16>> local_v6;
        std::vector<std::string> local_addresses, advertise_routes;
        std::uint32_t handshake_timeout_ms = 10000, idle_timeout_ms = 300000, connect_timeout_ms = 10000;
        std::size_t native_bytes = 8 * 1024 * 1024;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        QuicEchOptions ech;
        auto operator==(MasqueClientEndpoint const&) const -> bool = default;
    };

    struct MasqueServerEndpoint {
        EndpointL3Options l3{.mtu = 1280};
        std::string listen_host;
        std::array<std::uint8_t, 16> listen_address{};
        bool listen_ipv6 = false;
        std::uint16_t listen_port = 443;
        std::string certificate_file, private_key_file, certificate_provider, ech_key_file;
        bool cert_hot_reload = false;
        std::vector<std::uint8_t> versions{3};
        std::string path = "/.well-known/masque/ip/*/*/", authority;
        std::string bearer_file, basic_username, basic_password_file;
        std::vector<std::string> addresses, client_addresses, advertise_routes, allow_ips;
        std::size_t native_bytes = 8 * 1024 * 1024;
        auto operator==(MasqueServerEndpoint const&) const -> bool = default;
    };

    struct PluginEndpoint {
        EndpointL3Options l3;
        PluginSpec spec;
        std::string exit_parent, exit_node;
        auto operator==(PluginEndpoint const&) const -> bool = default;
    };

    using EndpointVariant = std::variant<
        WireGuardEndpoint,
        TailscaleEndpoint,
        OpenVpnClientEndpoint,
        OpenVpnServerEndpoint,
        OpenConnectEndpoint,
        MasqueClientEndpoint,
        MasqueServerEndpoint,
        PluginEndpoint>;

    struct NamedEndpoint {
        std::string name;
        EndpointKind kind = EndpointKind::wireguard;
        EndpointVariant config;

        [[nodiscard]] auto is_exit_view() const noexcept -> bool {
            if (auto p = std::get_if<PluginEndpoint>(&config)) return !p->exit_parent.empty();
            auto const* ts = std::get_if<TailscaleEndpoint>(&config);
            return ts && !ts->exit_parent.empty();
        }
        [[nodiscard]] auto is_routable() const noexcept -> bool {
            return is_routable_endpoint(kind) && !(kind == EndpointKind::tailscale && is_system());
        }
        [[nodiscard]] auto l3() const noexcept -> EndpointL3Options const& {
            return std::visit([](auto const& c) noexcept -> EndpointL3Options const& { return c.l3; }, config);
        }
        [[nodiscard]] auto is_system() const noexcept -> bool { return l3().system; }
        [[nodiscard]] auto bootstrap_index() const noexcept -> std::optional<std::size_t> {
            return std::visit([](auto const& c) noexcept -> std::optional<std::size_t> {
                if constexpr (requires { c.bootstrap_index; }) return c.bootstrap_index;
                else return std::nullopt;
            }, config);
        }
        [[nodiscard]] auto detour_index() const noexcept -> std::optional<std::size_t> {
            return std::visit([](auto const& c) noexcept -> std::optional<std::size_t> {
                if constexpr (requires { c.detour_index; }) return c.detour_index;
                else return std::nullopt;
            }, config);
        }
    };

    enum class CertificateProviderKind : std::uint8_t { tailscale };

    struct CertificateProviderConfig {
        std::string name;
        CertificateProviderKind kind = CertificateProviderKind::tailscale;
        std::string endpoint_tag;
        auto operator==(CertificateProviderConfig const&) const -> bool = default;
    };
}
