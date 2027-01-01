// Top-level L3 endpoints and certificate-provider configuration types.
export module config.endpoint_types;
import std;
import platform.socket_options;
import config.extra_types;

export namespace config {
    enum class EndpointKind : std::uint8_t {
        wireguard,
        mesh,
        openvpn_client,
        ip_listener,
        openconnect,
        masque_client,
        masque_server,
        plugin,
    };

    [[nodiscard]] constexpr auto endpoint_kind_name(EndpointKind k) noexcept -> std::string_view {
        switch (k) {
        case EndpointKind::plugin: return "plugin";
        case EndpointKind::wireguard: return "wireguard";
        case EndpointKind::mesh: return "tailscale";
        case EndpointKind::openvpn_client: return "openvpn-client";
        case EndpointKind::ip_listener: return "openvpn-server";
        case EndpointKind::openconnect: return "openconnect";
        case EndpointKind::masque_client: return "masque-client";
        case EndpointKind::masque_server: return "masque-server";
        }
        return "wireguard";
    }

    [[nodiscard]] constexpr auto parse_endpoint_kind(std::string_view s) noexcept -> std::optional<EndpointKind> {
        if (s == "plugin") return EndpointKind::plugin;
        if (s == "wireguard") return EndpointKind::wireguard;
        if (s == "tailscale") return EndpointKind::mesh;
        if (s == "openvpn-client") return EndpointKind::openvpn_client;
        if (s == "openvpn-server") return EndpointKind::ip_listener;
        if (s == "openconnect") return EndpointKind::openconnect;
        if (s == "masque-client") return EndpointKind::masque_client;
        if (s == "masque-server") return EndpointKind::masque_server;
        return {};
    }

    [[nodiscard]] constexpr auto is_routable_endpoint(EndpointKind k) noexcept -> bool {
        return k == EndpointKind::plugin || k == EndpointKind::wireguard || k == EndpointKind::mesh ||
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

    // Routing references and the control display consume only these
    // descriptors. Peer keys, ACLs and policy remain in application.structured_options.
    struct WireGuardPeer {
        std::string host, tag;
        std::uint16_t port = 51820;
        auto operator==(WireGuardPeer const&) const -> bool = default;
    };

    struct WireGuardEndpoint {
        EndpointL3Options l3{.mtu = 1420};
        PluginSpec application{.library = "builtin:wireguard"};
        std::string host;
        std::uint16_t port = 51820;
        std::vector<std::string> addresses;
        std::uint32_t connect_timeout_ms = 10000;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        std::vector<WireGuardPeer> peers;
        auto operator==(WireGuardEndpoint const&) const -> bool = default;
    };

    [[nodiscard]] constexpr auto valid_exit_node(std::string_view name) noexcept -> bool {
        return name.size() <= 253 && name.find_first_not_of('.') != name.npos &&
            std::ranges::none_of(name, [](unsigned char c) { return c <= 0x20 || c == 0x7f; });
    }

    struct MeshEndpoint {
        EndpointL3Options l3{.mtu = 1280};
        PluginSpec spec;
        std::string control_url;
        std::optional<std::string> ca_file;
        std::vector<std::string> profile_ca_files;
        std::string listen_host = "0.0.0.0";
        std::uint16_t listen_port = 0;
        std::string auth_key_file, state_dir, hostname;
        bool ephemeral = false;
        std::string exit_node;
        bool exit_node_allow_lan_access = true;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        // Only the parent owns an identity. Views carry the selected exit and parent tag.
        std::vector<std::string> exit_nodes;
        std::string exit_parent;
        auto operator==(MeshEndpoint const&) const -> bool = default;
    };

    enum class ClientCertVerify : std::uint8_t { require, optional, none };

    // The first dial target supplies static metadata and the TLS name.
    // The complete ordered list remains in application.structured_options.
    struct TlsIpEndpoint {
        EndpointL3Options l3{.mtu = 1400};
        PluginSpec application;
        std::string host;
        std::uint16_t port;
        std::string server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> certificate_sha256;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        std::optional<std::string> client_cert_file, client_key_file;
        std::uint32_t connect_timeout_ms = 10000;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        OutboundTlsFragment tls_fragment{};
        std::vector<std::string> alpn;
        TlsIpEndpoint(std::string library, std::uint16_t default_port)
            : application{.library = std::move(library)}, port(default_port) {}
        auto operator==(TlsIpEndpoint const&) const -> bool = default;
    };

    struct OpenVpnClientEndpoint : TlsIpEndpoint {
        OpenVpnClientEndpoint() : TlsIpEndpoint("builtin:openvpn", 1194) {}
        auto operator==(OpenVpnClientEndpoint const&) const -> bool = default;
    };

    struct IpListenerEndpoint {
        EndpointL3Options l3{.mtu = 1400};
        PluginSpec application;
        std::string listen_host;
        std::array<std::uint8_t, 16> listen_address{};
        bool listen_ipv6 = false, stream = false;
        std::uint16_t listen_port = 1194;
        std::vector<std::string> addresses;
        std::string certificate_file, private_key_file, client_ca_file;
        ClientCertVerify verify_client_certificate = ClientCertVerify::require;
        auto operator==(IpListenerEndpoint const&) const -> bool = default;
    };

    struct OpenConnectEndpoint : TlsIpEndpoint {
        OpenConnectEndpoint() : TlsIpEndpoint("builtin:openconnect", 443) {}
        auto operator==(OpenConnectEndpoint const&) const -> bool = default;
    };

    // The host configures the outer transport. Application headers, wire
    // policy and authentication stay in the selected module's option tree.
    struct Http3TunnelPlan {
        std::string host;
        std::uint16_t port = 0;
        std::string server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> certificate_sha256;
        std::vector<std::uint8_t> remote_public_key_spki;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        std::uint32_t handshake_timeout_ms = 10000, idle_timeout_ms = 300000, connect_timeout_ms = 10000;
        std::size_t native_bytes = 8 * 1024 * 1024;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        QuicEchOptions ech;
        PluginSpec application;
        auto operator==(Http3TunnelPlan const&) const -> bool = default;
    };

    struct Http3ClientEndpoint : Http3TunnelPlan {
        EndpointL3Options l3{.mtu = 1280};
        std::vector<std::string> local_addresses, advertise_routes;
        auto operator==(Http3ClientEndpoint const&) const -> bool = default;
    };

    struct Http3ServerEndpoint {
        EndpointL3Options l3{.mtu = 1280};
        std::string listen_host;
        std::array<std::uint8_t, 16> listen_address{};
        bool listen_ipv6 = false;
        std::uint16_t listen_port = 0;
        std::string certificate_file, private_key_file, certificate_provider, ech_key_file;
        bool cert_hot_reload = false;
        std::vector<std::string> addresses;
        std::size_t native_bytes = 8 * 1024 * 1024;
        PluginSpec application;
        auto operator==(Http3ServerEndpoint const&) const -> bool = default;
    };

    struct PluginEndpoint {
        EndpointL3Options l3;
        PluginSpec spec;
        std::string exit_parent, exit_node;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        platform::TcpSocketOptions tcp_options;
        std::uint32_t connect_timeout_ms = 10000;
        std::optional<std::string> client_cert_file, client_key_file;
        bool explicit_mtu = false;
        bool explicit_dial = false;
        bool dns_lease = false;
        auto operator==(PluginEndpoint const&) const -> bool = default;
    };

    using EndpointVariant = std::variant<
        WireGuardEndpoint,
        MeshEndpoint,
        OpenVpnClientEndpoint,
        IpListenerEndpoint,
        OpenConnectEndpoint,
        Http3ClientEndpoint,
        Http3ServerEndpoint,
        PluginEndpoint>;

    struct NamedEndpoint {
        std::string name;
        EndpointKind kind = EndpointKind::wireguard;
        EndpointVariant config;

        [[nodiscard]] auto type_name(this NamedEndpoint const& self) noexcept -> std::string_view {
            if (auto const* mesh = std::get_if<MeshEndpoint>(&self.config);
                mesh && !mesh->spec.library.empty() && mesh->spec.library != "builtin:tailscale") return "plugin";
            if (auto const* listener = std::get_if<IpListenerEndpoint>(&self.config);
                listener && listener->application.library != "builtin:openvpn") return "ip-listener";
            return endpoint_kind_name(self.kind);
        }

        [[nodiscard]] auto is_exit_view() const noexcept -> bool {
            if (auto p = std::get_if<PluginEndpoint>(&config)) return !p->exit_parent.empty();
            auto const* mesh = std::get_if<MeshEndpoint>(&config);
            return mesh && !mesh->exit_parent.empty();
        }
        [[nodiscard]] auto is_routable() const noexcept -> bool {
            return is_routable_endpoint(kind) && !(kind == EndpointKind::mesh && is_system());
        }
        [[nodiscard]] auto is_ip_port() const noexcept -> bool {
            return kind == EndpointKind::plugin || kind == EndpointKind::wireguard ||
                   kind == EndpointKind::openvpn_client || kind == EndpointKind::openconnect;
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
