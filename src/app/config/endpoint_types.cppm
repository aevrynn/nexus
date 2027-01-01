// Top-level L3 endpoints and certificate-provider configuration types.
export module config.endpoint_types;
import std;
import platform.socket_options;
import config.extra_types;
import config.dns_extra_types;

export namespace config {
    // Transport roles. Native KDL names select the application at parse time.
    enum class EndpointKind : std::uint8_t {
        datagram_ip, mesh, tls_ip, ip_listener, http3_client, http3_server, plugin,
    };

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
        static constexpr auto kind = EndpointKind::datagram_ip;
        EndpointL3Options l3{.mtu = 1420};
        PluginSpec application{.library = "module:wireguard"};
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
        static constexpr auto kind = EndpointKind::mesh;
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
        struct ChannelDetour {
            std::string role, outbound;
            std::optional<std::size_t> index;
            auto operator==(ChannelDetour const&) const -> bool = default;
        };
        std::vector<ChannelDetour> channel_detours;
        platform::TcpSocketOptions tcp_options;
        // Only the parent owns an identity. Views carry the selected exit and parent tag.
        std::vector<std::string> exit_nodes;
        std::string exit_parent;
        bool supplies_certificates = false;
        bool supplies_names = false;
        auto operator==(MeshEndpoint const&) const -> bool = default;
    };

    enum class ClientCertVerify : std::uint8_t { require, optional, none };

    // The first dial target supplies static metadata and the TLS name.
    // The complete ordered list remains in application.structured_options.
    struct TlsIpEndpoint {
        static constexpr auto kind = EndpointKind::tls_ip;
        EndpointL3Options l3{.mtu = 1400};
        PluginSpec application;
        std::string host;
        std::uint16_t port = 0;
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
        // The two native KDL forms share a host transport but own distinct
        // lease registries. No unknown application can inherit either lease.
        [[nodiscard]] auto dns_kind() const noexcept -> std::optional<DnsServerKind> {
            if (application.library == "module:openvpn") return DnsServerKind::openvpn;
            if (application.library == "module:openconnect") return DnsServerKind::openconnect;
            return {};
        }
        auto operator==(TlsIpEndpoint const&) const -> bool = default;
    };

    struct IpListenerEndpoint {
        static constexpr auto kind = EndpointKind::ip_listener;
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
        static constexpr auto kind = EndpointKind::http3_client;
        EndpointL3Options l3{.mtu = 1280};
        std::vector<std::string> local_addresses, advertise_routes;
        auto operator==(Http3ClientEndpoint const&) const -> bool = default;
    };

    struct Http3ServerEndpoint {
        static constexpr auto kind = EndpointKind::http3_server;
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
        static constexpr auto kind = EndpointKind::plugin;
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
        TlsIpEndpoint,
        IpListenerEndpoint,
        Http3ClientEndpoint,
        Http3ServerEndpoint,
        PluginEndpoint>;

    struct NamedEndpoint {
        std::string name;
        EndpointVariant config;

        [[nodiscard]] auto kind() const noexcept -> EndpointKind {
            return std::visit([](auto const& endpoint) { return endpoint.kind; }, config);
        }
        [[nodiscard]] auto type_name() const noexcept -> std::string_view {
            switch (kind()) {
            case EndpointKind::datagram_ip: return "wireguard";
            case EndpointKind::mesh: {
                auto const& library = std::get<MeshEndpoint>(config).spec.library;
                if (library=="module:netbird") return "netbird";
                return library.empty() || library == "module:tailscale" ? "tailscale" : "plugin";
            }
            case EndpointKind::tls_ip: {
                auto source = std::get<TlsIpEndpoint>(config).dns_kind();
                if (source == DnsServerKind::openvpn) return "openvpn-client";
                if (source == DnsServerKind::openconnect) return "openconnect";
                return "plugin";
            }
            case EndpointKind::ip_listener:
                return std::get<IpListenerEndpoint>(config).application.library == "module:openvpn" ?
                    "openvpn-server" : "ip-listener";
            case EndpointKind::http3_client: return "masque-client";
            case EndpointKind::http3_server: return "masque-server";
            case EndpointKind::plugin: return "plugin";
            }
            std::unreachable();
        }

        [[nodiscard]] auto is_exit_view() const noexcept -> bool {
            if (auto p = std::get_if<PluginEndpoint>(&config)) return !p->exit_parent.empty();
            auto const* mesh = std::get_if<MeshEndpoint>(&config);
            return mesh && !mesh->exit_parent.empty();
        }
        [[nodiscard]] auto is_listener() const noexcept -> bool {
            return kind() == EndpointKind::ip_listener || kind() == EndpointKind::http3_server;
        }
        [[nodiscard]] auto is_routable() const noexcept -> bool {
            return !is_listener() && !(kind() == EndpointKind::mesh && is_system());
        }
        [[nodiscard]] auto is_ip_port() const noexcept -> bool {
            return kind() == EndpointKind::plugin || kind() == EndpointKind::datagram_ip || kind() == EndpointKind::tls_ip;
        }
        [[nodiscard]] auto supplies_dns(DnsServerKind source) const noexcept -> bool {
            if (is_exit_view()) return false;
            if (auto tls = std::get_if<TlsIpEndpoint>(&config)) return tls->dns_kind() == source;
            return (kind() == EndpointKind::mesh && source == DnsServerKind::mesh) ||
                   (kind() == EndpointKind::plugin && source == DnsServerKind::plugin);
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

    struct CertificateProviderConfig {
        std::string name;
        std::string endpoint_tag;
        auto operator==(CertificateProviderConfig const&) const -> bool = default;
    };
}
