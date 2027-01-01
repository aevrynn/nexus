// Shared ParsedProxy -> WorkspaceNode conversion & lossless structured-node classifier.
export module provider.node_convert;
import std;
import provider.types;
import provider.workspace_types;

export namespace provider {
    // Returns true when clients consuming convert-config --emit-nodes-json can represent the node
    // losslessly as a structured kind="protocol" WorkspaceNode (without dropping external file paths
    // or advanced fields not yet modeled in all client local editors).
    [[nodiscard]] auto can_emit_lossless_structured_node(
        ParsedProxy const& p, std::string_view fallback_ca = {}) noexcept -> bool;
    [[nodiscard]] auto convert_parsed_proxy_to_workspace_node(ParsedProxy const& p) -> WorkspaceNode;
}

module :private;

namespace provider {
    namespace {
        auto lower_ascii(std::string_view s) -> std::string {
            std::string out(s);
            for (char& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
            return out;
        }

        constexpr auto proto_kdl_name(ProxyProtocol p) noexcept -> std::string_view {
            switch (p) {
            case ProxyProtocol::vless: return "vless";
            case ProxyProtocol::trojan: return "trojan";
            case ProxyProtocol::shadowsocks: return "shadowsocks";
            case ProxyProtocol::hysteria2: return "hysteria2";
            case ProxyProtocol::tuic: return "tuic";
            case ProxyProtocol::anytls: return "anytls";
            case ProxyProtocol::snell: return "snell";
            case ProxyProtocol::naive: return "naive";
            case ProxyProtocol::ssh: return "ssh";
            case ProxyProtocol::socks5: return "socks5";
            case ProxyProtocol::http_connect: return "http-connect";
            case ProxyProtocol::shadowtls: return "shadowtls";
            case ProxyProtocol::tor: return "tor";
            case ProxyProtocol::wireguard: return "wireguard";
            case ProxyProtocol::tailscale: return "tailscale";
            case ProxyProtocol::netbird: return "netbird";
            case ProxyProtocol::openvpn_client: return "openvpn-client";
            case ProxyProtocol::openconnect: return "openconnect";
            case ProxyProtocol::masque_client: return "masque-client";
            }
            return "vless";
        }
    }

    auto can_emit_lossless_structured_node(
        ParsedProxy const& p, std::string_view fallback_ca) noexcept -> bool {
        if ((!p.ca_file.empty() && p.ca_pem.empty()) ||
            (!p.client_cert_file.empty() && p.client_cert_pem.empty()) ||
            (!p.client_key_file.empty() && p.client_key_pem.empty()) ||
            (!p.ovpn_static_key_file.empty() && p.ovpn_static_key_pem.empty()) ||
            (!p.ech_config_file.empty() && p.ech_config_pem.empty()))
            return false;
        if (!fallback_ca.empty() && p.ca_pem.empty() && p.ca_file.empty()) {
            bool uses_ca = false;
            switch (p.protocol) {
            case ProxyProtocol::openvpn_client:
            case ProxyProtocol::openconnect:
            case ProxyProtocol::tailscale:
            case ProxyProtocol::netbird:
            case ProxyProtocol::trojan:
            case ProxyProtocol::anytls:
            case ProxyProtocol::shadowtls:
            case ProxyProtocol::hysteria2:
            case ProxyProtocol::tuic:
            case ProxyProtocol::naive:
                uses_ca = true;
                break;
            case ProxyProtocol::masque_client:
                uses_ca = p.masque_remote_public_key.empty();
                break;
            case ProxyProtocol::vless: {
                bool has_enc = !p.vless_encryption.empty() && p.vless_encryption != "none";
                uses_ca = (p.tls_enabled || (p.transport != "xhttp" && !has_enc)) && p.reality_public_key.empty();
                break;
            }
            case ProxyProtocol::http_connect:
                uses_ca = p.tls_enabled;
                break;
            default:
                break;
            }
            if (uses_ca) return false;
        }
        if (p.protocol == ProxyProtocol::openvpn_client) {
            if (!p.ovpn_pull_filters.empty() || p.ovpn_remote_random ||
                p.ovpn_reneg_bytes > 0 || p.ovpn_reneg_pkts > 0)
                return false;
        }
        if (p.protocol == ProxyProtocol::wireguard) {
            if (p.wg_peers.size() > 1 || (!p.wg_peers.empty() && !p.wg_peers[0].allowed_ips.empty()))
                return false;
        }
        if (p.protocol == ProxyProtocol::ssh && !p.path.empty() && !p.path.contains("-----BEGIN "))
            return false;
        return true;
    }

    auto convert_parsed_proxy_to_workspace_node(ParsedProxy const& p) -> WorkspaceNode {
        WorkspaceNode n{};
        n.protocol = std::string(proto_kdl_name(p.protocol));
        n.server = p.host;
        n.port = p.port;
        n.username = p.username;
        if (p.protocol == ProxyProtocol::wireguard) n.password = p.wg_private_key;
        else if (p.protocol == ProxyProtocol::ssh && !p.path.empty()) n.password = p.path;
        else n.password = p.secret;
        n.method = p.method;
        n.flow = p.flow;
        n.encryption = p.vless_encryption;
        if (p.protocol == ProxyProtocol::shadowsocks && p.uot) n.packet_encoding = "uot";
        n.tls.enabled = p.tls_enabled;
        n.tls.sni = p.sni;
        n.tls.fingerprint = p.fingerprint;
        n.tls.ca_pem = p.ca_pem;
        n.tls.alpn = p.alpn;
        n.tls.client_cert_pem = p.client_cert_pem;
        n.tls.client_key_pem = p.client_key_pem;
        n.tls.fragment = p.tls_fragment;
        n.tls.record_fragment = p.tls_record_fragment;
        if (p.protocol == ProxyProtocol::ssh) {
            n.extra.ssh_host_key_sha256 = p.certificate_sha256;
            n.extra.ssh_private_key_passphrase = p.ssh_private_key_passphrase;
            n.extra.ssh_client_version = p.ssh_client_version;
        }
        else n.tls.cert_sha256 = p.certificate_sha256;
        n.tls.reality_public_key = p.reality_public_key;
        n.tls.reality_short_id = p.reality_short_id;
        n.tls.reality_mldsa65_verify = p.reality_mldsa65_verify;
        if (p.ech_dns) n.tls.ech_mode = "dns";
        else if (!p.ech_config_pem.empty()) { n.tls.ech_mode = "config"; n.tls.ech_config = p.ech_config_pem; }
        n.tls.ech_query_server_name = p.ech_query_server_name;
        // Avoid copying SSH key material into a transport path or emitting
        // unrelated protocol defaults for every imported outbound.
        if (!p.transport.empty()) {
            n.transport.type = p.transport;
            n.transport.host = p.host_header;
            n.transport.authority = p.host_header;
            n.transport.path = p.path;
            n.transport.service_name = p.service_name;
            n.transport.xhttp_mode = p.xhttp_mode;
            n.transport.max_early_data = p.ws_max_early_data;
            n.transport.early_data_header_name = p.ws_early_data_header_name;
            n.transport.grpc_idle_timeout_ms = p.grpc_idle_timeout_ms;
            n.transport.grpc_ping_timeout_ms = p.grpc_ping_timeout_ms;
            n.transport.grpc_permit_without_stream = p.grpc_permit_without_stream;
        }
        if (p.mux_enabled) {
            n.multiplex.enabled = true;
            if (!p.mux_protocol.empty()) n.multiplex.protocol = p.mux_protocol;
            n.multiplex.max_connections = p.mux_max_connections;
            n.multiplex.padding = p.mux_padding;
        }
        switch (p.protocol) {
        case ProxyProtocol::hysteria2:
            n.extra.hy2_ports = p.hy2_ports;
            n.extra.hy2_hop_interval_ms = p.hy2_hop_interval_ms;
            n.extra.hy2_up_mbps = p.hy2_up_mbps;
            n.extra.hy2_down_mbps = p.hy2_down_mbps;
            if (lower_ascii(p.obfs) == "salamander") n.extra.hy2_salamander_password = p.obfs_password;
            return n;
        case ProxyProtocol::tuic:
            n.extra.tuic_congestion_control = p.congestion_control;
            n.extra.tuic_udp_over_stream = (lower_ascii(p.udp_relay_mode) == "quic");
            return n;
        case ProxyProtocol::naive:
            n.extra.naive_protocol = p.naive_protocol;
            n.extra.naive_stream_window = p.naive_stream_window;
            n.extra.naive_connection_window = p.naive_connection_window;
            return n;
        case ProxyProtocol::snell:
            n.extra.snell_version = p.snell_version == 6 ? 6 : 4;
            n.extra.snell_obfs = p.obfs;
            n.extra.snell_obfs_host = p.host_header;
            n.extra.snell_obfs_uri = p.obfs_uri;
            n.extra.snell_mode = p.snell_mode;
            n.extra.snell_userkey = p.snell_userkey;
            n.extra.snell_reuse = p.snell_reuse.value_or(false);
            n.extra.snell_udp = p.udp;
            return n;
        case ProxyProtocol::shadowtls:
            n.extra.shadowtls_strict_tls13 = p.shadowtls_strict_tls13;
            return n;
        case ProxyProtocol::wireguard:
            n.extra.wg_peer_public_key = !p.wg_peer_public_key.empty() ? p.wg_peer_public_key
                : (!p.wg_peers.empty() ? p.wg_peers.front().public_key : std::string{});
            n.extra.wg_preshared_key = !p.wg_preshared_key.empty() ? p.wg_preshared_key
                : (!p.wg_peers.empty() ? p.wg_peers.front().preshared_key : std::string{});
            if (!p.wg_local_ipv4.empty()) n.extra.wg_local_addresses.push_back(p.wg_local_ipv4);
            if (!p.wg_local_ipv6.empty()) n.extra.wg_local_addresses.push_back(p.wg_local_ipv6);
            n.extra.wg_mtu = p.wg_mtu;
            n.extra.wg_keepalive_s = p.wg_keepalive_s;
            n.extra.wg_listen_port = p.ep_listen_port;
            if (p.wg_reserved != std::array<std::uint8_t, 3>{})
                n.extra.wg_reserved = std::format("{},{},{}", p.wg_reserved[0], p.wg_reserved[1], p.wg_reserved[2]);
            n.extra.wg_peers.reserve(p.wg_peers.size());
            for (auto const& peer : p.wg_peers) {
                WorkspaceWireGuardPeer wp{
                    .server = peer.host,
                    .port = peer.port,
                    .public_key = peer.public_key,
                    .preshared_key = peer.preshared_key,
                    .allowed_ips = peer.allowed_ips,
                    .keepalive_s = peer.keepalive_s,
                };
                if (peer.reserved != std::array<std::uint8_t, 3>{})
                    wp.reserved = std::format("{},{},{}", peer.reserved[0], peer.reserved[1], peer.reserved[2]);
                n.extra.wg_peers.push_back(std::move(wp));
            }
            break;
        case ProxyProtocol::netbird:
            n.extra.nb_control_url=p.nb_control_url;
            n.extra.nb_setup_key=p.nb_setup_key;
            n.extra.nb_state_dir=p.nb_state_dir;
            n.extra.nb_hostname=p.nb_hostname;
            n.extra.nb_exit_node=p.nb_exit_node;
            n.extra.nb_relay_detour=p.nb_relay_detour;
            n.extra.wg_mtu=p.wg_mtu;
            n.extra.wg_listen_port=p.ep_listen_port;
            break;
        case ProxyProtocol::tailscale:
            n.extra.ts_control_url = p.ts_control_url;
            n.extra.ts_auth_key = p.ts_auth_key;
            n.extra.ts_state_dir = p.ts_state_dir;
            n.extra.ts_hostname = p.ts_hostname;
            n.extra.ts_ephemeral = p.ts_ephemeral;
            n.extra.ts_accept_routes = p.ts_accept_routes;
            n.extra.ts_exit_node = p.ts_exit_node;
            n.extra.ts_exit_node_allow_lan = p.ts_exit_node_allow_lan;
            n.extra.ts_advertise_routes = p.ts_advertise_routes;
            break;
        case ProxyProtocol::openvpn_client:
            n.extra.ovpn_transport = p.ovpn_transport;
            n.extra.ovpn_cipher = p.ovpn_cipher;
            n.extra.ovpn_data_ciphers = p.ovpn_data_ciphers;
            n.extra.ovpn_tls_auth_mode = p.ovpn_tls_auth_mode;
            n.extra.ovpn_static_key_pem = p.ovpn_static_key_pem;
            n.extra.ovpn_key_direction = p.ovpn_key_direction;
            n.extra.ovpn_tls_auth_sha1 = p.ovpn_tls_auth_sha1;
            n.extra.ovpn_remote_random = p.ovpn_remote_random;
            n.extra.ovpn_mtu = p.ovpn_mtu;
            n.extra.ovpn_mss_fix = p.ovpn_mss_fix;
            n.extra.ovpn_route_no_pull = p.ovpn_route_no_pull;
            n.extra.ovpn_reneg_sec = p.ovpn_reneg_sec;
            n.extra.ovpn_reneg_bytes = p.ovpn_reneg_bytes;
            n.extra.ovpn_reneg_pkts = p.ovpn_reneg_pkts;
            n.extra.ovpn_keepalive_s = p.ovpn_keepalive_s;
            n.extra.ovpn_keepalive_timeout_s = p.ovpn_keepalive_timeout_s;
            n.extra.ovpn_explicit_exit_notify = p.ovpn_explicit_exit_notify;
            n.extra.ovpn_remotes.reserve(p.ovpn_remotes.size());
            for (auto const& rm : p.ovpn_remotes) {
                std::string ep = rm.host.contains(':') ? std::format("[{}]:{}", rm.host, rm.port)
                                                       : std::format("{}:{}", rm.host, rm.port);
                if (!rm.transport.empty()) { ep.push_back('/'); ep += rm.transport; }
                n.extra.ovpn_remotes.push_back(std::move(ep));
            }
            n.extra.ovpn_pull_filters.reserve(p.ovpn_pull_filters.size());
            for (auto const& pf : p.ovpn_pull_filters)
                n.extra.ovpn_pull_filters.push_back({pf.action, pf.prefix});
            break;
        case ProxyProtocol::openconnect:
            n.extra.oc_group = p.oc_group;
            n.extra.oc_cookie = p.oc_cookie;
            n.extra.oc_token_mode = p.oc_token_mode;
            n.extra.oc_token_secret = p.oc_token_secret;
            n.extra.oc_dtls = p.oc_dtls;
            n.extra.oc_user_agent = p.oc_user_agent;
            n.extra.oc_mtu = p.oc_mtu;
            break;
        case ProxyProtocol::masque_client:
            n.extra.masque_authority = p.masque_authority;
            n.extra.masque_version = p.masque_version;
            n.extra.masque_disable_version_fallback = p.masque_disable_version_fallback;
            n.extra.masque_path = p.masque_path;
            n.extra.masque_remote_public_key = p.masque_remote_public_key;
            n.extra.masque_local_addresses = p.masque_local_addresses;
            n.extra.masque_advertise_routes = p.masque_advertise_routes;
            n.extra.masque_mtu = p.masque_mtu;
            break;
        default: return n;
        }
        n.extra.endpoint_system = p.ep_system;
        n.extra.endpoint_interface_name = p.ep_interface_name;
        n.extra.endpoint_on_demand = p.ep_on_demand;
        n.extra.l3_idle_timeout_s = p.l3_idle_timeout_s;
        return n;
    }
}
