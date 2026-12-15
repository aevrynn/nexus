// Workspace v2 JSON codec helpers for NodeExtraConfig (modern proxies & L3 endpoints).
#pragma once

namespace desktop::ws_codec {
    inline auto json_get_u16(JsonObject const& o, std::string_view key, std::uint16_t fallback = 0) noexcept -> std::uint16_t {
        auto v = json_get_i64(o, key, static_cast<std::int64_t>(fallback));
        return (v >= 0 && v <= 65535) ? static_cast<std::uint16_t>(v) : fallback;
    }

    inline auto json_get_u32(JsonObject const& o, std::string_view key, std::uint32_t fallback = 0) noexcept -> std::uint32_t {
        auto v = json_get_i64(o, key, static_cast<std::int64_t>(fallback));
        return (v >= 0 && v <= 0xFFFFFFFFLL) ? static_cast<std::uint32_t>(v) : fallback;
    }

    inline auto wg_peers_to_json(std::vector<WireGuardPeerConfig> const& peers) -> JsonValue {
        JsonArray arr;
        arr.reserve(peers.size());
        for (auto const& p : peers) {
            arr.emplace_back(JsonObject{
                {"server", p.server},
                {"port", static_cast<std::int64_t>(p.port)},
                {"public_key", p.public_key},
                {"preshared_key", p.preshared_key},
                {"allowed_ips", json_from_string_vec(p.allowed_ips)},
                {"reserved", p.reserved},
                {"keepalive_s", static_cast<std::int64_t>(p.keepalive_s)},
            });
        }
        return JsonValue(std::move(arr));
    }

    inline auto wg_peers_from_json(JsonObject const& o, std::string_view key) -> std::vector<WireGuardPeerConfig> {
        std::vector<WireGuardPeerConfig> out;
        auto const* arr = json_find(o, key);
        if (!arr || !arr->is_array()) return out;
        for (auto const& elem : std::get<JsonArray>(arr->data)) {
            if (!elem.is_object()) continue;
            auto const& po = std::get<JsonObject>(elem.data);
            out.push_back({
                .server = json_get_string(po, "server"),
                .port = json_get_u16(po, "port", 0),
                .public_key = json_get_string(po, "public_key"),
                .preshared_key = json_get_string(po, "preshared_key"),
                .allowed_ips = json_get_string_vec(po, "allowed_ips"),
                .reserved = json_get_string(po, "reserved"),
                .keepalive_s = json_get_u16(po, "keepalive_s", 0),
            });
        }
        return out;
    }

    inline auto ovpn_pull_filters_to_json(std::vector<OvpnPullFilter> const& filters) -> JsonValue {
        JsonArray arr;
        arr.reserve(filters.size());
        for (auto const& pf : filters) {
            arr.emplace_back(JsonObject{
                {"action", pf.action},
                {"prefix", pf.prefix},
            });
        }
        return JsonValue(std::move(arr));
    }

    inline auto ovpn_pull_filters_from_json(JsonObject const& o, std::string_view key) -> std::vector<OvpnPullFilter> {
        std::vector<OvpnPullFilter> out;
        auto const* arr = json_find(o, key);
        if (!arr || !arr->is_array()) return out;
        for (auto const& elem : std::get<JsonArray>(arr->data)) {
            if (!elem.is_object()) continue;
            auto const& fo = std::get<JsonObject>(elem.data);
            out.push_back({
                .action = json_get_string(fo, "action"),
                .prefix = json_get_string(fo, "prefix"),
            });
        }
        return out;
    }

    inline auto node_extra_to_json(NodeExtraConfig const& e) -> JsonValue {
        JsonObject extra{
            {"hy2_ports", e.hy2_ports}, {"hy2_hop_interval_ms", e.hy2_hop_interval_ms},
            {"hy2_up_mbps", e.hy2_up_mbps}, {"hy2_down_mbps", e.hy2_down_mbps},
            {"hy2_salamander_password", e.hy2_salamander_password},
            {"tuic_congestion_control", e.tuic_congestion_control},
            {"tuic_udp_over_stream", e.tuic_udp_over_stream},
            {"wg_peer_public_key", e.wg_peer_public_key}, {"wg_preshared_key", e.wg_preshared_key},
            {"wg_local_addresses", json_from_string_vec(e.wg_local_addresses)},
            {"wg_reserved", e.wg_reserved}, {"wg_mtu", e.wg_mtu},
            {"wg_keepalive_s", static_cast<std::int64_t>(e.wg_keepalive_s)},
            {"wg_listen_port", static_cast<std::int64_t>(e.wg_listen_port)},
            {"wg_peers", wg_peers_to_json(e.wg_peers)},
            {"masque_mode", e.masque_mode}, {"masque_path", e.masque_path},
            {"masque_local_addresses", json_from_string_vec(e.masque_local_addresses)},
            {"masque_authority", e.masque_authority}, {"masque_version", e.masque_version},
            {"masque_disable_version_fallback", e.masque_disable_version_fallback},
            {"masque_remote_public_key", e.masque_remote_public_key},
            {"masque_advertise_routes", json_from_string_vec(e.masque_advertise_routes)},
            {"masque_mtu", e.masque_mtu},
            {"naive_protocol", e.naive_protocol},
            {"snell_version", e.snell_version}, {"snell_mode", e.snell_mode},
            {"snell_obfs", e.snell_obfs}, {"snell_obfs_host", e.snell_obfs_host},
            {"snell_obfs_uri", e.snell_obfs_uri}, {"snell_userkey", e.snell_userkey},
            {"shadowtls_strict_tls13", e.shadowtls_strict_tls13},
            {"ssh_host_key_sha256", json_from_string_vec(e.ssh_host_key_sha256)},
            {"ssh_private_key_passphrase", e.ssh_private_key_passphrase},
            {"ssh_client_version", e.ssh_client_version},
            {"endpoint_system", e.endpoint_system},
            {"endpoint_interface_name", e.endpoint_interface_name},
            {"endpoint_on_demand", e.endpoint_on_demand},
            {"l3_udp_mapping", e.l3_udp_mapping},
            {"l3_idle_timeout_s", static_cast<std::int64_t>(e.l3_idle_timeout_s)},
            {"ts_control_url", e.ts_control_url}, {"ts_auth_key", e.ts_auth_key},
            {"ts_state_dir", e.ts_state_dir}, {"ts_hostname", e.ts_hostname},
            {"ts_ephemeral", e.ts_ephemeral}, {"ts_accept_routes", e.ts_accept_routes},
            {"ts_exit_node", e.ts_exit_node}, {"ts_exit_node_allow_lan", e.ts_exit_node_allow_lan},
            {"ts_advertise_routes", json_from_string_vec(e.ts_advertise_routes)},
            {"ovpn_transport", e.ovpn_transport}, {"ovpn_cipher", e.ovpn_cipher},
            {"ovpn_data_ciphers", json_from_string_vec(e.ovpn_data_ciphers)},
            {"ovpn_tls_auth_mode", e.ovpn_tls_auth_mode},
            {"ovpn_static_key_pem", e.ovpn_static_key_pem},
            {"ovpn_tls_auth_sha1", e.ovpn_tls_auth_sha1},
            {"ovpn_remote_random", e.ovpn_remote_random},
            {"ovpn_mtu", e.ovpn_mtu}, {"ovpn_mss_fix", e.ovpn_mss_fix},
            {"ovpn_route_no_pull", e.ovpn_route_no_pull}, {"ovpn_reneg_sec", e.ovpn_reneg_sec},
            {"ovpn_reneg_bytes", JsonValue::from_u64(e.ovpn_reneg_bytes)},
            {"ovpn_reneg_pkts", JsonValue::from_u64(e.ovpn_reneg_pkts)},
            {"ovpn_keepalive_s", e.ovpn_keepalive_s},
            {"ovpn_keepalive_timeout_s", e.ovpn_keepalive_timeout_s},
            {"ovpn_explicit_exit_notify", e.ovpn_explicit_exit_notify},
            {"ovpn_remotes", json_from_string_vec(e.ovpn_remotes)},
            {"ovpn_pull_filters", ovpn_pull_filters_to_json(e.ovpn_pull_filters)},
            {"oc_group", e.oc_group}, {"oc_cookie", e.oc_cookie},
            {"oc_token_mode", e.oc_token_mode}, {"oc_token_secret", e.oc_token_secret},
            {"oc_dtls", e.oc_dtls}, {"oc_user_agent", e.oc_user_agent}, {"oc_mtu", e.oc_mtu},
            {"finalmask_type", e.finalmask_type}, {"finalmask_param", e.finalmask_param},
        };
        if (e.ovpn_key_direction.has_value()) {
            extra.emplace_back("ovpn_key_direction", *e.ovpn_key_direction);
        }
        return JsonValue(std::move(extra));
    }

    inline auto node_extra_from_json(JsonObject const& o) -> NodeExtraConfig {
        NodeExtraConfig e{};
        e.hy2_ports = json_get_string(o, "hy2_ports");
        e.hy2_hop_interval_ms = json_get_i64(o, "hy2_hop_interval_ms", 0);
        e.hy2_up_mbps = json_get_i64(o, "hy2_up_mbps", 0);
        e.hy2_down_mbps = json_get_i64(o, "hy2_down_mbps", 0);
        e.hy2_salamander_password = json_get_string(o, "hy2_salamander_password");
        e.tuic_congestion_control = json_get_string(o, "tuic_congestion_control");
        e.tuic_udp_over_stream = json_get_bool(o, "tuic_udp_over_stream", false);
        e.wg_peer_public_key = json_get_string(o, "wg_peer_public_key");
        e.wg_preshared_key = json_get_string(o, "wg_preshared_key");
        e.wg_local_addresses = json_get_string_vec(o, "wg_local_addresses");
        e.wg_reserved = json_get_string(o, "wg_reserved");
        e.wg_mtu = json_get_i64(o, "wg_mtu", 1420);
        e.wg_keepalive_s = json_get_u16(o, "wg_keepalive_s", 0);
        e.wg_listen_port = json_get_u16(o, "wg_listen_port", 0);
        e.wg_peers = wg_peers_from_json(o, "wg_peers");
        e.masque_mode = json_get_string(o, "masque_mode");
        e.masque_path = json_get_string(o, "masque_path");
        e.masque_local_addresses = json_get_string_vec(o, "masque_local_addresses");
        e.masque_authority = json_get_string(o, "masque_authority");
        e.masque_version = json_get_i64(o, "masque_version", 3);
        e.masque_disable_version_fallback = json_get_bool(o, "masque_disable_version_fallback", false);
        e.masque_remote_public_key = json_get_string(o, "masque_remote_public_key");
        e.masque_advertise_routes = json_get_string_vec(o, "masque_advertise_routes");
        e.masque_mtu = json_get_i64(o, "masque_mtu", 0);
        e.naive_protocol = json_get_string(o, "naive_protocol");
        e.snell_version = json_get_i64(o, "snell_version", 4);
        e.snell_mode = json_get_string(o, "snell_mode");
        e.snell_obfs = json_get_string(o, "snell_obfs");
        e.snell_obfs_host = json_get_string(o, "snell_obfs_host");
        e.snell_obfs_uri = json_get_string(o, "snell_obfs_uri");
        e.snell_userkey = json_get_string(o, "snell_userkey");
        e.shadowtls_strict_tls13 = json_get_bool(o, "shadowtls_strict_tls13", true);
        e.ssh_host_key_sha256 = json_get_string_vec(o, "ssh_host_key_sha256");
        e.ssh_private_key_passphrase = json_get_string(o, "ssh_private_key_passphrase");
        e.ssh_client_version = json_get_string(o, "ssh_client_version");
        e.endpoint_system = json_get_bool(o, "endpoint_system", false);
        e.endpoint_interface_name = json_get_string(o, "endpoint_interface_name");
        e.endpoint_on_demand = json_get_bool(o, "endpoint_on_demand", false);
        e.l3_udp_mapping = json_get_string(o, "l3_udp_mapping");
        e.l3_idle_timeout_s = json_get_u32(o, "l3_idle_timeout_s", 0);
        e.ts_control_url = json_get_string(o, "ts_control_url");
        e.ts_auth_key = json_get_string(o, "ts_auth_key");
        e.ts_state_dir = json_get_string(o, "ts_state_dir");
        e.ts_hostname = json_get_string(o, "ts_hostname");
        e.ts_ephemeral = json_get_bool(o, "ts_ephemeral", false);
        e.ts_accept_routes = json_get_bool(o, "ts_accept_routes", false);
        e.ts_exit_node = json_get_string(o, "ts_exit_node");
        e.ts_exit_node_allow_lan = json_get_bool(o, "ts_exit_node_allow_lan", false);
        e.ts_advertise_routes = json_get_string_vec(o, "ts_advertise_routes");
        e.ovpn_transport = json_get_string(o, "ovpn_transport", "udp");
        e.ovpn_cipher = json_get_string(o, "ovpn_cipher");
        e.ovpn_data_ciphers = json_get_string_vec(o, "ovpn_data_ciphers");
        e.ovpn_tls_auth_mode = json_get_string(o, "ovpn_tls_auth_mode");
        e.ovpn_static_key_pem = json_get_string(o, "ovpn_static_key_pem");
        if (auto const* kd = json_find(o, "ovpn_key_direction"); kd && kd->is_i64()) {
            e.ovpn_key_direction = std::get<std::int64_t>(kd->data);
        }
        e.ovpn_tls_auth_sha1 = json_get_bool(o, "ovpn_tls_auth_sha1", false);
        e.ovpn_remote_random = json_get_bool(o, "ovpn_remote_random", false);
        e.ovpn_mtu = json_get_i64(o, "ovpn_mtu", 0);
        e.ovpn_mss_fix = json_get_i64(o, "ovpn_mss_fix", 0);
        e.ovpn_route_no_pull = json_get_bool(o, "ovpn_route_no_pull", false);
        e.ovpn_reneg_sec = json_get_i64(o, "ovpn_reneg_sec", 0);
        e.ovpn_reneg_bytes = json_get_u64(o, "ovpn_reneg_bytes", 0);
        e.ovpn_reneg_pkts = json_get_u64(o, "ovpn_reneg_pkts", 0);
        e.ovpn_keepalive_s = json_get_i64(o, "ovpn_keepalive_s", 0);
        e.ovpn_keepalive_timeout_s = json_get_i64(o, "ovpn_keepalive_timeout_s", 0);
        e.ovpn_explicit_exit_notify = json_get_i64(o, "ovpn_explicit_exit_notify", 0);
        e.ovpn_remotes = json_get_string_vec(o, "ovpn_remotes");
        e.ovpn_pull_filters = ovpn_pull_filters_from_json(o, "ovpn_pull_filters");
        e.oc_group = json_get_string(o, "oc_group");
        e.oc_cookie = json_get_string(o, "oc_cookie");
        e.oc_token_mode = json_get_string(o, "oc_token_mode");
        e.oc_token_secret = json_get_string(o, "oc_token_secret");
        e.oc_dtls = json_get_bool(o, "oc_dtls", true);
        e.oc_user_agent = json_get_string(o, "oc_user_agent");
        e.oc_mtu = json_get_i64(o, "oc_mtu", 0);
        e.finalmask_type = json_get_string(o, "finalmask_type");
        e.finalmask_param = json_get_string(o, "finalmask_param");
        return e;
    }
}
