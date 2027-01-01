module desktop.workspace_json;

import std;
import desktop.mini_json;
import desktop.workspace_models;

namespace desktop::ws_codec {
    static auto json_as_u16(JsonValue const* value, std::uint16_t fallback = 0) noexcept -> std::uint16_t {
        auto v = json_as_i64(value, fallback);
        return (v >= 0 && v <= 65535) ? static_cast<std::uint16_t>(v) : fallback;
    }

    static auto json_as_u32(JsonValue const* value, std::uint32_t fallback = 0) noexcept -> std::uint32_t {
        auto v = json_as_i64(value, fallback);
        return (v >= 0 && v <= 0xFFFFFFFFLL) ? static_cast<std::uint32_t>(v) : fallback;
    }

    static auto wg_peers_to_json(std::vector<WireGuardPeerConfig> const& peers) -> JsonValue {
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

    static auto wg_peers_from_json(JsonValue const* arr) -> std::vector<WireGuardPeerConfig> {
        std::vector<WireGuardPeerConfig> out;
        if (!arr || !arr->is_array()) return out;
        for (auto const& elem : std::get<JsonArray>(arr->data)) {
            if (!elem.is_object()) continue;
            auto const& po = std::get<JsonObject>(elem.data);
            out.push_back({
                .server = json_get_string(po, "server"),
                .port = json_as_u16(json_find(po, "port")),
                .public_key = json_get_string(po, "public_key"),
                .preshared_key = json_get_string(po, "preshared_key"),
                .allowed_ips = json_get_string_vec(po, "allowed_ips"),
                .reserved = json_get_string(po, "reserved"),
                .keepalive_s = json_as_u16(json_find(po, "keepalive_s")),
            });
        }
        return out;
    }

    static auto ovpn_pull_filters_to_json(std::vector<OvpnPullFilter> const& filters) -> JsonValue {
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

    static auto ovpn_pull_filters_from_json(JsonValue const* arr) -> std::vector<OvpnPullFilter> {
        std::vector<OvpnPullFilter> out;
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

    auto node_extra_to_json(NodeExtraConfig const& e) -> JsonValue {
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
            {"snell_reuse", e.snell_reuse}, {"snell_udp", e.snell_udp},
            {"shadowtls_strict_tls13", e.shadowtls_strict_tls13},
            {"ssh_host_key_sha256", json_from_string_vec(e.ssh_host_key_sha256)},
            {"ssh_private_key_passphrase", e.ssh_private_key_passphrase},
            {"ssh_client_version", e.ssh_client_version},
            {"endpoint_system", e.endpoint_system},
            {"endpoint_interface_name", e.endpoint_interface_name},
            {"endpoint_on_demand", e.endpoint_on_demand},
            {"l3_idle_timeout_s", static_cast<std::int64_t>(e.l3_idle_timeout_s)},
            {"ts_control_url", e.ts_control_url}, {"ts_auth_key", e.ts_auth_key},
            {"nb_control_url", e.nb_control_url},
            {"nb_setup_key", e.nb_setup_key},
            {"nb_state_dir", e.nb_state_dir},
            {"nb_hostname", e.nb_hostname},
            {"nb_exit_node", e.nb_exit_node},
            {"nb_relay_detour", e.nb_relay_detour},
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

    auto read_node_extra(JsonObject const& o, NodeExtraConfig& e) -> void {
        // Read each field once in the order emitted by node_extra_to_json.
        // Older or reordered objects still use name lookup on a mismatch.
        auto field = [&o, next = o.begin()](std::string_view key) mutable -> JsonValue const* {
            if (next == o.end()) return nullptr;
            if (next->first != key) return json_find(o, key);
            auto const& value = next->second;
            ++next;
            return &value;
        };
        e.hy2_ports = json_as_string(field("hy2_ports"));
        e.hy2_hop_interval_ms = json_as_i64(field("hy2_hop_interval_ms"));
        e.hy2_up_mbps = json_as_i64(field("hy2_up_mbps"));
        e.hy2_down_mbps = json_as_i64(field("hy2_down_mbps"));
        e.hy2_salamander_password = json_as_string(field("hy2_salamander_password"));
        e.tuic_congestion_control = json_as_string(field("tuic_congestion_control"));
        e.tuic_udp_over_stream = json_as_bool(field("tuic_udp_over_stream"));
        e.wg_peer_public_key = json_as_string(field("wg_peer_public_key"));
        e.wg_preshared_key = json_as_string(field("wg_preshared_key"));
        e.wg_local_addresses = json_as_string_vec(field("wg_local_addresses"));
        e.wg_reserved = json_as_string(field("wg_reserved"));
        e.wg_mtu = json_as_i64(field("wg_mtu"), 1420);
        e.wg_keepalive_s = json_as_u16(field("wg_keepalive_s"));
        e.wg_listen_port = json_as_u16(field("wg_listen_port"));
        e.wg_peers = wg_peers_from_json(field("wg_peers"));
        e.masque_mode = json_as_string(field("masque_mode"));
        e.masque_path = json_as_string(field("masque_path"));
        e.masque_local_addresses = json_as_string_vec(field("masque_local_addresses"));
        e.masque_authority = json_as_string(field("masque_authority"));
        e.masque_version = json_as_i64(field("masque_version"), 3);
        e.masque_disable_version_fallback = json_as_bool(field("masque_disable_version_fallback"));
        e.masque_remote_public_key = json_as_string(field("masque_remote_public_key"));
        e.masque_advertise_routes = json_as_string_vec(field("masque_advertise_routes"));
        e.masque_mtu = json_as_i64(field("masque_mtu"));
        e.naive_protocol = json_as_string(field("naive_protocol"));
        e.snell_version = json_as_i64(field("snell_version"), 4);
        e.snell_mode = json_as_string(field("snell_mode"));
        e.snell_obfs = json_as_string(field("snell_obfs"));
        e.snell_obfs_host = json_as_string(field("snell_obfs_host"));
        e.snell_obfs_uri = json_as_string(field("snell_obfs_uri"));
        e.snell_userkey = json_as_string(field("snell_userkey"));
        e.snell_reuse = json_as_bool(field("snell_reuse"));
        e.snell_udp = json_as_bool(field("snell_udp"), true);
        e.shadowtls_strict_tls13 = json_as_bool(field("shadowtls_strict_tls13"), true);
        e.ssh_host_key_sha256 = json_as_string_vec(field("ssh_host_key_sha256"));
        e.ssh_private_key_passphrase = json_as_string(field("ssh_private_key_passphrase"));
        e.ssh_client_version = json_as_string(field("ssh_client_version"));
        e.endpoint_system = json_as_bool(field("endpoint_system"));
        e.endpoint_interface_name = json_as_string(field("endpoint_interface_name"));
        e.endpoint_on_demand = json_as_bool(field("endpoint_on_demand"));
        e.l3_idle_timeout_s = json_as_u32(field("l3_idle_timeout_s"));
        e.ts_control_url = json_as_string(field("ts_control_url"));
        e.ts_auth_key = json_as_string(field("ts_auth_key"));
        e.ts_state_dir = json_as_string(field("ts_state_dir"));
        e.nb_control_url = json_as_string(field("nb_control_url"));
        e.nb_setup_key = json_as_string(field("nb_setup_key"));
        e.nb_state_dir = json_as_string(field("nb_state_dir"));
        e.nb_hostname = json_as_string(field("nb_hostname"));
        e.nb_exit_node = json_as_string(field("nb_exit_node"));
        e.nb_relay_detour = json_as_string(field("nb_relay_detour"));
        e.ts_hostname = json_as_string(field("ts_hostname"));
        e.ts_ephemeral = json_as_bool(field("ts_ephemeral"));
        e.ts_accept_routes = json_as_bool(field("ts_accept_routes"));
        e.ts_exit_node = json_as_string(field("ts_exit_node"));
        e.ts_exit_node_allow_lan = json_as_bool(field("ts_exit_node_allow_lan"));
        e.ts_advertise_routes = json_as_string_vec(field("ts_advertise_routes"));
        e.ovpn_transport = json_as_string(field("ovpn_transport"), "udp");
        e.ovpn_cipher = json_as_string(field("ovpn_cipher"));
        e.ovpn_data_ciphers = json_as_string_vec(field("ovpn_data_ciphers"));
        e.ovpn_tls_auth_mode = json_as_string(field("ovpn_tls_auth_mode"));
        e.ovpn_static_key_pem = json_as_string(field("ovpn_static_key_pem"));
        e.ovpn_tls_auth_sha1 = json_as_bool(field("ovpn_tls_auth_sha1"));
        e.ovpn_remote_random = json_as_bool(field("ovpn_remote_random"));
        e.ovpn_mtu = json_as_i64(field("ovpn_mtu"));
        e.ovpn_mss_fix = json_as_i64(field("ovpn_mss_fix"));
        e.ovpn_route_no_pull = json_as_bool(field("ovpn_route_no_pull"));
        e.ovpn_reneg_sec = json_as_i64(field("ovpn_reneg_sec"));
        e.ovpn_reneg_bytes = json_as_u64(field("ovpn_reneg_bytes"));
        e.ovpn_reneg_pkts = json_as_u64(field("ovpn_reneg_pkts"));
        e.ovpn_keepalive_s = json_as_i64(field("ovpn_keepalive_s"));
        e.ovpn_keepalive_timeout_s = json_as_i64(field("ovpn_keepalive_timeout_s"));
        e.ovpn_explicit_exit_notify = json_as_i64(field("ovpn_explicit_exit_notify"));
        e.ovpn_remotes = json_as_string_vec(field("ovpn_remotes"));
        e.ovpn_pull_filters = ovpn_pull_filters_from_json(field("ovpn_pull_filters"));
        e.oc_group = json_as_string(field("oc_group"));
        e.oc_cookie = json_as_string(field("oc_cookie"));
        e.oc_token_mode = json_as_string(field("oc_token_mode"));
        e.oc_token_secret = json_as_string(field("oc_token_secret"));
        e.oc_dtls = json_as_bool(field("oc_dtls"), true);
        e.oc_user_agent = json_as_string(field("oc_user_agent"));
        e.oc_mtu = json_as_i64(field("oc_mtu"));
        e.finalmask_type = json_as_string(field("finalmask_type"));
        e.finalmask_param = json_as_string(field("finalmask_param"));
        if (auto const* kd = field("ovpn_key_direction"); kd && kd->is_i64()) {
            e.ovpn_key_direction = std::get<std::int64_t>(kd->data);
        }
    }
}
