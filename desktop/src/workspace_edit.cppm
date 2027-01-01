export module desktop.workspace_edit;

import std;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.workspace_models;

export namespace desktop_ui_helpers {
    auto trim_ascii_ws(std::string_view sv) noexcept -> std::string_view;
    auto join_csv(std::vector<std::string> const& items) -> std::string;
    auto split_csv_trim(std::string_view sv) -> std::vector<std::string>;
    auto normalize_node_transport_type(std::string_view raw) -> std::string;
    auto is_ip_or_cidr_rule_token(std::string_view raw) noexcept -> bool;
    auto is_valid_fakeip_ipv6_cidr(std::string_view raw) noexcept -> bool;
    auto parse_host_port_literal(std::string_view raw) -> std::expected<std::pair<std::string, std::int64_t>, std::string>;
    auto parse_positive_i64_prefix(std::string_view raw) noexcept -> std::int64_t;
    auto active_proxy_selected_id(desktop::WorkspaceDocument const& doc) -> std::string;
    auto set_canonical_proxy_selected(desktop::WorkspaceDocument& doc, std::string_view target_id) -> void;
    auto ensure_workspace_ready(
        desktop::WorkspaceDocument& doc,
        desktop::TelemetryStoreData& telemetry) -> bool;
    auto populate_outbound_from_parsed_share_link(
        desktop::OutboundItem& item,
        desktop::ParsedOutbound const& parsed) -> void;
    auto build_outbound_from_share_uri(
        std::string_view uri_sv,
        std::string_view sub_id,
        std::size_t current_count) -> std::expected<desktop::OutboundItem, std::string>;

    struct ClipboardImport {
        enum class Kind { empty, bundle, ovpn, subscription, links, failed };
        Kind kind = Kind::empty;
        std::string text;
        std::vector<desktop::OutboundItem> outbounds;
        std::size_t skipped = 0;
        std::string first_error{};
    };
    [[nodiscard]] auto prepare_clipboard_import(std::string_view text, std::size_t current_count) -> ClipboardImport;
    auto append_share_outbounds(desktop::WorkspaceDocument& doc, std::vector<desktop::OutboundItem> items) -> void;

    struct UpsertSubscriptionResult {
        std::string id;
        std::string name;
        bool updated = false;
        bool is_remote = false;
    };

    auto upsert_subscription_v2(
        desktop::WorkspaceDocument& doc,
        std::string_view edit_id_sv,
        std::string_view name_sv,
        std::string_view kind_sv,
        std::string_view full_mode_sv,
        std::string_view url_sv,
        std::string_view inc_sv,
        std::string_view exc_sv,
        std::string_view ua_sv,
        std::string_view detour_sv) -> std::expected<UpsertSubscriptionResult, std::string>;
    auto delete_subscription_safe(desktop::WorkspaceDocument& doc, std::string_view sub_id) -> std::size_t;

    // Preserves advanced TLS/transport/endpoint fields not exposed as inputs in the structured node editor form.
    auto preserve_non_form_node_fields(desktop::NodeConfig& dst, desktop::NodeConfig const& src) -> void;

    // Empty for an IP, CIDR, regex or geosite expression.
    auto extract_rule_probe_domain(std::string_view raw) -> std::string;

    struct OutboundFormDraft {
        std::string edit_id;
        std::string sub_id = "manual";
        std::string proto = "vless";
        std::string tag, host, port = "443", secret, uuid_str, username, flow, encryption, packet_encoding = "xudp";
        std::string detour_target;
        std::string hy2_ports, hy2_hop_interval, hy2_salamander, hy2_up_mbps, hy2_down_mbps;
        std::string tuic_cc = "bbr";
        bool tuic_udp_over_stream = false;
        std::string ss_method = "2022-blake3-aes-128-gcm";
        int snell_ver = 4;
        std::string snell_mode = "default", snell_obfs = "none", snell_obfs_host, snell_userkey;
        bool shadowtls_strict_tls13 = true;
        std::string naive_proto = "h2", ssh_host_sha, ssh_private_key_passphrase, ssh_client_version;
        std::string wg_peer_pbk, wg_psk, wg_local_cidr, wg_reserved, wg_mtu = "1420";
        std::string masque_mode = "connect-udp", masque_path, masque_local_cidr;
        std::string masque_authority, masque_version = "3", masque_remote_public_key, masque_advertise_routes, masque_mtu;
        bool endpoint_system = false, endpoint_on_demand = false;
        std::string endpoint_interface_name;
        std::string ts_control_url, ts_auth_key, ts_state_dir, ts_hostname, ts_exit_node, ts_advertise_routes;
        bool ts_ephemeral = false, ts_accept_routes = false, ts_exit_node_allow_lan = false;
        std::string ovpn_transport = "udp", ovpn_cipher, ovpn_tls_auth_mode, ovpn_key_direction;
        std::string ovpn_mtu, ovpn_mss_fix, ovpn_static_key_pem;
        bool ovpn_route_no_pull = false;
        std::string oc_group, oc_cookie, oc_token_mode, oc_token_secret, oc_mtu;
        bool oc_dtls = true;
        bool tls_enabled = true;
        std::string sni, fingerprint = "chrome", key_exchange = "default", cert_sha256;
        bool use_reality = false;
        std::string reality_pbk, reality_sid, reality_mldsa65_verify, finalmask_type, finalmask_param;
        bool client_hello_fragment = false, tls_fragment = false, ech_dns = false;
        std::string ech_config, ech_query_sni, transport = "tcp", transport_path, transport_host, xhttp_mode = "auto";
        std::string ws_max_early_data, ws_early_data_header;
        bool grpc_permit_without_stream = false;
        bool mux_enabled = false;
        std::string mux_proto = "smux-v2", mux_max_conns;
        bool mux_padding = false;
    };

    auto decode_subscription_lines(std::string_view raw) -> std::vector<std::string>;
    auto format_hosts_csv(std::vector<std::pair<std::string, std::string>> const& hosts) -> std::string;
    auto parse_hosts_csv(std::string_view sv) -> std::vector<std::pair<std::string, std::string>>;
    auto build_outbound_from_form(
        OutboundFormDraft const& d,
        std::unordered_set<std::string> const& existing_ids,
        std::size_t current_count) -> std::expected<desktop::OutboundItem, std::string>;

    // Updates an existing outbound from the structured editor without stripping custom_kdl or non-form TLS/auth fields.
    auto apply_outbound_form_edit(
        desktop::OutboundItem& existing,
        OutboundFormDraft const& form,
        std::unordered_set<std::string> const& existing_ids,
        std::size_t current_count,
        bool is_en = true) -> std::expected<std::string, std::string>;

    struct RouteRuleConditionDraft { std::string kind; std::string value; };

    struct RouteRuleFormDraft {
        bool use_rule_set = false;
        std::string rule_set_name;
        std::vector<RouteRuleConditionDraft> conditions;
        std::string action_kind = "route";
        std::string target_outbound = "grp_proxy";
        bool tls_fragment = false;
    };

    auto build_routing_rule_from_draft(
        RouteRuleFormDraft const& d,
        desktop::WorkspaceDocument const& doc,
        std::size_t current_rule_count) -> std::expected<desktop::RoutingRule, std::string>;

    struct DnsRuleFormDraft {
        std::string match_kind = "domain-suffix";
        std::string match_value;
        std::string action_kind = "direct";
        std::string target_server = "direct";
    };

    auto build_dns_rule_from_draft(
        DnsRuleFormDraft const& d,
        std::size_t current_rule_count) -> std::expected<desktop::RoutingRule, std::string>;
}
