// Canonical Layer 1 Workspace v2 (schema_version = 2) & Layer 3 HostConfig types.
export module provider.workspace_types;
import std;
import provider.types;

export namespace provider {
    inline constexpr std::string_view kWorkspaceSyncBlobV2 = "nexus-workspace-v2.enc";
    inline constexpr std::string_view kCanonicalProxyGroupId = "grp_proxy";
    inline constexpr std::string_view kCanonicalProxyGroupTag = "proxy";

    struct WorkspaceTls {
        bool enabled = true;
        std::string sni, fingerprint, key_exchange, ca_pem;
        std::vector<std::string> cert_sha256;
        std::string reality_public_key, reality_short_id, reality_mldsa65_verify;
        std::string ech_mode, ech_config, ech_query_server_name;
        bool fragment = false, record_fragment = false;
        std::vector<std::string> alpn;
        std::string client_cert_pem, client_key_pem;
    };

    struct WorkspaceTransport {
        std::string type, host, path, service_name, authority;
        std::string xhttp_mode, xhttp_protocol;
        std::map<std::string, std::string> headers;
        std::uint32_t max_early_data = 0;
        std::string early_data_header_name;
        std::uint32_t grpc_idle_timeout_ms = 0, grpc_ping_timeout_ms = 0;
        bool grpc_permit_without_stream = false;
    };

    struct WorkspaceMultiplex {
        bool enabled = false;
        std::string protocol = "smux-v2";
        std::uint32_t max_connections = 0;
        bool padding = false;
    };

    struct WorkspaceWireGuardPeer {
        std::string server;
        std::uint16_t port = 0;
        std::string public_key;
        std::string preshared_key;
        std::vector<std::string> allowed_ips;
        std::string reserved;
        std::uint16_t keepalive_s = 0;
        auto operator==(WorkspaceWireGuardPeer const&) const -> bool = default;
    };

    struct WorkspaceOvpnPullFilter {
        std::string action; // "accept" | "ignore" | "reject"
        std::string prefix;
        auto operator==(WorkspaceOvpnPullFilter const&) const -> bool = default;
    };

    struct WorkspaceNodeExtra {
        std::string hy2_ports;
        std::uint32_t hy2_hop_interval_ms = 0;
        std::uint32_t hy2_up_mbps = 0;
        std::uint32_t hy2_down_mbps = 0;
        std::string hy2_salamander_password;
        std::string tuic_congestion_control;
        bool tuic_udp_over_stream = false;
        std::string wg_peer_public_key;
        std::string wg_preshared_key;
        std::vector<std::string> wg_local_addresses;
        std::string wg_reserved;
        std::uint16_t wg_mtu = 1420;
        std::uint16_t wg_keepalive_s = 0;
        std::uint16_t wg_listen_port = 0;
        std::vector<WorkspaceWireGuardPeer> wg_peers;
        std::string masque_mode;
        std::string masque_path;
        std::vector<std::string> masque_local_addresses;
        std::string naive_protocol;
        std::uint32_t naive_stream_window = 0, naive_connection_window = 0;
        int snell_version = 4;
        std::string snell_obfs;
        std::string snell_obfs_host;
        std::string snell_obfs_uri;
        std::string snell_mode;
        std::string snell_userkey;
        bool snell_reuse = false, snell_udp = true;
        bool shadowtls_strict_tls13 = true;
        std::vector<std::string> ssh_host_key_sha256;
        std::string ssh_private_key_passphrase, ssh_client_version;
        bool endpoint_system = false;
        std::string endpoint_interface_name;
        bool endpoint_on_demand = false;
        std::uint32_t l3_idle_timeout_s = 0;
        std::string ts_control_url, ts_auth_key, ts_state_dir, ts_hostname, ts_exit_node;
        std::string nb_control_url, nb_setup_key, nb_state_dir, nb_hostname, nb_exit_node, nb_relay_detour;
        bool ts_ephemeral = false, ts_accept_routes = false, ts_exit_node_allow_lan = false;
        std::vector<std::string> ts_advertise_routes;
        std::string ovpn_transport, ovpn_cipher, ovpn_tls_auth_mode, ovpn_static_key_pem;
        std::vector<std::string> ovpn_data_ciphers, ovpn_remotes;
        std::optional<int> ovpn_key_direction;
        bool ovpn_tls_auth_sha1 = false, ovpn_remote_random = false, ovpn_route_no_pull = false;
        std::uint16_t ovpn_mtu = 0, ovpn_mss_fix = 0, ovpn_keepalive_s = 0;
        std::uint32_t ovpn_keepalive_timeout_s = 0;
        std::uint32_t ovpn_reneg_sec = 0;
        std::uint64_t ovpn_reneg_bytes = 0, ovpn_reneg_pkts = 0;
        std::uint8_t ovpn_explicit_exit_notify = 0;
        std::vector<WorkspaceOvpnPullFilter> ovpn_pull_filters;
        std::string oc_group, oc_cookie, oc_token_mode, oc_token_secret, oc_user_agent;
        bool oc_dtls = true;
        std::uint16_t oc_mtu = 0;
        std::string masque_authority, masque_remote_public_key;
        std::uint8_t masque_version = 3;
        bool masque_disable_version_fallback = false;
        std::vector<std::string> masque_advertise_routes;
        std::uint16_t masque_mtu = 0;
        std::string finalmask_type, finalmask_param;
    };

    struct WorkspaceNode {
        std::string protocol;
        std::string server;
        std::uint16_t port = 0;
        std::string username;
        std::string password;
        std::string method;
        std::string flow;
        std::string encryption;
        std::string packet_encoding;
        WorkspaceTls tls{};
        WorkspaceTransport transport{};
        WorkspaceMultiplex multiplex{};
        WorkspaceNodeExtra extra{};
    };

    // 1. Leaf physical dialers only (native detour_target -> leaf outbound ONLY, cycle-checked).
    struct WorkspaceOutbound {
        std::string id;
        std::string tag;
        std::string name;
        std::string subscription_id;
        std::string kind = "protocol"; // "protocol" | "custom_kdl"
        WorkspaceNode node{};
        std::string custom_kdl;
        std::string detour_target;
        bool detour_broken = false;
        bool pinned = false;
        std::int32_t sort_order = 0;
    };

    // 2. Outbound groups (1:1 with Core OutboundSelector).
    struct WorkspaceGroupFilter {
        std::string subscription_id; // "*" | "manual" | <sub_id>
        std::string include_regex;
        std::string exclude_regex;
        auto operator==(WorkspaceGroupFilter const&) const -> bool = default;
    };

    struct WorkspaceGroupProbe {
        std::string url = "https://www.gstatic.com/generate_204";
        std::uint32_t interval_ms = 180000;
        std::uint32_t timeout_ms = 5000;
        std::uint32_t tolerance_ms = 50;
        std::uint16_t concurrency = 8;
        std::uint32_t idle_timeout_ms = 1800000;
        std::string expected_status;
        auto operator==(WorkspaceGroupProbe const&) const -> bool = default;
    };

    struct WorkspaceGroup {
        std::string id;
        std::string tag;
        std::string name;
        std::string source_name;
        std::string mode = "selector"; // "selector" | "url-test" | "fallback" | "load-balance"
        std::string subscription_id;
        std::vector<std::string> static_members; // TargetRef[]
        std::vector<WorkspaceGroupFilter> filters;
        WorkspaceGroupProbe probe{};
        bool interrupt_exist_connections = false;
        std::string selected_target; // TargetRef
    };

    // 3. Subscriptions ("node_list" | "full_config").
    struct WorkspaceSubUsage {
        std::int64_t upload_bytes = 0;
        std::int64_t download_bytes = 0;
        std::int64_t total_bytes = 0;
        std::int64_t expire_unix_sec = 0;
        std::string profile_title;
    };

    struct WorkspaceSubscription {
        std::string id;
        std::string name;
        std::string kind = "node_list"; // "node_list" | "full_config"
        std::string full_config_mode = "imported_graph"; // "imported_graph" | "raw_kdl"
        std::string default_detour_target;
        bool default_detour_broken = false;
        std::string include_regex;
        std::string exclude_regex;
        std::string url;
        std::vector<std::string> more_urls;
        bool enabled = true;
        std::string user_agent;
        std::map<std::string, std::string> request_headers;
        WorkspaceSubUsage usage{};
        std::int64_t updated_at_ms = 0;
    };

    // 4. Routing schemes (orthogonal to Core Rule | Global | Direct mode).
    struct WorkspaceRulePredicateAtom {
        std::string kind, value;
        auto operator==(WorkspaceRulePredicateAtom const&) const -> bool = default;
    };

    struct WorkspaceRulePredicateGroup {
        std::string kind;
        std::vector<std::string> values;
        std::vector<WorkspaceRulePredicateAtom> atoms;
        auto operator==(WorkspaceRulePredicateGroup const&) const -> bool = default;
    };

    struct WorkspaceRuleBranch {
        bool invert = false;
        std::vector<WorkspaceRulePredicateGroup> predicate_groups;
        auto operator==(WorkspaceRuleBranch const&) const -> bool = default;
    };

    struct WorkspaceRoutingRule {
        std::string id;
        bool enabled = true;
        bool locked = false;
        std::string scope = "both";       // "both" | "routing_only" | "dns_only"
        std::string target = "grp_proxy"; // TargetRef: "direct" | "block" | <outbound_id> | <group_id>
        bool target_missing = false;
        bool invert = false;
        std::vector<std::string> domains;
        std::vector<std::string> ips;
        std::vector<std::string> rule_sets;
        std::vector<std::string> ports;
        std::vector<std::string> source_ips;
        std::vector<std::string> source_ports;
        std::vector<std::string> networks;
        std::vector<std::string> protocols;
        std::vector<std::string> desktop_process;
        std::vector<std::string> android_packages;
        std::vector<WorkspaceRulePredicateGroup> predicate_groups;
        std::vector<WorkspaceRuleBranch> or_branches;
        bool tls_fragment = false;
    };

    struct WorkspaceRoutingScheme {
        std::string id;
        std::string name;
        std::string source_subscription_id;
        std::string domain_strategy = "as-is"; // "as-is" | "ip-if-non-match" | "ip-on-demand"
        std::string default_target = "grp_proxy";
        std::vector<WorkspaceRoutingRule> rules;
    };

    // 5. DNS + Rule-Sets (0 dead SimpleDNS toggles; detour_target on remote/custom servers).
    struct WorkspaceDnsServerEntry {
        std::string tag;
        std::string address;
        std::string detour_target; // TargetRef
        std::vector<std::string> domains;
        std::vector<std::string> rule_sets;
    };

    struct WorkspaceSimpleDns {
        std::string bootstrap_dns;
        std::vector<std::string> direct_dns;
        std::vector<std::string> remote_dns;
        std::string remote_detour_target = "grp_proxy";
        std::vector<WorkspaceDnsServerEntry> custom_servers;
        bool fake_ip_enabled = false;
        std::string fake_ip_v4_pool = "198.18.0.0/16";
        std::string fake_ip_v6_pool = "2001:2::/48";
        bool block_aaaa = false;
        bool block_svcb_https = false;
        std::uint32_t serve_stale_seconds = 0;
        bool use_system_hosts = false;
        std::map<std::string, std::variant<std::string, std::vector<std::string>>> hosts;
        std::string strategy = "prefer_ipv4";
    };

    struct WorkspaceDns {
        std::string mode = "simple"; // "simple" | "raw_kdl"
        WorkspaceSimpleDns simple{};
        std::string raw_kdl;
    };

    struct WorkspaceRuleSetAsset {
        std::string tag;
        std::string source_type = "local"; // "local" | "remote"
        std::string format = "nxmm";
        std::string path;
        std::string url;
        std::string sha256;
        std::string http_client;
        std::string source_subscription_id;
        std::uint32_t update_interval_ms = 3600000;
    };

    struct WorkspaceHttpClient {
        std::string tag;
        std::string detour_target = "direct"; // TargetRef: "direct" | <outbound_id> | <manual_selector_group_id>
        std::string domain_resolver;
        std::string ca_file;
        std::string source_subscription_id;
        auto operator==(WorkspaceHttpClient const&) const -> bool = default;
    };

    // 6. Raw KDL configs (excluded from share bundles; sandboxed when untrusted/remote).
    struct WorkspaceRawConfig {
        std::string id;
        std::string name;
        std::string subscription_id;
        bool untrusted = false;
        bool override_dns = false;
        std::string kdl;
    };

    struct Workspace {
        int schema_version = 2;
        std::int64_t revision = 0;
        std::int64_t updated_at_ms = 0;
        std::string active_config_mode = "workspace"; // "workspace" | "raw_config:<id>"
        std::string active_routing_scheme_id;
        std::vector<WorkspaceOutbound> outbounds;
        std::vector<WorkspaceGroup> groups;
        std::vector<WorkspaceSubscription> subscriptions;
        std::vector<WorkspaceRoutingScheme> routing_schemes;
        WorkspaceDns dns{};
        std::vector<WorkspaceRuleSetAsset> rule_sets;
        std::vector<WorkspaceHttpClient> http_clients;
        std::string default_http_client;
        std::vector<WorkspaceRawConfig> raw_configs;
    };

    // Canonical multi-inbound host definition (replaces Desktop brace-scanning overlay).
    struct HostInboundConfig {
        std::string tag;
        std::string type; // "mixed" | "http" | "socks5" | "tun"
        bool enabled = true;
        std::string listen;
        bool allow_lan = false;
        std::string username;
        std::string password;
        std::string interface_name;
        std::string device_mode;
        std::uint16_t mtu = 1500;
        std::string inet4_address;
        std::string inet6_address;
        bool auto_route = false;
        bool strict_route = false;
        bool route_exclude_private = true;
        std::vector<std::string> route_exclude;
        std::string udp_mapping;
        std::string udp_filtering;
    };

    struct DesktopHostConfig {
        std::string bind_interface;
        std::string inet4_bind_address;
        std::string inet6_bind_address;
    };

    struct AndroidHostConfig {
        std::string protect_socket_path;
        std::string dns_bridge_socket_path;
        std::string dns_listen;
    };

    struct HostConfig {
        int schema_version = 2;
        std::string platform = "desktop-linux";
        std::string log_level = "info";
        std::string log_file;
        unsigned workers = 1;
        std::string workers_spec;
        unsigned workers_max = 0;
        std::string state_dir;
        std::string cache_dir;
        std::string control_socket;
        std::string control_http_listen;
        std::string control_bearer_file;
        std::string ca_file;
        std::string dns_listen;
        bool auto_detect_interface = false;
        bool find_process = false;
        std::uint32_t max_emitted_outbounds = 2048;
        std::vector<HostInboundConfig> inbounds;
        DesktopHostConfig desktop{};
        AndroidHostConfig android{};
    };

    struct WorkspaceComposeOptions {
        std::string secrets_dir;
        std::string active_profile_id;
        std::vector<std::string> previous_secret_files;
        bool gc_orphan_secrets = false;
        bool untrusted_raw_kdl = false;
        bool override_dns = false;
    };

    struct WorkspaceDiagnostic {
        std::string code;
        std::string entity_id;
        std::string message;
        auto operator==(WorkspaceDiagnostic const&) const -> bool = default;
    };

    struct WorkspaceComposeResult {
        bool ok = false;
        std::string active_tag;
        std::string selector_tag;
        std::vector<std::string> selector_members;
        std::vector<std::string> emitted_outbound_tags;
        std::vector<std::string> omitted_group_ids;
        std::vector<std::string> quarantined_rule_ids;
        std::vector<WorkspaceDiagnostic> diagnostics;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
        std::vector<std::string> secret_files;
        std::string kdl;
        bool android_tailscale_endpoint = false;
    };

    struct WorkspaceRefreshOptions {
        std::string subscription_id;
        ProviderFormat format = ProviderFormat::auto_detect;
        std::int64_t now_ms = 0;
        std::optional<SubscriptionUserinfo> userinfo;
        bool allow_external_files = false;
    };

    struct WorkspaceRefreshResult {
        bool ok = false;
        std::size_t matched_nodes = 0;
        std::size_t added_nodes = 0;
        std::size_t removed_nodes = 0;
        std::size_t matched_groups = 0;
        std::size_t added_groups = 0;
        std::size_t removed_groups = 0;
        std::vector<std::string> removed_outbound_ids;
        std::vector<std::string> empty_group_ids;
        std::vector<std::string> broken_detour_ids;
        std::vector<std::string> quarantined_rule_ids;
        std::vector<WorkspaceDiagnostic> diagnostics;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
        std::string workspace_json;
    };

    struct SecretGcResult {
        std::size_t scanned = 0;
        std::size_t removed = 0;
        std::vector<std::string> removed_files;
        std::vector<std::string> errors;
    };

    struct WorkspaceShareExportResult {
        bool ok = false;
        std::string uri;
        std::size_t exported_count = 0;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
    };

    struct WorkspaceShareImportResult {
        bool ok = false;
        std::vector<std::string> imported_ids;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
        std::string workspace_json;
    };

    struct WorkspaceSyncSealResult {
        bool ok = false;
        std::int64_t revision = 0;
        std::int64_t updated_at_ms = 0;
        std::string blob_name = std::string(kWorkspaceSyncBlobV2);
        std::string envelope_sha256;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
        std::string envelope_json;
    };

    struct WorkspaceSyncOpenResult {
        bool ok = false;
        std::int64_t revision = 0;
        std::int64_t updated_at_ms = 0;
        std::string device_label;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
        std::vector<std::string> restored_secret_files;
        std::string workspace_json;
    };
}
