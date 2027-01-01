export module desktop.workspace_models;

import std;

export namespace desktop {
    inline constexpr std::string_view kCanonicalProxyGroupId = "grp_proxy";
    inline constexpr std::string_view kCanonicalProxyGroupTag = "proxy";

    struct TlsConfig {
        bool enabled = true;
        std::string sni;
        std::string fingerprint;
        std::string key_exchange;
        std::string ca_pem;
        std::vector<std::string> alpn;
        std::string client_cert_pem;
        std::string client_key_pem;
        std::vector<std::string> cert_sha256;
        std::string reality_public_key;
        std::string reality_short_id;
        std::string reality_mldsa65_verify;
        std::string ech_mode;
        std::string ech_config;
        std::string ech_query_server_name;
        bool fragment = false;
        bool record_fragment = false;
    };

    struct TransportConfig {
        std::string type;
        std::string host;
        std::string path;
        std::string service_name;
        std::string authority;
        std::string xhttp_mode;
        std::string xhttp_protocol;
        std::vector<std::pair<std::string, std::string>> headers;
        std::int64_t max_early_data = 0;
        std::string early_data_header_name;
        std::int64_t grpc_idle_timeout_ms = 0;
        std::int64_t grpc_ping_timeout_ms = 0;
        bool grpc_permit_without_stream = false;
    };

    struct MultiplexConfig {
        bool enabled = false;
        std::string protocol = "smux-v2";
        std::int64_t max_connections = 0;
        bool padding = false;
    };

    struct WireGuardPeerConfig {
        std::string server;
        std::uint16_t port = 0;
        std::string public_key;
        std::string preshared_key;
        std::vector<std::string> allowed_ips;
        std::string reserved;
        std::uint16_t keepalive_s = 0;
        auto operator==(WireGuardPeerConfig const&) const -> bool = default;
    };

    struct OvpnPullFilter {
        std::string action; // "accept" | "ignore" | "reject"
        std::string prefix;
        auto operator==(OvpnPullFilter const&) const -> bool = default;
    };

    struct NodeExtraConfig {
        std::string hy2_ports;
        std::int64_t hy2_hop_interval_ms = 0;
        std::int64_t hy2_up_mbps = 0;
        std::int64_t hy2_down_mbps = 0;
        std::string hy2_salamander_password;
        std::string tuic_congestion_control;
        bool tuic_udp_over_stream = false;
        std::string wg_peer_public_key;
        std::string wg_preshared_key;
        std::vector<std::string> wg_local_addresses;
        std::string wg_reserved;
        std::int64_t wg_mtu = 1420;
        std::uint16_t wg_keepalive_s = 0;
        std::uint16_t wg_listen_port = 0;
        std::vector<WireGuardPeerConfig> wg_peers;
        std::string masque_mode;
        std::string masque_path;
        std::vector<std::string> masque_local_addresses;
        std::string masque_authority;
        std::int64_t masque_version = 3;
        bool masque_disable_version_fallback = false;
        std::string masque_remote_public_key;
        std::vector<std::string> masque_advertise_routes;
        std::int64_t masque_mtu = 0;
        std::string naive_protocol;
        std::int64_t snell_version = 4;
        std::string snell_mode;
        std::string snell_obfs;
        std::string snell_obfs_host;
        std::string snell_obfs_uri;
        std::string snell_userkey;
        bool snell_reuse = false;
        bool snell_udp = true;
        bool shadowtls_strict_tls13 = true;
        std::vector<std::string> ssh_host_key_sha256;
        std::string ssh_private_key_passphrase, ssh_client_version;
        // Shared L3 endpoint options
        bool endpoint_system = false;
        std::string endpoint_interface_name;
        bool endpoint_on_demand = false;
        std::uint32_t l3_idle_timeout_s = 0;
        // Tailscale L3 endpoint
        std::string ts_control_url;
        std::string ts_auth_key;
        std::string ts_state_dir;
        std::string nb_control_url;
        std::string nb_setup_key;
        std::string nb_state_dir;
        std::string nb_hostname;
        std::string nb_exit_node;
        std::string nb_relay_detour;
        std::string ts_hostname;
        bool ts_ephemeral = false;
        bool ts_accept_routes = false;
        std::string ts_exit_node;
        bool ts_exit_node_allow_lan = false;
        std::vector<std::string> ts_advertise_routes;
        // OpenVPN client L3 endpoint
        std::string ovpn_transport = "udp";
        std::string ovpn_cipher;
        std::vector<std::string> ovpn_data_ciphers;
        std::string ovpn_tls_auth_mode;
        std::string ovpn_static_key_pem;
        std::optional<std::int64_t> ovpn_key_direction;
        bool ovpn_tls_auth_sha1 = false;
        bool ovpn_remote_random = false;
        std::int64_t ovpn_mtu = 0;
        std::int64_t ovpn_mss_fix = 0;
        bool ovpn_route_no_pull = false;
        std::int64_t ovpn_reneg_sec = 0;
        std::uint64_t ovpn_reneg_bytes = 0;
        std::uint64_t ovpn_reneg_pkts = 0;
        std::int64_t ovpn_keepalive_s = 0;
        std::int64_t ovpn_keepalive_timeout_s = 0;
        std::int64_t ovpn_explicit_exit_notify = 0;
        std::vector<std::string> ovpn_remotes;
        std::vector<OvpnPullFilter> ovpn_pull_filters;
        // OpenConnect L3 endpoint
        std::string oc_group;
        std::string oc_cookie;
        std::string oc_token_mode;
        std::string oc_token_secret;
        bool oc_dtls = true;
        std::string oc_user_agent;
        std::int64_t oc_mtu = 0;
        std::string finalmask_type;
        std::string finalmask_param;

        auto operator==(NodeExtraConfig const&) const -> bool = default;
    };

    struct NodeConfig {
        std::string protocol;
        std::string server;
        std::int64_t port = 443;
        std::string username;
        std::string password;
        std::string method;
        std::string flow;
        std::string encryption;
        std::string packet_encoding;
        TlsConfig tls;
        TransportConfig transport;
        MultiplexConfig multiplex;
        NodeExtraConfig extra;
    };

    // 1. Leaf physical dialer only (native leaf-only detour_target, collision-free immutable tag).
    struct OutboundItem {
        std::string id;
        std::string tag;
        std::string name;
        std::string subscription_id;
        std::string kind = "protocol"; // "protocol" | "custom_kdl"
        NodeConfig node;
        std::string custom_kdl;
        std::string detour_target; // TargetRef -> leaf outbound id only
        bool detour_broken = false;
        bool pinned = false;
        std::int64_t sort_order = 0;
    };

    // 2. Outbound group (1:1 with Core OutboundSelector).
    struct GroupFilter {
        std::string subscription_id; // "*" | "manual" | <sub_id>
        std::string include_regex;
        std::string exclude_regex;
        auto operator==(GroupFilter const&) const -> bool = default;
    };

    struct GroupProbe {
        std::string url = "https://www.gstatic.com/generate_204";
        std::int64_t interval_ms = 180000;
        std::int64_t timeout_ms = 5000;
        std::int64_t tolerance_ms = 50;
        std::int64_t concurrency = 8;
        std::int64_t idle_timeout_ms = 1800000;
        std::string expected_status;
        auto operator==(GroupProbe const&) const -> bool = default;
    };

    struct GroupItem {
        std::string id;
        std::string tag;
        std::string name;
        std::string source_name;
        std::string mode = "selector"; // "selector" | "url-test" | "fallback" | "load-balance"
        std::string subscription_id;
        std::vector<std::string> static_members; // TargetRef[]
        std::vector<GroupFilter> filters;
        GroupProbe probe;
        bool interrupt_exist_connections = false;
        std::string selected_target; // TargetRef
    };

    // 3. Subscriptions ("node_list" | "full_config").
    struct SubscriptionUsage {
        std::int64_t upload_bytes = 0;
        std::int64_t download_bytes = 0;
        std::int64_t total_bytes = 0;
        std::int64_t expire_unix_sec = 0;
        std::string profile_title;
    };

    struct SubscriptionItem {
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
        std::vector<std::pair<std::string, std::string>> request_headers;
        SubscriptionUsage usage;
        std::int64_t updated_at_ms = 0;
    };

    // 4. Routing schemes (orthogonal to Core Rule | Global | Direct mode).
    struct RoutingRule {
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
        bool tls_fragment = false;
        std::string predicate_groups_json;
        std::string or_branches_json;
    };

    struct RoutingScheme {
        std::string id;
        std::string name;
        std::string source_subscription_id;
        std::string domain_strategy = "as-is"; // "as-is" | "ip-if-non-match" | "ip-on-demand"
        std::string default_target = "grp_proxy"; // TargetRef
        std::vector<RoutingRule> rules;
    };

    // 5. DNS + Rule-Sets (3 dead SimpleDNS toggles removed; detour_target added).
    struct DnsServerEntry {
        std::string tag;
        std::string address;
        std::string detour_target;
        std::vector<std::string> domains;
        std::vector<std::string> rule_sets;
    };

    struct SimpleDnsConfig {
        std::string bootstrap_dns = "223.5.5.5";
        std::vector<std::string> direct_dns{"https://223.5.5.5/dns-query"};
        std::vector<std::string> remote_dns{"https://1.1.1.1/dns-query"};
        std::string remote_detour_target = "grp_proxy";
        std::vector<DnsServerEntry> custom_servers;
        bool fake_ip_enabled = false;
        std::string fake_ip_v4_pool = "198.18.0.0/16";
        std::string fake_ip_v6_pool = "2001:2::/48";
        bool block_aaaa = false;
        bool block_svcb_https = false;
        std::int64_t serve_stale_seconds = 0;
        bool use_system_hosts = true;
        std::vector<std::pair<std::string, std::string>> hosts;
        std::string strategy = "prefer_ipv4";
    };

    struct DnsConfig {
        std::string mode = "simple"; // "simple" | "raw_kdl"
        SimpleDnsConfig simple;
        std::string raw_kdl;
    };

    struct RuleSetAsset {
        std::string tag;
        std::string source_type = "local"; // "local" | "remote"
        std::string format = "nxmm"; // "nxmm" | "srs" | "beve" | "kdl" | "domain-list" | "ipcidr-list"
        std::string path;
        std::string url;
        std::string sha256;
        std::string http_client;
        std::string source_subscription_id;
        std::int64_t update_interval_ms = 3600000;
    };

    struct HttpClientConfig {
        std::string tag;
        std::string detour_target = "direct";
        std::string domain_resolver;
        std::string ca_file;
        std::string source_subscription_id;
        auto operator==(HttpClientConfig const&) const -> bool = default;
    };

    // 6. Raw KDL configs (Settings -> Advanced only; forbidden in nexus://share/v1/).
    struct RawConfigItem {
        std::string id;
        std::string name;
        std::string subscription_id;
        bool untrusted = false;
        bool override_dns = false;
        std::string kdl;
    };

    struct WorkspaceDocument {
        std::int64_t schema_version = 2;
        std::int64_t revision = 0;
        std::int64_t updated_at_ms = 0;
        std::string active_config_mode = "workspace"; // "workspace" | "raw_config:<id>"
        std::string active_routing_scheme_id;
        std::vector<OutboundItem> outbounds;
        std::vector<GroupItem> groups;
        std::vector<SubscriptionItem> subscriptions;
        std::vector<RoutingScheme> routing_schemes;
        DnsConfig dns;
        std::vector<RuleSetAsset> rule_sets;
        std::vector<HttpClientConfig> http_clients;
        std::string default_http_client;
        std::vector<RawConfigItem> raw_configs;
    };
}
