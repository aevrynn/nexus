export module control_api.types;

import std;
import relay.tun_tcp_resets;
import net.connect_stage;

export namespace control_api {
    enum class SnapshotFields : std::uint32_t {
        none = 0,
        meta = 1u << 0,
        listeners = 1u << 1,
        connections = 1u << 2,
        groups = 1u << 3,
        rules = 1u << 4,
        endpoints = 1u << 5,
        outbound_traffic = 1u << 6,
        metrics = 1u << 7,
        diagnostics = 1u << 8,
        all = (1u << 9) - 1,
    };

    [[nodiscard]] constexpr auto operator|(SnapshotFields a, SnapshotFields b) noexcept -> SnapshotFields {
        return static_cast<SnapshotFields>(static_cast<std::uint32_t>(a) | static_cast<std::uint32_t>(b));
    }

    [[nodiscard]] constexpr auto has_field(SnapshotFields mask, SnapshotFields bit) noexcept -> bool {
        return (static_cast<std::uint32_t>(mask) & static_cast<std::uint32_t>(bit)) != 0;
    }

    struct ListenerMetric {
        std::size_t index = 0;
        std::uint16_t port = 0;
        std::size_t active_sessions = 0;
        std::uint64_t upload_bytes = 0;
        std::uint64_t download_bytes = 0;
        std::uint64_t direct_upload_bytes = 0;
        std::uint64_t direct_download_bytes = 0;
        std::uint64_t proxy_upload_bytes = 0;
        std::uint64_t proxy_download_bytes = 0;
    };

    struct GroupMemberMetric {
        std::string name;
        std::string state;
        std::optional<std::uint32_t> latency_ms;
        std::optional<std::uint32_t> ewma_ms;
        std::optional<std::uint16_t> last_status;
        bool breaker_open = false;
        std::string display_name;
        std::string type;
        std::string protocol;
        std::string kind;
        std::optional<int> version;
        std::optional<bool> system;
        std::string interface_name;
    };

    struct EndpointPaths {
        std::uint64_t generation;
        std::uint32_t direct, peer_relay, infrastructure_relay, unavailable;
    };

    struct EndpointStatusMetric {
        std::string name;
        std::string display_name;
        std::string type;
        std::string state;
        std::string role;
        bool system = false;
        std::string interface_name;
        std::optional<std::uint32_t> latency_ms;
        std::optional<std::uint32_t> peers;
        std::optional<EndpointPaths> paths;
        std::vector<std::string> addresses;
        std::string detail;
        bool needs_login = false;
        std::string auth_url;
        std::optional<std::uint64_t> network_revision;
        std::vector<std::string> actions, exits;
        std::string selected_exit;
        bool pending = false;
    };

    struct GroupMetric {
        std::string name;
        std::string mode;
        std::string selected;
        bool manual_override = false;
        std::vector<GroupMemberMetric> members;
        std::string display_name;
        std::string selected_display_name;
        std::string selected_udp;
        std::string selected_udp_display_name;
        // A metrics-only snapshot counts healthy members without storing rows.
        std::size_t members_up = 0;
    };

    struct ConnectionMetric {
        std::uint64_t id = 0;
        std::size_t listener = 0;
        std::string protocol;
        std::string path;
        std::uint16_t destination_port = 0;
        std::uint64_t upload_bytes = 0;
        std::uint64_t download_bytes = 0;
        std::uint64_t direct_upload_bytes = 0;
        std::uint64_t direct_download_bytes = 0;
        std::uint64_t proxy_upload_bytes = 0;
        std::uint64_t proxy_download_bytes = 0;
        std::string inbound;
        std::string source;
        std::string target;
        std::string outbound;
        std::string route_mode;
        std::string route_rule;
        std::string process_path;
        std::optional<std::uint32_t> source_uid;
        std::uint64_t duration_ms = 0;
        bool can_close = false, upload_only = false;
        std::string outbound_display_name;
    };

    struct RuleMetric {
        std::size_t index = 0;
        std::string type;
        std::string action;
        std::string target;
        std::string summary;
        std::string target_display_name;
    };

    struct ComponentHealth {
        std::string state = "disabled";
        bool healthy = true;
        std::size_t count = 0;
        std::string detail;
    };

    struct RuntimeComponents {
        ComponentHealth listeners{.state = "running", .healthy = true, .count = 0, .detail = {}};
        ComponentHealth dns{.state = "disabled", .healthy = true, .count = 0, .detail = {}};
        ComponentHealth tun{.state = "disabled", .healthy = true, .count = 0, .detail = {}};
        ComponentHealth endpoints{.state = "disabled", .healthy = true, .count = 0, .detail = {}};
    };

    struct ReloadSummary {
        std::uint64_t last_operation_id = 0;
        std::string last_state;
        bool restart_required = false;
        std::vector<std::string> restart_reasons;
    };

    struct OutboundTrafficMetric {
        std::string tag;
        std::uint64_t upload, download;
    };

    struct ControlSnapshot {
        std::string instance;
        unsigned workers = 1;
        std::uint64_t control_generation = 1;
        std::uint64_t groups_version = 0;
        std::uint64_t authorized_requests = 0;
        std::uint64_t unauthorized_requests = 0;
        std::uint64_t expired_requests = 0;
        std::uint64_t reply_failed = 0;
        std::uint64_t quic_excessive_load = 0;
        relay::TcpResetCounts tun_tcp_resets{};
        std::array<std::uint64_t, 3> dns_detour_timeouts{};
        std::array<std::uint64_t, net::connect_stage_names.size()> dns_detour_connect_timeouts{};
        std::vector<ListenerMetric> listeners;
        std::vector<OutboundTrafficMetric> outbound_traffic;
        std::optional<ListenerMetric> endpoint_traffic;
        std::vector<GroupMetric> groups;
        std::vector<ConnectionMetric> connections;
        std::vector<RuleMetric> rules;
        std::vector<EndpointStatusMetric> endpoints;
        std::string route_mode = "rule";
        std::string global_outbound;
        std::string global_outbound_display_name;
        RuntimeComponents components{};
        ReloadSummary reload{};
    };
}
