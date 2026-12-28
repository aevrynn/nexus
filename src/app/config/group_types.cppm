// Outbound group & HTTP control configuration types for config module.
export module config.group_types;
import std;

export namespace config {
    enum class OutboundGroupMode { select, fallback, url_test, load_balance };
    enum class OutboundProbeMode { http, http_reuse, h2_ping };
    [[nodiscard]] constexpr auto outbound_probe_mode(std::string_view value) noexcept -> std::optional<OutboundProbeMode> {
        if (value == "http") return OutboundProbeMode::http;
        if (value == "http-reuse") return OutboundProbeMode::http_reuse;
        if (value == "h2-ping") return OutboundProbeMode::h2_ping;
        return {};
    }
    struct OutboundStatusRange {
        std::uint16_t low = 200;
        std::uint16_t high = 299;
        auto operator==(OutboundStatusRange const&) const -> bool = default;
    };
    struct OutboundProbeSettings {
        std::string url;
        OutboundProbeMode mode = OutboundProbeMode::http;
        std::uint32_t interval_ms = 180000, timeout_ms = 5000, tolerance_ms = 50, idle_timeout_ms = 1800000;
        std::uint16_t probe_concurrency = 4;
        std::vector<OutboundStatusRange> expected_status;
        std::string ca_file;
        std::string server_name;
        auto operator==(OutboundProbeSettings const&) const -> bool = default;
    };
    struct OutboundSelector {
        OutboundGroupMode mode = OutboundGroupMode::select;
        OutboundProbeSettings probe;
        bool uses_probe = false, uses_balance = false, uses_split_udp = false, interrupt_exist_connections = false;
        std::string name;
        std::vector<std::string> members;
        std::vector<std::string> use_providers;
        std::string selected;
        std::string selected_leaf;
        std::string selected_udp;
        std::string selected_udp_leaf;
    };
    struct ControlHttpConfig {
        std::string host;
        std::uint16_t port = 0;
        std::string bearer_token_file;
        bool metrics = false;
        bool ipv6 = false;
        std::string dashboard_root;
        std::vector<std::string> cors_allow_origins;
        std::size_t max_connections_per_page = 4096;
        std::size_t max_total_out_bytes = 256ull * 1024u * 1024u;
        std::size_t max_peer_out_bytes = 16ull * 1024u * 1024u;
        auto operator==(ControlHttpConfig const&) const -> bool = default;
    };
}
