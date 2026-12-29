export module metrics;

import std;
import relay.tun_tcp_resets;
import control_api.types;
import net.connect_stage;

export namespace metrics {
    namespace detail {
        auto append_label(std::string& out, std::string_view input) -> void {
            for (char c : input) {
                if (c == '\\') out += "\\\\";
                else if (c == '"') out += "\\\"";
                else if (c == '\n') out += "\\n";
                else if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
            }
        }
    }

    [[nodiscard]] inline auto available() noexcept -> bool { return true; }

    // Renders strict OpenMetrics 1.0.0 text using strictly low-cardinality labels
    // (listener index, configured group/mode, fixed outcome enum). Never emits domains,
    // client IPs, ports, URLs, or free-form user strings as labels.
    [[nodiscard]] auto render_openmetrics(control_api::ControlSnapshot const& snap) -> std::string {
        std::string out;
        out.reserve(4096);
        auto append_number = [&](std::uint64_t value) {
            char digits[std::numeric_limits<std::uint64_t>::digits10 + 1];
            auto end = std::to_chars(std::begin(digits), std::end(digits), value).ptr;
            out.append(digits, end);
        };
        auto sample = [&](std::string_view prefix, std::uint64_t value) {
            out.append(prefix);
            append_number(value);
            out.push_back('\n');
        };

        out += "# HELP nexus_control_generation Current monotonic control/routing generation.\n";
        out += "# TYPE nexus_control_generation gauge\n";
        sample("nexus_control_generation ", snap.control_generation);

        out += "# HELP nexus_quic_excessive_load QUIC connections terminated by ngtcp2 excessive load limits.\n";
        out += "# TYPE nexus_quic_excessive_load counter\n";
        sample("nexus_quic_excessive_load_total ", snap.quic_excessive_load);
        out += "# HELP nexus_dns_detour_timeouts Plain DNS queries that timed out on a proxy detour.\n";
        out += "# TYPE nexus_dns_detour_timeouts counter\n";
        constexpr std::array<std::string_view, 3> stages{"connect", "send", "receive"};
        for (std::size_t i = 0; i < stages.size(); ++i) {
            out.append("nexus_dns_detour_timeouts_total{stage=\"").append(stages[i]);
            sample("\"} ", snap.dns_detour_timeouts[i]);
        }
        out += "# HELP nexus_dns_detour_connect_timeouts Proxy DNS tunnels with a waiter timeout during connection setup.\n";
        out += "# TYPE nexus_dns_detour_connect_timeouts counter\n";
        for (std::size_t i = 0; i < snap.dns_detour_connect_timeouts.size(); ++i) {
            out.append("nexus_dns_detour_connect_timeouts_total{stage=\"").append(net::connect_stage_names[i]);
            sample("\"} ", snap.dns_detour_connect_timeouts[i]);
        }

        out += "# HELP nexus_tun_tcp_resets Local TCP resets accepted by the TUN stack.\n";
        out += "# TYPE nexus_tun_tcp_resets counter\n";
        for (std::size_t i = 0; i < snap.tun_tcp_resets.size(); ++i) {
            out.append("nexus_tun_tcp_resets_total{reason=\"").append(relay::tcp_reset_reason_names[i]);
            sample("\"} ", snap.tun_tcp_resets[i]);
        }

        using Listener = control_api::ListenerMetric;
        auto emit_listener = [&](std::string_view prefix, std::uint64_t (*value)(Listener const&)) {
            for (auto const& l : snap.listeners) {
                out += prefix;
                append_number(l.index);
                sample("\"} ", value(l));
            }
            if (snap.endpoint_traffic) {
                auto const& l = *snap.endpoint_traffic;
                out.append(prefix);
                sample("endpoint\"} ", value(l));
            }
        };
        out += "# HELP nexus_active_sessions Currently active proxy sessions per listener.\n# TYPE nexus_active_sessions gauge\n";
        emit_listener("nexus_active_sessions{listener=\"",
            [](Listener const& listener) -> std::uint64_t { return listener.active_sessions; });
        out += "# HELP nexus_traffic_upload_bytes Cumulative uploaded payload bytes per listener.\n# TYPE nexus_traffic_upload_bytes counter\n";
        emit_listener("nexus_traffic_upload_bytes_total{listener=\"",
            [](Listener const& listener) -> std::uint64_t { return listener.upload_bytes; });
        out += "# HELP nexus_traffic_download_bytes Cumulative downloaded payload bytes per listener.\n# TYPE nexus_traffic_download_bytes counter\n";
        emit_listener("nexus_traffic_download_bytes_total{listener=\"",
            [](Listener const& listener) -> std::uint64_t { return listener.download_bytes; });
        out += "# HELP nexus_traffic_direct_upload_bytes Cumulative direct-routed uploaded payload bytes per listener.\n# TYPE nexus_traffic_direct_upload_bytes counter\n";
        emit_listener("nexus_traffic_direct_upload_bytes_total{listener=\"",
            [](Listener const& listener) -> std::uint64_t { return listener.direct_upload_bytes; });
        out += "# HELP nexus_traffic_direct_download_bytes Cumulative direct-routed downloaded payload bytes per listener.\n# TYPE nexus_traffic_direct_download_bytes counter\n";
        emit_listener("nexus_traffic_direct_download_bytes_total{listener=\"",
            [](Listener const& listener) -> std::uint64_t { return listener.direct_download_bytes; });
        out += "# HELP nexus_traffic_proxy_upload_bytes Cumulative proxy-routed uploaded payload bytes per listener.\n# TYPE nexus_traffic_proxy_upload_bytes counter\n";
        emit_listener("nexus_traffic_proxy_upload_bytes_total{listener=\"",
            [](Listener const& listener) -> std::uint64_t { return listener.proxy_upload_bytes; });
        out += "# HELP nexus_traffic_proxy_download_bytes Cumulative proxy-routed downloaded payload bytes per listener.\n# TYPE nexus_traffic_proxy_download_bytes counter\n";
        emit_listener("nexus_traffic_proxy_download_bytes_total{listener=\"",
            [](Listener const& listener) -> std::uint64_t { return listener.proxy_download_bytes; });

        out += "# HELP nexus_outbound_group_members_up Number of healthy members in each outbound group.\n";
        out += "# TYPE nexus_outbound_group_members_up gauge\n";
        out += "# HELP nexus_outbound_group_override Whether an automatic group is manually overridden.\n";
        out += "# TYPE nexus_outbound_group_override gauge\n";
        std::string labels;
        for (auto const& g : snap.groups) {
            auto up = g.members.empty() ? g.members_up : std::size_t{0};
            for (auto const& m : g.members) if (m.state == "up") ++up;
            labels.assign("{group=\"");
            detail::append_label(labels, g.name);
            labels += "\",mode=\"";
            detail::append_label(labels, g.mode);
            labels += "\"} ";
            out += "nexus_outbound_group_members_up";
            sample(labels, up);
            out += "nexus_outbound_group_override";
            sample(labels, g.manual_override ? 1 : 0);
        }

        out += "# HELP nexus_control_requests Total control requests by outcome.\n";
        out += "# TYPE nexus_control_requests counter\n";
        sample("nexus_control_requests_total{outcome=\"authorized\"} ", snap.authorized_requests);
        sample("nexus_control_requests_total{outcome=\"unauthorized\"} ", snap.unauthorized_requests);
        sample("nexus_control_requests_total{outcome=\"expired\"} ", snap.expired_requests);

        out += "# EOF\n";
        return out;
    }
}
