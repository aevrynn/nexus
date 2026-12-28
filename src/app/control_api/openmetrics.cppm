export module metrics;

import std;
import control_api.types;
import net.connect_stage;

export namespace metrics {
    namespace detail {
        auto escape_label(std::string_view input) -> std::string {
            std::string out;
            out.reserve(input.size());
            for (char c : input) {
                if (c == '\\') out += "\\\\";
                else if (c == '"') out += "\\\"";
                else if (c == '\n') out += "\\n";
                else if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
            }
            return out;
        }
    }

    [[nodiscard]] inline auto available() noexcept -> bool { return true; }

    // Renders strict OpenMetrics 1.0.0 text using strictly low-cardinality labels
    // (listener index, configured group/mode, fixed outcome enum). Never emits domains,
    // client IPs, ports, URLs, or free-form user strings as labels.
    [[nodiscard]] inline auto render_openmetrics(control_api::ControlSnapshot const& snap) -> std::string {
        std::string out;
        out.reserve(2048);

        out += "# HELP nexus_control_generation Current monotonic control/routing generation.\n";
        out += "# TYPE nexus_control_generation gauge\n";
        out += std::format("nexus_control_generation {}\n", snap.control_generation);

        out += "# HELP nexus_quic_excessive_load QUIC connections terminated by ngtcp2 excessive load limits.\n";
        out += "# TYPE nexus_quic_excessive_load counter\n";
        out += std::format("nexus_quic_excessive_load_total {}\n", snap.quic_excessive_load);
        out += "# HELP nexus_dns_detour_timeouts Plain DNS queries that timed out on a proxy detour.\n";
        out += "# TYPE nexus_dns_detour_timeouts counter\n";
        constexpr std::array<std::string_view, 3> stages{"connect", "send", "receive"};
        for (std::size_t i = 0; i < stages.size(); ++i)
            out += std::format("nexus_dns_detour_timeouts_total{{stage=\"{}\"}} {}\n", stages[i], snap.dns_detour_timeouts[i]);
        out += "# HELP nexus_dns_detour_connect_timeouts Proxy DNS tunnels with a waiter timeout during connection setup.\n";
        out += "# TYPE nexus_dns_detour_connect_timeouts counter\n";
        for (std::size_t i = 0; i < snap.dns_detour_connect_timeouts.size(); ++i)
            std::format_to(std::back_inserter(out), "nexus_dns_detour_connect_timeouts_total{{stage=\"{}\"}} {}\n",
                           net::connect_stage_names[i], snap.dns_detour_connect_timeouts[i]);

        auto emit_listener = [&](auto fn) {
            for (auto const& l : snap.listeners) out += fn(std::to_string(l.index), l);
            if (snap.endpoint_traffic) out += fn("endpoint", *snap.endpoint_traffic);
        };
        out += "# HELP nexus_active_sessions Currently active proxy sessions per listener.\n# TYPE nexus_active_sessions gauge\n";
        emit_listener([](std::string_view lbl, auto const& l) { return std::format("nexus_active_sessions{{listener=\"{}\"}} {}\n", lbl, l.active_sessions); });
        out += "# HELP nexus_traffic_upload_bytes Cumulative uploaded payload bytes per listener.\n# TYPE nexus_traffic_upload_bytes counter\n";
        emit_listener([](std::string_view lbl, auto const& l) { return std::format("nexus_traffic_upload_bytes_total{{listener=\"{}\"}} {}\n", lbl, l.upload_bytes); });
        out += "# HELP nexus_traffic_download_bytes Cumulative downloaded payload bytes per listener.\n# TYPE nexus_traffic_download_bytes counter\n";
        emit_listener([](std::string_view lbl, auto const& l) { return std::format("nexus_traffic_download_bytes_total{{listener=\"{}\"}} {}\n", lbl, l.download_bytes); });
        out += "# HELP nexus_traffic_direct_upload_bytes Cumulative direct-routed uploaded payload bytes per listener.\n# TYPE nexus_traffic_direct_upload_bytes counter\n";
        emit_listener([](std::string_view lbl, auto const& l) { return std::format("nexus_traffic_direct_upload_bytes_total{{listener=\"{}\"}} {}\n", lbl, l.direct_upload_bytes); });
        out += "# HELP nexus_traffic_direct_download_bytes Cumulative direct-routed downloaded payload bytes per listener.\n# TYPE nexus_traffic_direct_download_bytes counter\n";
        emit_listener([](std::string_view lbl, auto const& l) { return std::format("nexus_traffic_direct_download_bytes_total{{listener=\"{}\"}} {}\n", lbl, l.direct_download_bytes); });
        out += "# HELP nexus_traffic_proxy_upload_bytes Cumulative proxy-routed uploaded payload bytes per listener.\n# TYPE nexus_traffic_proxy_upload_bytes counter\n";
        emit_listener([](std::string_view lbl, auto const& l) { return std::format("nexus_traffic_proxy_upload_bytes_total{{listener=\"{}\"}} {}\n", lbl, l.proxy_upload_bytes); });
        out += "# HELP nexus_traffic_proxy_download_bytes Cumulative proxy-routed downloaded payload bytes per listener.\n# TYPE nexus_traffic_proxy_download_bytes counter\n";
        emit_listener([](std::string_view lbl, auto const& l) { return std::format("nexus_traffic_proxy_download_bytes_total{{listener=\"{}\"}} {}\n", lbl, l.proxy_download_bytes); });

        out += "# HELP nexus_outbound_group_members_up Number of healthy members in each outbound group.\n";
        out += "# TYPE nexus_outbound_group_members_up gauge\n";
        out += "# HELP nexus_outbound_group_override Whether an automatic group is manually overridden.\n";
        out += "# TYPE nexus_outbound_group_override gauge\n";
        for (auto const& g : snap.groups) {
            std::size_t up = 0;
            for (auto const& m : g.members) {
                if (m.state == "up") ++up;
            }
            auto gname = detail::escape_label(g.name);
            auto gmode = detail::escape_label(g.mode);
            out += std::format("nexus_outbound_group_members_up{{group=\"{}\",mode=\"{}\"}} {}\n", gname, gmode, up);
            out += std::format("nexus_outbound_group_override{{group=\"{}\",mode=\"{}\"}} {}\n",
                gname, gmode, g.manual_override ? 1 : 0);
        }

        out += "# HELP nexus_control_requests Total control requests by outcome.\n";
        out += "# TYPE nexus_control_requests counter\n";
        out += std::format("nexus_control_requests_total{{outcome=\"authorized\"}} {}\n", snap.authorized_requests);
        out += std::format("nexus_control_requests_total{{outcome=\"unauthorized\"}} {}\n", snap.unauthorized_requests);
        out += std::format("nexus_control_requests_total{{outcome=\"expired\"}} {}\n", snap.expired_requests);

        out += "# EOF\n";
        return out;
    }
}
