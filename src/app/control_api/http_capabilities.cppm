export module control_api.http_capabilities;
import std;
import platform.platform_defaults;
import control_api.types;
import control_api.http_connection_json;
import app.protocol_catalog;

export namespace control_api::http_detail {
    // Use the KDL type names, including distinct endpoint variants.
    auto render_capabilities_json(ControlSnapshot const& snap) -> std::string {
        std::string out;
        out.reserve(3200);
        append_json_text(out, "{\"instance\":", snap.instance);
        append_json_number(out, ",\"control_generation\":\"", snap.control_generation);
        out += "\",\"protocols\":[";
        auto add = [&](std::string_view type, std::string_view roles,
                       std::string_view module = {}, std::string_view state = "builtin") {
            if (out.back() != '[') out.push_back(',');
            append_json_text(out, "{\"type\":", type);
            out += ",\"roles\":[";
            out += roles;
            out += ']';
            if (!module.empty()) append_json_text(out, ",\"module\":", module);
            append_json_text(out, ",\"state\":", state);
            out += '}';
        };
        constexpr auto in = "\"inbound\"", outbound = "\"outbound\"";
        constexpr auto both = "\"inbound\",\"outbound\"";
        add("direct", outbound);
        add("block", outbound);
        add("socks5", both);
        add("http-connect", outbound);
        add("mixed", in);
        add("http", in);
        add("fixed-tcp", in);
        add("fixed-udp", in);
        if constexpr (platform::host_os_name() == "linux" || platform::host_os_name() == "android") {
            add("redirect", in);
            add("tproxy", in);
        }
#ifdef MCPP_FEATURE_TUN_INBOUND
        add("tun", in);
#endif
        for (auto const& role : protocols::roles)
            add(role.type, role.labels(), role.module, role.state());
        out += "]}\n";
        return out;
    }
}
