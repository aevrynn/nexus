export module control_api.http_capabilities;
import std;
import control_api.types;
import control_api.http_connection_json;
#ifdef NEXUS_PROTOCOL_MODULES
import relay.module_loader;
#endif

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
        [[maybe_unused]] constexpr auto both = "\"inbound\",\"outbound\"", endpoint = "\"endpoint\"", service = "\"service\"";
        add("direct", outbound);
        add("block", outbound);
        add("socks5", both);
        add("http-connect", outbound);
        add("mixed", in);
        add("http", in);
        add("fixed-tcp", in);
        add("fixed-udp", in);
#ifdef __linux__
        add("redirect", in);
        add("tproxy", in);
#endif
#ifdef MCPP_FEATURE_TUN_INBOUND
        add("tun", in);
#endif
#ifdef NEXUS_PROTOCOL_MODULES
#define NX_MODULE(name) name, relay::module_status<name>()
#else
#define NX_MODULE(name) name, "builtin"
#endif
#ifdef MCPP_FEATURE_SNELL
        add("snell", both, NX_MODULE("snell"));
#endif
#ifdef MCPP_FEATURE_SHADOWTLS_PROXY
        add("shadowtls", both, NX_MODULE("shadowtls"));
#endif
#ifdef MCPP_FEATURE_SSH
        add("ssh", outbound, NX_MODULE("ssh"));
#endif
#ifdef MCPP_FEATURE_TOR
        add("tor", service, NX_MODULE("tor"));
#endif
#ifdef MCPP_FEATURE_DERP_SERVER
        add("derp-server", service, NX_MODULE("derp"));
#endif
#ifdef MCPP_FEATURE_OPENCONNECT
        add("openconnect", endpoint, NX_MODULE("openconnect"));
#endif
#ifdef MCPP_FEATURE_WIREGUARD_OUTBOUND
        add("wireguard", endpoint, NX_MODULE("wireguard"));
#endif
#ifdef MCPP_FEATURE_TAILSCALE_OUTBOUND
        add("tailscale", endpoint, NX_MODULE("tailscale"));
#endif
#ifdef MCPP_FEATURE_OPENVPN
        add("openvpn-client", endpoint, NX_MODULE("openvpn"));
#ifndef NEXUS_CLIENT_ONLY
        add("openvpn-server", endpoint, NX_MODULE("openvpn"));
#endif
#endif
#ifdef MCPP_FEATURE_MASQUE_IP_ENDPOINT
        add("masque-client", endpoint, NX_MODULE("masque"));
#endif
#ifdef MCPP_FEATURE_MASQUE_IP_SERVER
        add("masque-server", endpoint, NX_MODULE("masque"));
#endif
#if defined(MCPP_FEATURE_MASQUE_CLI) && defined(MCPP_FEATURE_MASQUE_OUTBOUND)
        add("masque", both, NX_MODULE("masque"));
#elif defined(MCPP_FEATURE_MASQUE_CLI)
        add("masque", in, NX_MODULE("masque"));
#elif defined(MCPP_FEATURE_MASQUE_OUTBOUND)
        add("masque", outbound, NX_MODULE("masque"));
#endif
#ifdef MCPP_FEATURE_VLESS
        add("vless", both, NX_MODULE("vless"));
#elif defined(MCPP_FEATURE_VLESS_CLIENT)
        add("vless", outbound, NX_MODULE("vless"));
#endif
#ifdef MCPP_FEATURE_TROJAN
        add("trojan", both, NX_MODULE("trojan"));
#elif defined(MCPP_FEATURE_TROJAN_CLIENT)
        add("trojan", outbound, NX_MODULE("trojan"));
#endif
#ifdef MCPP_FEATURE_ANYTLS
        add("anytls", both, NX_MODULE("anytls"));
#elif defined(MCPP_FEATURE_ANYTLS_CLIENT)
        add("anytls", outbound, NX_MODULE("anytls"));
#endif
#ifdef MCPP_FEATURE_NAIVE
        add("naive", both, NX_MODULE("naive"));
#elif defined(MCPP_FEATURE_NAIVE_CLIENT)
        add("naive", outbound, NX_MODULE("naive"));
#endif
#ifdef MCPP_FEATURE_TUIC
        add("tuic", both, NX_MODULE("tuic"));
#elif defined(MCPP_FEATURE_TUIC_CLIENT)
        add("tuic", outbound, NX_MODULE("tuic"));
#endif
#ifdef MCPP_FEATURE_HY2_CLI
        add("hysteria2", both, NX_MODULE("hysteria2"));
#elif defined(MCPP_FEATURE_HY2_CLIENT)
        add("hysteria2", outbound, NX_MODULE("hysteria2"));
#endif
#ifdef MCPP_FEATURE_SS2022
        add("shadowsocks", both, NX_MODULE("shadowsocks"));
#elif defined(MCPP_FEATURE_SS2022_CLIENT)
        add("shadowsocks", outbound, NX_MODULE("shadowsocks"));
#endif
#undef NX_MODULE
        out += "]}\n";
        return out;
    }
}
