// Generated from plugins/plugins.toml by scripts/generate-protocol-manifest.py.
    inline auto Role::labels() const noexcept -> std::string_view {
        switch (roles) {
        case NX_INBOUND | NX_OUTBOUND: return "\"inbound\",\"outbound\"";
        case NX_OUTBOUND: return "\"outbound\"";
        case NX_OUTBOUND | NX_SERVICE: return "\"outbound\",\"service\"";
        case NX_SERVICE: return "\"service\"";
        case NX_ENDPOINT: return "\"endpoint\"";
        case NX_INBOUND: return "\"inbound\"";
        case NX_TRANSPORT: return "\"transport\"";
        default: std::unreachable();
        }
    }
    inline constexpr Role catalog[] = {
#if defined(MCPP_FEATURE_SOCKS5)
        {"socks5", "socks5", NX_INBOUND | NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_SNELL)
        {"snell", "snell", NX_INBOUND | NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_SHADOWTLS_PROXY)
        {"shadowtls", "shadowtls", NX_INBOUND | NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_SSH)
        {"ssh", "ssh", NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_TOR)
        {"tor", "tor", NX_OUTBOUND | NX_SERVICE},
#endif
#if defined(MCPP_FEATURE_DERP_SERVER)
        {"derp-server", "derp", NX_SERVICE},
#endif
#if defined(MCPP_FEATURE_REVERSE_TUNNEL)
        {"reverse-tunnel", "reversetunnel", NX_SERVICE},
#endif
#if defined(MCPP_FEATURE_SNTP)
        {"sntp", "sntp", NX_SERVICE},
#endif
#if defined(MCPP_FEATURE_SSMAPI)
        {"ssmapi", "ssmapi", NX_SERVICE},
#endif
#if defined(MCPP_FEATURE_OPENCONNECT)
        {"openconnect", "openconnect", NX_ENDPOINT},
#endif
#if defined(MCPP_FEATURE_WIREGUARD_OUTBOUND)
        {"wireguard", "wireguard", NX_ENDPOINT},
#endif
#if defined(MCPP_FEATURE_TAILSCALE)
        {"tailscale", "tailscale", NX_ENDPOINT},
#endif
#if defined(MCPP_FEATURE_NETBIRD)
        {"netbird", "netbird", NX_ENDPOINT},
#endif
#if defined(MCPP_FEATURE_OPENVPN)
        {"openvpn-client", "openvpn", NX_ENDPOINT},
#endif
#if defined(MCPP_FEATURE_OPENVPN)
        {"openvpn-server", "openvpn", NX_ENDPOINT},
#endif
#if defined(MCPP_FEATURE_MASQUE_IP_ENDPOINT)
        {"masque-client", "masque", NX_ENDPOINT, "masque-client"},
#endif
#if defined(MCPP_FEATURE_MASQUE_IP_SERVER)
        {"masque-server", "masque", NX_ENDPOINT, "masque-server"},
#endif
#if defined(MCPP_FEATURE_MASQUE_CLI) && defined(MCPP_FEATURE_MASQUE_OUTBOUND)
        {"masque", "masque", NX_INBOUND | NX_OUTBOUND},
#elif defined(MCPP_FEATURE_MASQUE_CLI)
        {"masque", "masque", NX_INBOUND},
#elif defined(MCPP_FEATURE_MASQUE_OUTBOUND)
        {"masque", "masque", NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_VLESS)
        {"vless", "vless", NX_INBOUND | NX_OUTBOUND},
#elif defined(MCPP_FEATURE_VLESS_CLIENT)
        {"vless", "vless", NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_GRPC) || defined(MCPP_FEATURE_GRPC_VLESS) || defined(MCPP_FEATURE_GRPC_VLESS_CLIENT)
        {"grpc", "grpc", NX_TRANSPORT},
#endif
#if defined(MCPP_FEATURE_ANYTLS) || defined(MCPP_FEATURE_ANYTLS_CLIENT) || defined(MCPP_FEATURE_TROJAN) || defined(MCPP_FEATURE_TROJAN_CLIENT) || defined(MCPP_FEATURE_VLESS) || defined(MCPP_FEATURE_VLESS_CLIENT)
        {"httpupgrade", "httpupgrade", NX_TRANSPORT},
#endif
#if defined(MCPP_FEATURE_ANYTLS) || defined(MCPP_FEATURE_ANYTLS_CLIENT) || defined(MCPP_FEATURE_DERP_SERVER) || defined(MCPP_FEATURE_NETBIRD) || defined(MCPP_FEATURE_TAILSCALE) || defined(MCPP_FEATURE_TROJAN) || defined(MCPP_FEATURE_TROJAN_CLIENT) || defined(MCPP_FEATURE_VLESS) || defined(MCPP_FEATURE_VLESS_CLIENT)
        {"websocket", "websocket", NX_TRANSPORT},
#endif
#if defined(MCPP_FEATURE_ANYTLS) || defined(MCPP_FEATURE_ANYTLS_CLIENT) || defined(MCPP_FEATURE_HY2_CLI) || defined(MCPP_FEATURE_HY2_CLIENT) || defined(MCPP_FEATURE_TROJAN) || defined(MCPP_FEATURE_TROJAN_CLIENT) || defined(MCPP_FEATURE_TUIC) || defined(MCPP_FEATURE_TUIC_CLIENT) || defined(MCPP_FEATURE_VLESS) || defined(MCPP_FEATURE_VLESS_CLIENT)
        {"finalmask", "finalmask", NX_TRANSPORT},
#endif
#if defined(MCPP_FEATURE_VLESS) || defined(MCPP_FEATURE_VLESS_CLIENT) || defined(MCPP_FEATURE_XHTTP_VLESS) || defined(MCPP_FEATURE_XHTTP_VLESS_CLIENT)
        {"reality", "reality", NX_TRANSPORT},
#endif
#if defined(MCPP_FEATURE_SS2022) || defined(MCPP_FEATURE_SS2022_CLIENT) || defined(MCPP_FEATURE_TROJAN) || defined(MCPP_FEATURE_TROJAN_CLIENT) || defined(MCPP_FEATURE_VLESS) || defined(MCPP_FEATURE_VLESS_CLIENT)
        {"smux", "smux", NX_TRANSPORT},
#endif
#if defined(MCPP_FEATURE_SS2022) || defined(MCPP_FEATURE_SS2022_CLIENT) || defined(MCPP_FEATURE_TROJAN) || defined(MCPP_FEATURE_TROJAN_CLIENT) || defined(MCPP_FEATURE_VLESS) || defined(MCPP_FEATURE_VLESS_CLIENT)
        {"h2mux", "h2mux", NX_TRANSPORT},
#endif
#if defined(MCPP_FEATURE_XHTTP_VLESS) || defined(MCPP_FEATURE_XHTTP_VLESS_CLIENT)
        {"xhttp", "xhttp", NX_TRANSPORT},
#endif
#if defined(MCPP_FEATURE_TROJAN)
        {"trojan", "trojan", NX_INBOUND | NX_OUTBOUND},
#elif defined(MCPP_FEATURE_TROJAN_CLIENT)
        {"trojan", "trojan", NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_ANYTLS)
        {"anytls", "anytls", NX_INBOUND | NX_OUTBOUND},
#elif defined(MCPP_FEATURE_ANYTLS_CLIENT)
        {"anytls", "anytls", NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_NAIVE)
        {"naive", "naive", NX_INBOUND | NX_OUTBOUND},
#elif defined(MCPP_FEATURE_NAIVE_CLIENT)
        {"naive", "naive", NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_TUIC)
        {"tuic", "tuic", NX_INBOUND | NX_OUTBOUND},
#elif defined(MCPP_FEATURE_TUIC_CLIENT)
        {"tuic", "tuic", NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_HY2_CLI)
        {"hysteria2", "hysteria2", NX_INBOUND | NX_OUTBOUND},
#elif defined(MCPP_FEATURE_HY2_CLIENT)
        {"hysteria2", "hysteria2", NX_OUTBOUND},
#endif
#if defined(MCPP_FEATURE_SS2022)
        {"shadowsocks", "shadowsocks", NX_INBOUND | NX_OUTBOUND},
#elif defined(MCPP_FEATURE_SS2022_CLIENT)
        {"shadowsocks", "shadowsocks", NX_OUTBOUND},
#endif
        {}
    };
