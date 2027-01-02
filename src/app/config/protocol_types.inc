// Generated from plugins/plugins.toml by scripts/generate-protocol-manifest.py.
        static constexpr std::array<std::string_view, 18> inbound_types{
            "socks5", "mixed", "http", "fixed-tcp", "fixed-udp", "redirect", "tproxy", "tun", "snell",
            "shadowtls", "masque", "vless", "trojan", "anytls", "naive", "tuic", "hysteria2", "shadowsocks"
        };
        static constexpr std::array<std::string_view, 19> outbound_types{
            "direct", "block", "socks5", "http-connect", "selector", "fallback", "url-test", "load-balance",
            "snell", "shadowtls", "ssh", "masque", "vless", "trojan", "anytls", "naive", "tuic",
            "hysteria2", "shadowsocks"
        };
        static constexpr std::array<std::string_view, 8> endpoint_types{
            "openconnect", "wireguard", "tailscale", "netbird", "openvpn-client", "openvpn-server",
            "masque-client", "masque-server"
        };
        static constexpr std::array<std::string_view, 5> service_types{
            "memory-watchdog", "listener-users", "sni-demux", "reverse-tunnel", "bridge"
        };
        static constexpr std::array<std::string_view, 8> transport_types{
            "grpc", "httpupgrade", "websocket", "finalmask", "reality", "smux", "h2mux", "xhttp"
        };
        static constexpr std::array<std::string_view, 13> reserved_names{
            "plugin", "library", "libraries", "reference", "default", "inbound", "outbound", "endpoint",
            "interface", "mark", "network-type", "network-strategy", "auto-detect-interface"
        };
        static constexpr std::array<std::string_view, 1> reserved_prefixes{
            "default-"
        };
