#pragma once

namespace {
    auto index_order_and_udp() -> bool {
        config::Config cfg;
        cfg.direct_outbound_name = "direct";
        cfg.block_outbound_name = "block";
        auto quic = [&](std::string name, std::string library, bool udp) {
            auto& entry = cfg.quic_app_outbounds.emplace_back();
            entry.name = std::move(name);
            entry.config.plugin.library = std::move(library);
            entry.config.udp = udp;
        };
        quic("hy", "module:hysteria2", false);
        quic("tuic", "module:tuic", true);
        cfg.http3_datagram_outbounds.emplace_back().name = "masque";
        using Protocol = config::TcpProxyProtocol;
        auto tcp = [&](std::string name, std::string library, bool udp, Protocol protocol = Protocol::plugin)
            -> config::TcpProxyOutbound& {
            auto& entry = cfg.tcp_proxy_outbounds.emplace_back();
            entry.name = std::move(name);
            entry.config.udp = udp;
            entry.config.protocol = protocol;
            if (!library.empty()) entry.config.plugin.emplace().library = std::move(library);
            return entry.config;
        };
        tcp("vl", "module:vless", true);
        tcp("ss", "module:shadowsocks", false);
        tcp("ss-udp", "module:shadowsocks", true).plugin->native_datagrams = true;
        tcp("trojan", "module:trojan", true);
        tcp("anytls", "module:anytls", true);
        tcp("snell", "module:snell", true);
        tcp("shadow", "module:shadowtls", false);
        tcp("ssh", "module:ssh", false);
        tcp("naive", "module:naive", true, Protocol::http_connect).http_version = config::HttpProxyVersion::h3;
        tcp("socks", {}, true, Protocol::socks5);
        tcp("http", {}, true, Protocol::http_connect);
        cfg.endpoints.push_back({"server", config::Http3ServerEndpoint{}});
        cfg.endpoints.push_back({"wg", config::WireGuardEndpoint{}});
        auto check = [&] {
            constexpr std::pair<std::string_view, bool> expected[] = {
                {"direct", true}, {"block", false}, {"hy", false}, {"tuic", true}, {"masque", true},
                {"vl", true}, {"ss", false}, {"ss-udp", true}, {"trojan", true}, {"anytls", true},
                {"snell", true}, {"shadow", false}, {"ssh", false}, {"naive", true}, {"socks", true},
                {"http", false}, {"wg", true}
            };
            std::size_t idx = 0;
            for (auto [name, udp] : expected) {
                if (config::configured_outbound_index(cfg, name) != idx++ ||
                    config::outbound_supports_udp(cfg, name) != udp) return false;
            }
            return !config::configured_outbound_index(cfg, "server") && !config::outbound_supports_udp(cfg, "missing");
        };
        if (!check() || !config::bind_outbound_selectors(cfg, cfg.direct_outbound_name, cfg.block_outbound_name) ||
            !check()) return false;
        // An HTTP CONNECT-UDP proxy can carry a packet detour, whereas a Naive H3 route cannot.
        auto& tuic = cfg.quic_app_outbounds.at(1).config;
        tuic.detour = "http";
        if (!config::bind_outbound_dependencies(cfg, cfg.direct_outbound_name, cfg.block_outbound_name) ||
            tuic.detour_index != 15) return false;
        tuic.detour = "naive";
        auto rejected = config::bind_outbound_dependencies(cfg, cfg.direct_outbound_name, cfg.block_outbound_name);
        return !rejected && rejected.error().contains("QUIC detour");
    }
}
