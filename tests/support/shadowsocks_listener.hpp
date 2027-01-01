#pragma once

namespace ss_test {
    inline auto prepare(relay::Server& server, config::InboundConfig const& entry)
        -> std::expected<std::unique_ptr<relay::ListenerKeys>, std::string> {
        if (!entry.plugin || !entry.keyed) return std::unexpected("missing Shadowsocks listener");
        return server.prepare_keyed_inbound(*entry.plugin, *entry.keyed, relay::TrafficProtocol::shadowsocks,
                                            relay::TrafficProtocol::shadowsocks_uot);
    }

    inline auto stage(cli::NativeUdpRuntime& udp, config::Config const& cfg, relay::Server& server) -> bool {
        auto keys = prepare(server, cfg.inbounds.at(0));
        if (!keys) {
            std::cerr << "Shadowsocks listener: " << keys.error() << '\n';
            return false;
        }
        udp.resize(cfg.inbounds.size());
        udp.remember(0, std::move(*keys));
        return true;
    }
}
