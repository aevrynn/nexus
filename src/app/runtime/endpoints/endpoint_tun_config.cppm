// The host owns interface selection and OS routes. Network hints are scoped
// to one successful handshake and replaced together on reconnect.
export module cli.endpoint_tun_config;
import std;
import relay;
import net.udp_socket;
import platform.ip_address;
import packet.endpoint_tun;

export namespace cli::endpoint_tun_detail {
    [[nodiscard]] auto to_tun_config(relay::endpoints::RawIpNetworkSpec const& spec,
                                     std::string const& interface_name) -> packet::EndpointTunConfig {
        packet::EndpointTunConfig result{
            .interface_name = interface_name,
            .mtu = spec.mtu,
            .addresses = spec.addresses,
            .include_routes = spec.routes.include,
            .exclude_routes = spec.routes.exclude,
        };
        // A missing split-include list never implies a default route. The
        // planner handles /0 only for families with a local interface address.
        if (spec.routes.default_v4) result.include_routes.emplace_back("0.0.0.0/0");
        if (spec.routes.default_v6) result.include_routes.emplace_back("::/0");
        for (auto const& peer : spec.outer_peers) {
            if (peer.family != 4 && peer.family != 6) continue;
            auto bytes = std::span(peer.address).first(peer.family == 4 ? 4u : 16u);
            if (bytes.size() == 16 && bytes[10] == 255 && bytes[11] == 255 &&
                std::ranges::all_of(bytes.first<10>(), [](auto byte) { return byte == 0; }))
                bytes = bytes.last(4);
            auto text = platform::format_ip_address(bytes);
            if (!text) continue;
            text->append(bytes.size() == 4 ? "/32" : "/128");
            if (!std::ranges::contains(result.exclude_routes, *text)) result.exclude_routes.push_back(std::move(*text));
        }
        return result;
    }
}
