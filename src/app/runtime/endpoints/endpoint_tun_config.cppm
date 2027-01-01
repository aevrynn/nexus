// The host owns interface selection and OS routes. Network hints are scoped
// to one successful handshake and replaced together on reconnect.
export module cli.endpoint_tun_config;
import std;
import relay;
import net.udp_socket;
import platform.ip_address;
import packet.endpoint_tun;

namespace cli::endpoint_tun_detail {
    auto add_outer_peers(packet::EndpointTunConfig& result, std::span<net::UdpEndpoint const> peers) -> void {
        for (auto const& peer : peers) {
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
    }
}

export namespace cli::endpoint_tun_detail {
    using relay::endpoints::ip_detail::transient;

    // The owner synchronizes with its packet reader. Keep an existing port
    // in place on failure until that reader has been woken and joined.
    [[nodiscard]] auto apply_tun(packet::EndpointTunPort& port, packet::EndpointTunConfig&& config,
                                 bool& cleanup_drained, packet::TunRoutePlan* plan = nullptr)
        -> std::expected<void, std::string> {
        cleanup_drained = true;
        if (port) {
            if (auto result = port->reconfigure(std::move(config), plan); !result) return result;
        } else {
            auto opened = packet::EndpointSystemTunDevice::open(std::move(config), &cleanup_drained, plan);
            if (!opened) return std::unexpected(std::move(opened.error()));
            port = std::move(*opened);
        }
        if (!port || !port->healthy()) return std::unexpected("system TUN backend unhealthy");
        return {};
    }

    [[nodiscard]] auto close_tun(packet::EndpointTunPort port) noexcept -> bool {
        if (!port) return true;
        port->close();
        return port->drained();
    }

    // Borrowed leases keep their fields for status publication. An owned
    // lease can transfer the address and route vectors without copying.
    template<class Spec> requires std::same_as<std::remove_cvref_t<Spec>, relay::endpoints::RawIpNetworkSpec>
    [[nodiscard]] auto to_tun_config(Spec&& spec, std::string const& interface_name) -> packet::EndpointTunConfig {
        packet::EndpointTunConfig result{
            .interface_name = interface_name,
            .mtu = spec.mtu,
            .addresses = std::forward_like<Spec>(spec.addresses),
            .include_routes = std::forward_like<Spec>(spec.routes.include),
            .exclude_routes = std::forward_like<Spec>(spec.routes.exclude),
        };
        // A missing split-include list never implies a default route. The
        // planner handles /0 only for families with a local interface address.
        if (spec.routes.default_v4) result.include_routes.emplace_back("0.0.0.0/0");
        if (spec.routes.default_v6) result.include_routes.emplace_back("::/0");
        add_outer_peers(result, spec.outer_peers);
        return result;
    }
}
