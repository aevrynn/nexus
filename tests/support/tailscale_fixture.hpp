#pragma once

namespace mesh_fixture {
    inline auto keys() noexcept -> tailscale::Keys const& {
        return *relay::plugin::key_services();
    }
    inline auto port() -> tailscale::PortApi const& {
        static auto const* api=[] {
            auto descriptor=relay::module_descriptor("wireguard",NX_ENDPOINT);
            auto const* table=descriptor ? static_cast<nx_wireguard_port_v1 const*>(
                nx_protocol_extension(*descriptor,NX_WIREGUARD_EXTENSION,NX_WIREGUARD_PORT_ABI)) : nullptr;
            if (!nx_wireguard_valid(table)) {
                std::cerr<<"Cannot load WireGuard port: "<<(descriptor ? "invalid extension" : descriptor.error())<<'\n';
                std::exit(1);
            }
            return table;
        }();
        return *api;
    }
}
