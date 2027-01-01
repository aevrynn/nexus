module;
#include <nexus/protocol_runtime.h>
export module plugin.wireguard.address;
import std;
import plugin.wireguard.packet;

export namespace wireguard {
    inline auto socket_address(EndpointAddress const& from) noexcept -> nx_socket_address {
        nx_socket_address result{};
        result.ip.family = from.family;
        std::ranges::copy(from.address, result.ip.bytes);
        result.port = from.port;
        return result;
    }

    inline auto endpoint_address(nx_socket_address const& from) noexcept -> EndpointAddress {
        EndpointAddress result{.family = from.ip.family, .port = from.port};
        std::ranges::copy(from.ip.bytes, result.address.begin());
        return result;
    }
}
