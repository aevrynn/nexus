#pragma once

namespace {
    using MeshHub=cli::tailscale_endpoint::MultiWorkerMeshHub;
    auto dispatch(MeshHub& hub,std::span<std::uint8_t const> bytes) -> bool {
        nx_ip_packet packet{bytes.data(),bytes.size(),static_cast<std::uint8_t>(bytes[0]>>4)};
        return hub.dispatch_inbound(std::span(&packet,1))==1;
    }
}
