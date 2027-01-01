#pragma once

namespace mesh_fixture {
    // Exercise the plugin's synchronous record state through the generic
    // socket test harness. All peer keys and nonces live in Records.
    struct RecordStream : tailscale::control::Records {
        using Error=tailscale::control::Error;
        static constexpr auto max_wire=tailscale::control::max_record_wire;
        static constexpr auto max_plaintext=tailscale::control::max_record_plaintext;
        static constexpr auto header_size=tailscale::control::record_header_size;

        RecordStream() : Records(keys()) {}
        auto inspect(tailscale::Bytes header) const noexcept -> std::expected<std::size_t,Error> {
            auto size=tailscale::control::record_detail::wire_size(header);
            if (!size) return std::unexpected(Error::framing);
            return size;
        }
        auto open(tailscale::Output wire) noexcept -> std::expected<net::PlainRegion,Error> {
            auto result=open_to(wire.subspan(header_size),wire);
            if (!result) return std::unexpected(result.error());
            return net::PlainRegion{header_size,*result};
        }
        auto seal(tailscale::Output wire,tailscale::Bytes plain) noexcept -> std::expected<std::size_t,Error> {
            return seal_to(wire,plain);
        }
    };
}
