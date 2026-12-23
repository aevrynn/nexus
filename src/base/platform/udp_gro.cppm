export module platform.udp_batch:gro;
import std;

export namespace platform {
    // The visitor borrows the receive slab. A zero-byte datagram is one
    // packet, and a short final segment is independently deliverable.
    template<class Visit>
    [[nodiscard]] auto split_udp_gro(std::span<std::uint8_t> payload, std::uint16_t segment_size,
                                      Visit&& visit) noexcept(noexcept(visit(payload))) -> bool {
        if (!segment_size || payload.size() <= segment_size) return visit(payload);
        while (payload.size() > segment_size) {
            if (!visit(payload.first(segment_size))) return false;
            payload = payload.subspan(segment_size);
        }
        return visit(payload);
    }
}
