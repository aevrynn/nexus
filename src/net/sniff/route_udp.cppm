export module sniff.route_udp;
import std;
import rules;
import sniff.extra;
import sniff.stun;

namespace sniff {
    using Datagram = std::span<std::uint8_t const>;

    // Tailscale peer relays use an eight-byte Geneve header without options.
    // The OAM flag is valid only for Disco. Bytes 4..6 carry the relay VNI.
    constexpr std::uint8_t disco_type = 0x11, wireguard_type = 0x12;
    auto unwrap_peer_relay(Datagram& packet, std::uint8_t type) noexcept -> bool {
        if (packet.size() < 8 || packet[0] != 0 || packet[2] != 0x7a || packet[3] != type || packet[7] != 0)
            return false;
        if (packet[1] != 0 && !(type == disco_type && packet[1] == 0x80)) return false;
        packet = packet.subspan(8);
        return true;
    }

    auto is_disco(Datagram packet) noexcept -> bool {
        unwrap_peer_relay(packet, disco_type);
        constexpr std::array<std::uint8_t, 6> magic{'T', 'S', 0xf0, 0x9f, 0x92, 0xac};
        return packet.size() >= magic.size() + 32 + 24 && std::ranges::starts_with(packet, magic);
    }

    auto is_wireguard(Datagram packet) noexcept -> bool {
        bool relayed = unwrap_peer_relay(packet, wireguard_type);
        if (packet.size() < 4 || packet[1] || packet[2]) return false;
        // The retry bit (bit 31, little endian) is defined only for hybrid handshakes.
        bool hybrid_flags = packet[3] == 0 || packet[3] == 0x80;
        switch (packet[0]) {
        case 1: return packet.size() == 1348 ? hybrid_flags : packet.size() == 148 && !packet[3];
        case 2: return packet.size() == 1196 ? hybrid_flags : packet.size() == 92 && !packet[3];
        case 3: return packet.size() == 64 && !packet[3];
        case 4: return relayed && packet.size() >= 32 && !packet[3];
        default: return false;
        }
    }
}

export namespace sniff {
    struct UdpSniffer {
        std::uint32_t mask = 0;

        [[nodiscard]] auto allows(rules::Protocol p) const noexcept -> bool {
            return !mask || (mask & rules::protocol_mask(p)) != 0;
        }

        // DNS names and multi-packet QUIC probes are handled by the route owner.
        [[nodiscard]] auto inspect(std::span<std::uint8_t const> packet) const noexcept -> std::optional<rules::Protocol> {
            using enum rules::Protocol;
            if (allows(stun) && stun_datagram(packet)) return stun;
            if (allows(dtls) && inspect_dtls_udp(packet)) return dtls;
            if (allows(ntp) && inspect_ntp_udp(packet)) return ntp;
            if (allows(wireguard) && is_wireguard(packet)) return wireguard;
            if (allows(tailscale_disco) && is_disco(packet)) return tailscale_disco;
            if (allows(bittorrent) && inspect_bittorrent_udp(packet)) return bittorrent;
            return {};
        }
    };

    auto apply_udp_protocol(rules::ProgramInput& input, rules::Protocol protocol) noexcept -> void {
        input.protocol = protocol;
        if (protocol == rules::Protocol::dns || protocol == rules::Protocol::quic) return;
        input.sniffed_domain.reset();
        input.domain_absent[static_cast<std::size_t>(rules::DomainSource::sniffed)] = true;
        if (protocol == rules::Protocol::tailscale_disco) input.client = "tailscale";
    }
}
