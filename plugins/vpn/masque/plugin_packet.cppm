export module plugin.masque.packet;
import std;
import plugin.masque.address;
import plugin.masque.capsule;

export namespace plugin::masque {
    struct Packet {
        std::uint8_t family = 0, protocol = 0, hops = 0;
        Ip source{}, destination{};
        bool fragmented = false, noninitial = false;
    };

    constexpr auto extension(std::uint8_t kind) noexcept -> bool {
        switch (kind) {
        case 0: case 43: case 44: case 51: case 60: case 135: case 139: case 140: case 253: case 254:
            return true;
        default: return false;
        }
    }

    constexpr auto word(Bytes bytes, std::size_t index) noexcept -> unsigned {
        return (static_cast<unsigned>(bytes[index]) << 8) | bytes[index + 1];
    }

    inline auto checksum(Bytes bytes, std::uint32_t sum = 0) noexcept -> std::uint16_t {
        for (std::size_t i = 0; i + 1 < bytes.size(); i += 2) sum += word(bytes, i);
        if (bytes.size() & 1) sum += bytes.back() << 8;
        while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
        return static_cast<std::uint16_t>(~sum);
    }

    // Reject address-rewriting options before using either endpoint for
    // policy. Later IPv6 fragments cannot establish an upper-layer grant.
    [[nodiscard]] inline auto inspect(Bytes bytes) noexcept -> std::optional<Packet> {
        if (bytes.empty()) return {};
        Packet packet;
        packet.family = bytes.front() >> 4;
        if (packet.family == 4) {
            auto header = (bytes[0] & 15u) * 4u;
            if (header < 20 || header > bytes.size() || word(bytes, 2) != bytes.size() ||
                checksum(bytes.first(header))) return {};
            for (std::size_t i = 20; i < header && bytes[i];) {
                if (bytes[i] == 1) { ++i; continue; }
                if (header - i < 2 || bytes[i+1] < 2 || bytes[i+1] > header - i ||
                    bytes[i] == 131 || bytes[i] == 137) return {};
                i += bytes[i+1];
            }
            auto fragment = word(bytes, 6);
            packet.fragmented = fragment & 0x3fff;
            packet.noninitial = fragment & 0x1fff;
            packet.protocol = bytes[9];
            packet.hops = bytes[8];
            std::ranges::copy(bytes.subspan<12, 4>(), packet.source.begin());
            std::ranges::copy(bytes.subspan<16, 4>(), packet.destination.begin());
            return packet;
        }
        if (packet.family != 6 || bytes.size() < 40 || word(bytes, 4) != bytes.size() - 40) return {};
        std::ranges::copy(bytes.subspan<8, 16>(), packet.source.begin());
        std::ranges::copy(bytes.subspan<24, 16>(), packet.destination.begin());
        packet.hops = bytes[7];
        auto next = bytes[6];
        std::size_t offset = 40;
        while (extension(next)) {
            if (next >= 253 || (!next && offset != 40) || bytes.size() - offset < 2) return {};
            auto header = bytes.subspan(offset);
            std::size_t length;
            if (next == 44) {
                if (packet.fragmented || header.size() < 8) return {};
                packet.fragmented = true;
                packet.noninitial = word(header, 2) & 0xfff8;
                length = 8;
            } else if (next == 51) {
                length = (header[1] + 2u) * 4u;
                if (length < 12) return {};
            } else {
                length = (header[1] + 1u) * 8u;
                if (next == 139 && length < 40) return {};
            }
            if (length > header.size() || (next == 43 && header[3])) return {};
            if (!next || next == 60) {
                for (std::size_t i = 2; i < length;) {
                    if (!header[i]) { ++i; continue; }
                    if (length - i < 2 || header[i+1] > length - i - 2 || header[i] == 0xc9) return {};
                    i += header[i+1] + 2u;
                }
            }
            offset += length;
            next = header[0];
            if (packet.noninitial && extension(next)) return {};
        }
        packet.protocol = next;
        return packet;
    }

    // ICMP responses are only generated for already authorized packets.
    [[nodiscard]] inline auto packet_too_big(Packet const& packet, Bytes original, std::uint16_t mtu,
                                            std::span<std::uint8_t, 1280> buffer) noexcept -> Bytes {
        bool v6 = packet.family == 6;
        if (packet.protocol == (v6 ? 58 : 1) || (!v6 && !(original[6] & 0x40))) return {};
        auto header = v6 ? 40u : 20u;
        auto quoted = original.first(std::min<std::size_t>((v6 ? 1280 : 576) - header - 8, original.size()));
        auto bytes = buffer.first(header + 8 + quoted.size());
        std::ranges::fill(bytes.first(header + 8), 0);
        std::ranges::copy(quoted, bytes.begin() + header + 8);
        auto put = [](Buffer dst, std::size_t offset, std::size_t value) {
            dst[offset] = static_cast<std::uint8_t>(value >> 8);
            dst[offset + 1] = static_cast<std::uint8_t>(value);
        };
        auto icmp = bytes.subspan(header);
        std::uint32_t pseudo = 0;
        if (v6) {
            bytes[0] = 0x60;
            put(bytes, 4, icmp.size());
            bytes[6] = 58;
            bytes[7] = 64;
            std::ranges::copy(packet.destination, bytes.begin() + 8);
            std::ranges::copy(packet.source, bytes.begin() + 24);
            pseudo = static_cast<std::uint16_t>(~checksum(bytes.subspan(8, 32))) + icmp.size() + 58;
        } else {
            bytes[0] = 0x45;
            put(bytes, 2, bytes.size());
            bytes[8] = 64;
            bytes[9] = 1;
            std::copy_n(packet.destination.begin(), 4, bytes.begin() + 12);
            std::copy_n(packet.source.begin(), 4, bytes.begin() + 16);
            put(bytes, 10, checksum(bytes.first(header)));
        }
        icmp[0] = v6 ? 2 : 3;
        icmp[1] = v6 ? 0 : 4;
        put(icmp, 6, mtu);
        put(icmp, 2, checksum(icmp, pseudo));
        return bytes;
    }
}
