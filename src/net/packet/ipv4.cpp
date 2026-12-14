module packet;
import std;

namespace packet {
    namespace {
        auto read16(std::span<std::uint8_t const> p, std::size_t offset) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t{p[offset]} << 8) | p[offset + 1]);
        }
        auto put16(Bytes& p, std::size_t offset, std::uint16_t value) noexcept -> void {
            p[offset] = static_cast<std::uint8_t>(value >> 8);
            p[offset + 1] = static_cast<std::uint8_t>(value);
        }
        auto add(std::uint64_t sum, std::span<std::uint8_t const> bytes) noexcept -> std::uint64_t {
            std::size_t i = 0;
            for (; i + 8 <= bytes.size(); i += 8) {
                sum += ((std::uint64_t{bytes[i]} << 8) | bytes[i + 1]) +
                       ((std::uint64_t{bytes[i + 2]} << 8) | bytes[i + 3]) +
                       ((std::uint64_t{bytes[i + 4]} << 8) | bytes[i + 5]) +
                       ((std::uint64_t{bytes[i + 6]} << 8) | bytes[i + 7]);
            }
            for (; i + 1 < bytes.size(); i += 2) sum += (std::uint64_t{bytes[i]} << 8) | bytes[i + 1];
            if (i < bytes.size()) sum += std::uint64_t{bytes[i]} << 8;
            return sum;
        }
        auto finish(std::uint64_t sum) noexcept -> std::uint16_t {
            while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
            return static_cast<std::uint16_t>(~sum);
        }
        auto udp_checksum(std::span<std::uint8_t const> p, std::size_t offset = 20) noexcept -> std::uint16_t {
            auto udp = p.subspan(offset);
            auto sum = add(0, p.subspan(12, 8));
            sum += 17 + static_cast<std::uint32_t>(udp.size());
            return finish(add(sum, udp));
        }
    }

    auto internet_checksum(std::span<std::uint8_t const> bytes) noexcept -> std::uint16_t {
        return finish(add(0, bytes));
    }

    auto parse_udp4(std::span<std::uint8_t const> p) noexcept -> std::expected<Udp4View, PacketError> {
        if (p.size() < 20) return std::unexpected(PacketError::truncated);
        if ((p[0] >> 4) != 4) return std::unexpected(PacketError::invalid_version);
        auto header = static_cast<std::size_t>(p[0] & 15) * 4;
        if (header < 20 || header > p.size() || p.size() - header < 8 || read16(p, 2) != p.size())
            return std::unexpected(PacketError::invalid_length);
        if (internet_checksum(p.first(header)) != 0) return std::unexpected(PacketError::invalid_checksum);
        for (std::size_t i=20; i<header; ++i) {
            if (p[i]==1) continue; // NOP
            if (p[i]==0 && std::ranges::all_of(p.subspan(i,header-i), [](auto byte) { return byte==0; })) break;
            return std::unexpected(PacketError::unsupported_header);
        }
        if ((read16(p, 6) & 0xbfff) != 0) return std::unexpected(PacketError::unsupported_fragment);
        if (p[9] != 17) return std::unexpected(PacketError::unsupported_protocol);
        if (read16(p, header+4) != p.size() - header || read16(p, header+4) < 8) return std::unexpected(PacketError::invalid_length);
        if (read16(p, header+6) != 0 && udp_checksum(p, header) != 0) return std::unexpected(PacketError::invalid_checksum);
        Udp4View result;
        std::copy_n(p.begin() + 12, 4, result.source.begin());
        std::copy_n(p.begin() + 16, 4, result.destination.begin());
        result.source_port = read16(p, header);
        result.destination_port = read16(p, header+2);
        result.payload = p.subspan(header+8);
        result.dscp=static_cast<std::uint8_t>(p[1] >> 2);
        return result;
    }

    auto make_udp4(Address4 source, Address4 destination, std::uint16_t source_port,
                   std::uint16_t destination_port, std::span<std::uint8_t const> payload, std::size_t mtu, Bytes storage)
        -> std::expected<Bytes, PacketError> {
        if (payload.size() > 65535 - 28 || mtu < 28 || payload.size() > mtu - 28)
            return std::unexpected(PacketError::too_large);
        storage.resize(28 + payload.size());
        std::fill_n(storage.begin(), 28, std::uint8_t{0});
        storage[0] = 0x45;
        put16(storage, 2, static_cast<std::uint16_t>(storage.size()));
        put16(storage, 6, 0x4000); // Don't fragment; this builder does not implement fragmentation.
        storage[8] = 64; storage[9] = 17;
        std::copy(source.begin(), source.end(), storage.begin() + 12);
        std::copy(destination.begin(), destination.end(), storage.begin() + 16);
        put16(storage, 10, internet_checksum(std::span(storage).first(20)));
        put16(storage, 20, source_port); put16(storage, 22, destination_port);
        put16(storage, 24, static_cast<std::uint16_t>(storage.size() - 20));
        std::copy(payload.begin(), payload.end(), storage.begin() + 28);
        auto checksum = udp_checksum(storage);
        put16(storage, 26, checksum == 0 ? 0xffff : checksum);
        return storage;
    }

    auto make_udp4(Address4 source, Address4 destination, std::uint16_t source_port,
                   std::uint16_t destination_port, std::span<std::uint8_t const> payload, std::size_t mtu)
        -> std::expected<Bytes, PacketError> {
        return make_udp4(source, destination, source_port, destination_port, payload, mtu, Bytes{});
    }
}
