export module snell.packet;
import std;
import snell.record;

export namespace snell {
    enum class AddressKind : std::uint8_t { domain = 0, ipv4 = 4, ipv6 = 6 };
    struct Address { AddressKind kind; View value; std::uint16_t port; };
    struct Packet { Address address; View payload; };

    // Received views share a single plaintext record. Moving a vector transfers
    // its storage unchanged, copying the owner would leave dangling views.
    struct ReceivedPacket : Packet {
        Bytes record;
        ReceivedPacket(Packet packet, Bytes&& bytes) noexcept : Packet(packet), record(std::move(bytes)) {}
        ReceivedPacket(ReceivedPacket&&) noexcept = default;
        auto operator=(ReceivedPacket&&) noexcept -> ReceivedPacket& = default;
    };

    [[nodiscard]] auto encode_packet(Bytes& out, Packet p, bool request, std::size_t limit = max_payload)
        -> std::expected<void, Error> {
        auto const& a = p.address;
        auto const n = a.value.size();
        if (n > 255) return std::unexpected(Error::invalid_request);
        auto const header = n + (request ? (a.kind == AddressKind::domain ? 4u : 5u) : 3u);
        if (limit < header || p.payload.size() > limit - header) return std::unexpected(Error::invalid_length);
        WirePacket packet{a.value.data(), p.payload.data(), n, p.payload.size(), a.port, std::to_underlying(a.kind)};
        auto size = header + p.payload.size();
        // The C encoder fills every byte. Keep live storage between sends.
        out.resize(size);
        std::size_t written;
        if (wire_codec().write_packet(&packet, request, out.data(), size, &written) || written != size)
            return std::unexpected(Error::invalid_request);
        return {};
    }

    [[nodiscard]] auto parse_packet(Bytes&& input, bool request, std::size_t limit = max_payload)
        -> std::expected<ReceivedPacket, Error> {
        if (input.size() > limit) return std::unexpected(Error::invalid_length);
        WirePacket p;
        if (wire_codec().read_packet(input.data(), input.size(), request, &p))
            return std::unexpected(Error::invalid_request);
        return ReceivedPacket{{{static_cast<AddressKind>(p.family), {p.address, p.address_size}, p.port},
                               {p.payload, p.payload_size}}, std::move(input)};
    }
}
