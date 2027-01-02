export module plugin.reversetunnel.wire;
import std;

export namespace reverse_tunnel {
    enum class Kind : std::uint8_t { register_req = 1, register_ack, open, data, fin, reset, ping, pong };
    inline constexpr std::size_t header_size = 12;
    inline constexpr std::size_t payload_limit = 65536;
    inline constexpr std::size_t token_limit = 4084;

    struct Header {
        Kind kind;
        std::uint32_t stream;
        std::uint32_t size;
    };

    inline auto decode(std::span<std::uint8_t const, header_size> bytes) noexcept -> std::optional<Header> {
        if (bytes[0] != 0x4e || bytes[1] != 0x52 || bytes[2] != 1 || bytes[3] < 1 || bytes[3] > 8)
            return {};
        auto read = [&](std::size_t at) {
            return (std::uint32_t{bytes[at]} << 24) | (std::uint32_t{bytes[at + 1]} << 16) |
                (std::uint32_t{bytes[at + 2]} << 8) | bytes[at + 3];
        };
        auto kind = static_cast<Kind>(bytes[3]);
        auto stream = read(4);
        auto size = read(8);
        switch (kind) {
        case Kind::register_req: if (stream || !size || size > token_limit) return {}; break;
        case Kind::register_ack: if (stream || size != 1) return {}; break;
        case Kind::open: case Kind::fin: case Kind::reset: if (!stream || size) return {}; break;
        case Kind::data: if (!stream || !size || size > payload_limit) return {}; break;
        case Kind::ping: case Kind::pong: if (stream || size) return {}; break;
        }
        return Header{kind, stream, size};
    }

    inline auto encode(std::uint8_t* bytes, Kind kind, std::uint32_t stream, std::uint32_t size) noexcept -> void {
        bytes[0] = 0x4e;
        bytes[1] = 0x52;
        bytes[2] = 1;
        bytes[3] = static_cast<std::uint8_t>(kind);
        auto write = [&](std::size_t at, std::uint32_t value) {
            for (std::size_t i = 0; i < 4; ++i)
                bytes[at + i] = static_cast<std::uint8_t>(value >> (24 - 8 * i));
        };
        write(4, stream);
        write(8, size);
    }
}
