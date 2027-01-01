export module plugin.shadowsocks.wire;
import std;

export namespace ss2022 {
    using Byte = std::uint8_t;
    using Bytes = std::span<Byte const>;
    using Writable = std::span<Byte>;
    using Block = std::array<Byte, 16>;
    using Id = std::uint64_t;

    inline constexpr std::size_t tag_size = 16;
    inline constexpr std::size_t max_body = 65535;
    inline constexpr std::size_t max_address = 259;
    inline constexpr std::size_t max_identities = 8;
    inline constexpr std::size_t max_padding = 900;
    inline constexpr std::size_t header_size = 11;
    inline constexpr std::size_t fixed_size = header_size + tag_size;
    inline constexpr std::size_t frame_overhead = 2 + 2 * tag_size;
    inline constexpr std::size_t aes_overhead = 16 + tag_size;
    inline constexpr std::size_t chacha_overhead = 24 + aes_overhead;
    inline constexpr std::string_view udp_marker = "sp.v2.udp-over-tcp.arpa";

    enum class Error {
        invalid_key, length, binding, type, timestamp, address, padding, conflict, authentication,
        random, backend, state, duplicate, too_old, exhausted, full, reversed, missing, invalid_peer,
        other_generation, rejected, oversize
    };
    template<class T>
    using Result = std::expected<T, Error>;

    template<std::unsigned_integral T>
    [[nodiscard]] inline auto read_be(Byte const* bytes) noexcept -> T {
        T value;
        std::memcpy(&value, bytes, sizeof(value));
        if constexpr (std::endian::native == std::endian::little) return std::byteswap(value);
        return value;
    }

    template<std::unsigned_integral T>
    inline auto write_be(Byte* bytes, T value) noexcept -> void {
        if constexpr (std::endian::native == std::endian::little) value = std::byteswap(value);
        std::memcpy(bytes, &value, sizeof(value));
    }

    [[nodiscard]] constexpr auto valid_key_size(std::size_t size) noexcept -> bool {
        return size == 16 || size == 32;
    }

    [[nodiscard]] constexpr auto timely(Id wall, Id timestamp) noexcept -> bool {
        return (wall > timestamp ? wall - timestamp : timestamp - wall) <= 30;
    }

    [[nodiscard]] inline auto address_size(Bytes input) noexcept -> std::size_t {
        if (input.empty()) return 0;
        std::size_t size;
        switch (input.front()) {
        case 1: size = 7; break;
        case 4: size = 19; break;
        case 3:
            if (input.size() < 2 || !input[1]) return 0;
            size = input[1] + 4u;
            break;
        default: return 0;
        }
        return size <= input.size() ? size : 0;
    }

    [[nodiscard]] inline auto port(Bytes address) noexcept -> std::uint16_t {
        return read_be<std::uint16_t>(address.last<2>().data());
    }

    struct Prefix {
        Id time;
        Bytes binding;
        std::uint16_t length;
    };

    // On a stream, length counts plaintext bytes in the next record. For
    // native datagrams it counts padding before the destination address.
    inline auto write_prefix(Writable out, Id time, Bytes binding, std::uint16_t length) noexcept -> void {
        out[0] = !binding.empty();
        write_be(out.data() + 1, time);
        if (!binding.empty()) std::memcpy(out.data() + 9, binding.data(), binding.size());
        write_be(out.data() + 9 + binding.size(), length);
    }

    [[nodiscard]] inline auto read_prefix(Bytes in, Id wall, std::size_t binding) noexcept -> Result<Prefix> {
        if (in.size() < header_size + binding) return std::unexpected(Error::length);
        if (in.front() != (binding != 0)) return std::unexpected(Error::type);
        auto time = read_be<Id>(in.data() + 1);
        if (!timely(wall, time)) return std::unexpected(Error::timestamp);
        return Prefix{time, in.subspan(9, binding), read_be<std::uint16_t>(in.data() + 9 + binding)};
    }

    struct Request {
        Bytes address;
        Bytes payload;
    };

    [[nodiscard]] inline auto read_request(Bytes body) noexcept -> Result<Request> {
        if (body.size() > max_body) return std::unexpected(Error::length);
        auto size = address_size(body);
        if (!size) return std::unexpected(Error::address);
        auto rest = body.subspan(size);
        if (rest.size() < 2) return std::unexpected(Error::length);
        auto padding = read_be<std::uint16_t>(rest.data());
        if (padding > max_padding || padding > rest.size() - 2 || rest.size() == 2)
            return std::unexpected(Error::padding);
        return Request{body.first(size), rest.subspan(2 + padding)};
    }

    [[nodiscard]] inline auto write_request(Writable out, Bytes address, Bytes padding, Bytes data) noexcept
        -> Result<void> {
        if (address.empty() || address_size(address) != address.size()) return std::unexpected(Error::address);
        if (padding.size() > max_padding || (padding.empty() && data.empty())) return std::unexpected(Error::padding);
        auto head = address.size() + 2 + padding.size();
        if (out.size() > max_body || out.size() < head || out.size() - head != data.size())
            return std::unexpected(Error::length);
        std::memcpy(out.data(), address.data(), address.size());
        write_be(out.data() + address.size(), static_cast<std::uint16_t>(padding.size()));
        if (!padding.empty()) std::memcpy(out.data() + address.size() + 2, padding.data(), padding.size());
        if (!data.empty()) std::memcpy(out.data() + head, data.data(), data.size());
        return {};
    }

    struct Packet {
        Id session, number, time;
        Bytes address, payload;
    };

    [[nodiscard]] inline auto read_packet(Bytes header, Bytes body, Id wall, std::optional<Id> client) noexcept
        -> Result<Packet> {
        if (header.size() != 16 || body.size() > max_body) return std::unexpected(Error::length);
        auto prefix = read_prefix(body, wall, client ? 8 : 0);
        if (!prefix) return std::unexpected(prefix.error());
        auto session = read_be<Id>(header.data());
        if (client) {
            if (read_be<Id>(prefix->binding.data()) != *client) return std::unexpected(Error::binding);
            if (session == *client) return std::unexpected(Error::conflict);
        }
        auto start = header_size + prefix->binding.size() + prefix->length;
        if (start > body.size()) return std::unexpected(Error::length);
        auto data = body.subspan(start);
        auto size = address_size(data);
        if (!size) return std::unexpected(Error::address);
        return Packet{session, read_be<Id>(header.data() + 8), prefix->time, data.first(size), data.subspan(size)};
    }

    // The caller owns the complete header and has reserved the body prefix.
    inline auto write_packet_header(Writable header, Writable body, Id session, Id number, Id time,
                                    std::optional<Id> client, std::uint16_t padding) noexcept -> void {
        write_be(header.data(), session);
        write_be(header.data() + 8, number);
        std::array<Byte, 8> binding;
        if (client) write_be(binding.data(), *client);
        write_prefix(body, time, client ? Bytes{binding} : Bytes{}, padding);
    }

    [[nodiscard]] inline auto write_packet(Writable header, Writable body, Id session, Id number, Id time,
                                            std::optional<Id> client, Bytes address, Bytes padding) noexcept
        -> Result<void> {
        if (address.empty() || address_size(address) != address.size()) return std::unexpected(Error::address);
        auto fixed = header_size + (client ? 8 : 0);
        if (header.size() != 16 || padding.size() > max_body || body.size() > max_body ||
            body.size() != fixed + padding.size() + address.size()) return std::unexpected(Error::length);
        if (client == session) return std::unexpected(Error::conflict);
        write_packet_header(header, body, session, number, time, client, static_cast<std::uint16_t>(padding.size()));
        if (!padding.empty()) std::memcpy(body.data() + fixed, padding.data(), padding.size());
        std::memcpy(body.data() + fixed + padding.size(), address.data(), address.size());
        return {};
    }
}
