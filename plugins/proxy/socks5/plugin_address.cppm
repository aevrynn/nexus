module;
#include <nexus/protocol_proxy_request.h>
export module plugin.socks5.address;
import std;

export namespace socks5_wire {
    using Bytes = std::span<std::uint8_t const>;
    using Buffer = std::span<std::uint8_t>;
    inline constexpr std::size_t header_capacity = 262;

    auto write_address(nx_destination const& address, Buffer out) noexcept -> std::size_t {
        auto const domain = address.family == 0;
        std::uint8_t type;
        if (domain && address.length) type = 3;
        else if (address.family == 4 && address.length == 4) type = 1;
        else if (address.family == 6 && address.length == 16) type = 4;
        else return 0;
        auto const length = 3u + unsigned(domain) + address.length;
        if (out.size() < length) return 0;
        auto pos = out.begin();
        *pos++ = type;
        if (domain) *pos++ = address.length;
        pos = std::copy_n(address.host, address.length, pos);
        *pos++ = static_cast<std::uint8_t>(address.port >> 8);
        *pos = static_cast<std::uint8_t>(address.port);
        return length;
    }

    auto read_address(Bytes input, nx_destination& address) noexcept -> std::size_t {
        if (input.empty()) return 0;
        std::size_t start = 1, length;
        switch (input[0]) {
        case 1: address.family = 4; length = 4; break;
        case 4: address.family = 6; length = 16; break;
        case 3:
            if (input.size() < 2 || !input[1]) return 0;
            address.family = 0; length = input[1]; ++start; break;
        default: return 0;
        }
        auto const end = start + length;
        if (input.size() < end + 2) return 0;
        address.length = static_cast<std::uint8_t>(length);
        std::copy_n(input.begin() + start, length, address.host);
        address.port = static_cast<std::uint16_t>((unsigned(input[end]) << 8) | input[end + 1]);
        return end + 2;
    }


    auto datagram_header(const nx_destination* target, std::uint8_t* output, std::size_t capacity) noexcept -> std::size_t {
        if (!target || !output || capacity < 3) return 0;
        auto const size = write_address(*target, Buffer(output + 3, capacity - 3));
        if (!size) return 0;
        std::fill_n(output, 3, std::uint8_t{});
        return 3 + size;
    }

    auto datagram_receive(const std::uint8_t* input, std::size_t size, nx_destination* source, std::size_t* offset) noexcept -> int {
        if (!input || size < 4 || !source || !offset) return NX_PROXY_DATAGRAM_INCOMPLETE;
        if (input[0] || input[1]) return NX_PROXY_DATAGRAM_INVALID_HEADER;
        if (input[2]) return NX_PROXY_DATAGRAM_UNSUPPORTED_FRAGMENT;
        if (input[3] != 1 && input[3] != 3 && input[3] != 4) return NX_PROXY_DATAGRAM_UNSUPPORTED_ADDRESS;
        if (input[3] == 3 && size > 4 && !input[4]) return NX_PROXY_DATAGRAM_INVALID_ADDRESS;
        *source = {};
        source->network = NX_UDP;
        auto const length = read_address(Bytes(input + 3, size - 3), *source);
        if (!length) return NX_PROXY_DATAGRAM_INCOMPLETE;
        *offset = 3 + length;
        return NX_READY;
    }

}
