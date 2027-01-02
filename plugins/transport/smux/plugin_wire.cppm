module;
#include <nexus/protocol_multiplex_transport.h>
export module plugin.smux.wire;
import std;
export import plugin.sdk.sing_mux;

export namespace nexus::smux {
    using namespace nexus::sing_mux;
    using StreamId = std::uint32_t;
    using Ticket = std::uint64_t;
    constexpr Byte inner_protocol = 0;
    constexpr std::size_t frame_header_size = 8, max_frame = 32768;
    constexpr std::uint32_t initial_window = 262144;

    enum class Command : Byte { syn, fin, psh, nop, upd };

    struct Header {
        Byte version;
        Command command;
        std::uint16_t size;
        StreamId id;
    };

    inline constexpr auto le32(Input input) noexcept -> std::uint32_t {
        return std::uint32_t{input[0]} | (std::uint32_t{input[1]} << 8) | (std::uint32_t{input[2]} << 16) |
            (std::uint32_t{input[3]} << 24);
    }

    inline auto put_le32(Output out, std::uint32_t n) noexcept -> void {
        for (unsigned i = 0; i != 4; ++i) out[i] = static_cast<Byte>(n >> (8 * i));
    }

    inline auto frame_header(Output out, Byte version, Command cmd, StreamId id, std::size_t count) noexcept -> void {
        out[0] = version;
        out[1] = static_cast<Byte>(cmd);
        out[2] = static_cast<Byte>(count);
        out[3] = static_cast<Byte>(count >> 8);
        put_le32(out.subspan(4), id);
    }

    inline auto frame_header(Input input) noexcept -> std::optional<Header> {
        auto command = static_cast<Command>(input[1]);
        auto size = static_cast<std::uint16_t>(unsigned(input[3]) << 8 | input[2]);
        auto id = le32(input.subspan(4));
        if ((input[0] != 1 && input[0] != 2) || command > Command::upd ||
            (input[0] == 1 && command == Command::upd) ||
            (command == Command::upd ? size != 8 : command != Command::psh && size != 0)) return {};
        return Header{input[0], command, size, id};
    }

    inline auto probe(Byte const* input, std::size_t size) noexcept -> int {
        return nexus::sing_mux::probe(inner_protocol, input, size);
    }
}
