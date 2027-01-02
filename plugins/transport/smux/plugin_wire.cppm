module;
#include <nexus/protocol_multiplex_transport.h>
export module plugin.smux.wire;
import std;

export namespace nexus::smux {
    using Byte = std::uint8_t;
    using Input = std::span<Byte const>;
    using Output = std::span<Byte>;
    using StreamId = std::uint32_t;
    using Ticket = std::uint64_t;
    constexpr std::string_view carrier_host = "sp.mux.sing-box.arpa";
    constexpr std::uint16_t carrier_port = 444;
    constexpr Byte inner_protocol = 0;
    constexpr unsigned padding_chunks = 16;
    constexpr std::size_t frame_header_size = 8, max_frame = 32768;
    constexpr std::uint32_t initial_window = 262144;

    enum class Command : Byte { syn, fin, psh, nop, upd };

    struct Header {
        Byte version;
        Command command;
        std::uint16_t size;
        StreamId id;
    };

    inline constexpr auto be16(Input input) noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>(unsigned(input[0]) << 8 | input[1]);
    }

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

    inline auto padding(nx_host_v1 const& host) noexcept -> std::size_t {
        std::array<Byte, 2> data{};
        (void)host.secure_random(data.data(), data.size());
        return 256 + (be16(data) & 511);
    }

    inline auto carrier(nx_destination* target) noexcept -> int {
        if (!target) return -1;
        *target = {.network = NX_TCP, .length = carrier_host.size(), .port = carrier_port};
        std::ranges::copy(carrier_host, target->host);
        return NX_READY;
    }

    inline auto match(nx_destination const* target) noexcept -> int {
        if (!target || target->network != NX_TCP || target->family || target->port != carrier_port ||
            target->length != carrier_host.size()) return 0;
        auto lower = [](unsigned char ch) { return ch >= 'A' && ch <= 'Z' ? ch + 32 : ch; };
        return std::ranges::equal(Input(target->host, target->length), carrier_host, std::equal_to{}, lower, lower);
    }

    inline auto probe(Byte const* input, std::size_t size) noexcept -> int {
        if (!input && size) return -1;
        if (size && input[0] > 1) return NX_FINISH;
        if (size < 2) return NX_MORE;
        return input[1] == inner_protocol ? NX_READY : NX_FINISH;
    }

    inline auto stream_request(nx_destination dest) noexcept -> std::pair<std::array<Byte, 262>, std::size_t> {
        std::array<Byte, 262> out{};
        auto packet = dest.network == NX_UDP;
        auto connected = packet && dest.port;
        if (packet && !connected) (void)carrier(&dest);
        if (!dest.port || (dest.family == 4 ? dest.length != 4 : dest.family == 6 ? dest.length != 16 :
                          dest.family != 0 || !dest.length)) return {out, 0};
        out[1] = packet ? (connected ? 1 : 3) : 0;
        out[2] = dest.family == 4 ? 1 : dest.family == 6 ? 4 : 3;
        std::size_t pos = 3;
        if (!dest.family) out[pos++] = dest.length;
        std::copy_n(dest.host, dest.length, out.data() + pos);
        pos += dest.length;
        out[pos++] = static_cast<Byte>(dest.port >> 8);
        out[pos++] = static_cast<Byte>(dest.port);
        return {out, pos};
    }

    inline auto stream_request(Input input, nx_destination& dest, uint32_t& flags, std::size_t& consumed) noexcept -> int {
        if (input.size() < 3) return NX_WAIT;
        auto marker = be16(input);
        if (marker > 3 || marker == 2) return -1;
        auto family = input[2];
        std::size_t pos = 3, size = 0;
        switch (family) {
            case 1: size = 4; break;
            case 4: size = 16; break;
            case 3:
                if (input.size() == pos) return NX_WAIT;
                size = input[pos++];
                if (!size) return -1;
                break;
            default: return -1;
        }
        if (input.size() < pos + size + 2) return NX_WAIT;
        dest = {.network = static_cast<Byte>(marker ? NX_UDP : NX_TCP),
                .family = static_cast<Byte>(family == 1 ? 4 : family == 4 ? 6 : 0),
                .length = static_cast<Byte>(size), .port = be16(input.subspan(pos + size))};
        if (!dest.port) return -1;
        std::copy_n(input.data() + pos, size, dest.host);
        flags = marker == 1 ? NX_MUX_PACKET_CONNECTED : 0u;
        consumed = pos + size + 2;
        return NX_READY;
    }
}
