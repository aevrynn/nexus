// Shared wire envelope used by sing-mux transports.
module;
#include <nexus/protocol_multiplex_transport.h>
export module plugin.sdk.sing_mux;
import std;

export namespace nexus::sing_mux {
    using Byte = std::uint8_t;
    using Input = std::span<Byte const>;
    using Output = std::span<Byte>;
    constexpr std::string_view carrier_host = "sp.mux.sing-box.arpa";
    constexpr std::uint16_t carrier_port = 444;
    constexpr unsigned padding_chunks = 16;

    inline constexpr auto be16(Input input) noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>(unsigned(input[0]) << 8 | input[1]);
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

    inline auto probe(Byte protocol, Byte const* input, std::size_t size) noexcept -> int {
        if (!input && size) return -1;
        if (size && input[0] > 1) return NX_FINISH;
        if (size < 2) return NX_MORE;
        return input[1] == protocol ? NX_READY : NX_FINISH;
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
    class PrefaceInput {
        std::array<Byte, 5> head_{};
        std::size_t filled_ = 0, remaining_ = 0;
        bool padded_ = false, parsed_ = false;

    public:
        auto consume(Input& bytes, Byte protocol, bool require_padding) noexcept -> int {
            while (!parsed_ && !bytes.empty()) {
                head_[filled_++] = bytes.front();
                bytes = bytes.subspan(1);
                if (filled_ != 2 && filled_ != 3 && filled_ != 5) continue;
                if (filled_ == 2) {
                    if (head_[0] > 1 || head_[1] != protocol) return -1;
                    parsed_ = !head_[0];
                } else if (filled_ == 3) {
                    if (head_[2] > 1) return -1;
                    padded_ = head_[2] != 0;
                    parsed_ = !padded_;
                } else {
                    remaining_ = be16(Input(head_).subspan(3));
                    parsed_ = true;
                }
            }
            if (!parsed_) return NX_MORE;
            if (require_padding && !padded_) return -1;
            auto skip = std::min(bytes.size(), remaining_);
            bytes = bytes.subspan(skip);
            remaining_ -= skip;
            return remaining_ ? NX_MORE : NX_READY;
        }

        auto padded() const noexcept -> bool { return padded_; }
    };

    class PaddingInput {
        std::array<Byte, 4> header_{};
        std::size_t filled_ = 0;
        std::uint16_t body_ = 0, padding_ = 0;
        std::uint8_t chunks_ = 0;

    public:
        auto enable(bool enabled) noexcept -> void { chunks_ = enabled ? padding_chunks : 0; }

        auto consume(Input& wire, auto decode) -> int {
            while (chunks_ && !wire.empty()) {
                if (filled_ < header_.size()) {
                    auto count = std::min(header_.size() - filled_, wire.size());
                    std::copy_n(wire.begin(), count, header_.begin() + filled_);
                    filled_ += count;
                    wire = wire.subspan(count);
                    if (filled_ < header_.size()) return NX_READY;
                    body_ = be16(header_);
                    padding_ = be16(Input(header_).last(2));
                }
                if (body_) {
                    auto count = std::min<std::size_t>(body_, wire.size());
                    auto input = wire.first(count);
                    auto result = decode(input);
                    auto used = count - input.size();
                    body_ -= static_cast<std::uint16_t>(used);
                    wire = wire.subspan(used);
                    if (result != NX_READY || body_) return result;
                }
                auto skip = std::min<std::size_t>(padding_, wire.size());
                padding_ -= static_cast<std::uint16_t>(skip);
                wire = wire.subspan(skip);
                if (padding_) return NX_READY;
                filled_ = 0;
                --chunks_;
            }
            return decode(wire);
        }
    };
}
