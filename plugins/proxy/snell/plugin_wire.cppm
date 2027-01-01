module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_datagram.h>
export module plugin.snell.wire;
import std;
import plugin.snell.crypto;
import plugin.snell.config;
import plugin.snell.record;

export namespace snell {
    enum class Command : Byte { ping = 0, connect = 1, reusable = 5, packets = 6 };
    inline constexpr std::size_t max_request = 3 + 255 + 1 + 255 + 2;
    struct Request {
        Command command;
        View user;
        View host;
        std::uint16_t port;
        View early;
    };

    [[nodiscard]] inline auto parse_request(View plain) noexcept -> Result<Request> {
        if (plain.size() < 3) return std::unexpected(Error::truncated);
        if (plain[0] != 1) return std::unexpected(Error::malformed);
        auto cmd = static_cast<Command>(plain[1]);
        auto n = plain[2];
        if (plain.size() < 3u + n) return std::unexpected(Error::truncated);
        auto id = plain.subspan(3, n);
        plain = plain.subspan(3u + n);
        if (cmd == Command::ping || cmd == Command::packets) return Request{cmd, id, {}, 0, plain};
        if (cmd != Command::connect && cmd != Command::reusable) return std::unexpected(Error::malformed);
        if (plain.empty()) return std::unexpected(Error::truncated);
        auto length = plain[0];
        if (!length) return std::unexpected(Error::malformed);
        if (plain.size() < 3u + length) return std::unexpected(Error::truncated);
        auto port = get16(plain, 1u + length);
        if (!port) return std::unexpected(Error::malformed);
        return Request{cmd, id, plain.subspan(1, length), port, plain.subspan(3u + length)};
    }

    [[nodiscard]] inline auto valid_host(View host) noexcept -> bool {
        return std::ranges::all_of(host, [](Byte b) { return b > 32 && b < 127 && b != '%'; });
    }
    [[nodiscard]] inline auto domain(View host) noexcept -> bool {
        return valid_host(host) && std::ranges::none_of(host, [](Byte b) { return b == ':' || b == '[' || b == ']'; });
    }

    [[nodiscard]] inline auto target(Services const& services, Request const& request, nx_destination& result)
        -> Result<void> {
        auto host = request.host;
        if (!valid_host(host)) return std::unexpected(Error::malformed);
        result.network = NX_TCP;
        result.port = request.port;
        auto family = services.parse_ip(reinterpret_cast<char const*>(host.data()), host.size(), result.host);
        if (family == 4 || family == 6) {
            result.family = static_cast<Byte>(family);
            result.length = family == 4 ? 4 : 16;
        } else {
            if (!domain(host)) return std::unexpected(Error::malformed);
            result.family = 0;
            result.length = static_cast<Byte>(host.size());
            std::ranges::copy(host, result.host);
        }
        return {};
    }

    [[nodiscard]] inline auto request(Config const& cfg, nx_destination const& dst, std::span<Byte, max_request> out)
        -> Result<View> {
        out[0] = 1;
        out[1] = std::to_underlying(dst.network == NX_UDP ? Command::packets : Command::reusable);
        out[2] = static_cast<Byte>(cfg.user.size());
        std::ranges::copy(cfg.user, out.begin() + 3);
        auto pos = 3 + cfg.user.size();
        if (dst.network == NX_UDP && cfg.udp) return out.first(pos);
        if (dst.network != NX_TCP || !dst.port || !dst.length) return std::unexpected(Error::malformed);
        auto length = dst.length;
        if (dst.family == 0) std::copy_n(dst.host, length, out.data() + pos + 1);
        else {
            if (!((dst.family == 4 && length == 4) || (dst.family == 6 && length == 16)))
                return std::unexpected(Error::malformed);
            auto count = cfg.services.format_ip(dst.family, dst.host, reinterpret_cast<char*>(out.data() + pos + 1), 256);
            if (count < 1 || count > 255) return std::unexpected(Error::malformed);
            length = static_cast<Byte>(count);
        }
        out[pos] = length;
        put16(out, pos + 1 + length, dst.port);
        return out.first(pos + 3 + length);
    }

    [[nodiscard]] inline auto read_packet(View data, bool request) noexcept -> Result<nx_uot_view> {
        std::size_t length = 0;
        Byte family = 0;
        if (request) {
            if (data.size() < 2 || data[0] != 1) return std::unexpected(Error::malformed);
            length = data[1];
            data = data.subspan(2);
        }
        if (!length) {
            if (data.empty() || (data[0] != 4 && data[0] != 6)) return std::unexpected(Error::malformed);
            family = data[0];
            length = family == 4 ? 4 : 16;
            data = data.subspan(1);
        }
        if (data.size() < length + 2) return std::unexpected(Error::truncated);
        auto port = get16(data, length);
        if (!port || (!family && !domain(data.first(length)))) return std::unexpected(Error::malformed);
        auto payload = data.subspan(length + 2);
        return nx_uot_view{data.data(), payload.data(), length, payload.size(), port, family};
    }

    [[nodiscard]] inline auto write_packet(View framed, bool request, Scratch& storage, std::size_t limit)
        -> Result<View> {
        nx_uot_view p;
        auto n = nx_uot_read(framed.data(), framed.size(), &p);
        if (n <= 0 || static_cast<std::size_t>(n) != framed.size() || !p.port || (!request && !p.family))
            return std::unexpected(Error::malformed);
        auto header = p.address_size + (request ? (p.family ? 5 : 4) : 3);
        if (header + p.payload_size > limit) return std::unexpected(Error::size);
        auto out = storage.space(header + p.payload_size);
        std::size_t pos = 0;
        if (request) {
            out[pos++] = 1;
            out[pos++] = p.family ? 0 : static_cast<Byte>(p.address_size);
        }
        if (p.family) out[pos++] = p.family;
        std::memcpy(out.data() + pos, p.address, p.address_size);
        put16(out, header - 2, p.port);
        if (p.payload_size) std::memcpy(out.data() + header, p.payload, p.payload_size);
        return out;
    }
}
