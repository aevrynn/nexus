module;
#include <nexus/protocol_quic_profile.h>
export module plugin.tuic.wire;
import std;
import plugin.tuic.profile;

export namespace tuic_plugin {
    inline constexpr Byte version = 5;
    inline constexpr std::size_t max_connect = 2 + 4 + 255;
    inline constexpr std::size_t auth_size = 50;
    static_assert(initial.data > auth_size && initial.uni_bytes >= auth_size);
    enum class Command : Byte { authenticate, connect, packet, dissociate, heartbeat };
    enum class DecodeError { incomplete, malformed };

    [[nodiscard]] inline auto view(Bytes b) noexcept -> nx_quic_bytes { return {b.data(), b.size()}; }

    inline auto put(std::uint8_t* out, std::uint16_t value) noexcept -> void {
        out[0] = static_cast<Byte>(value >> 8);
        out[1] = static_cast<Byte>(value);
    }
    [[nodiscard]] inline auto get(Byte const* p) noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
    }

    struct Target {
        nx_destination destination;
        std::size_t size;
    };

    [[nodiscard]] inline auto read_target(Bytes bytes, Byte network, nx_destination& target) noexcept
        -> std::expected<std::size_t, DecodeError> {
        if (bytes.empty()) return std::unexpected(DecodeError::incomplete);
        std::size_t offset = 1;
        Byte family = 0, length;
        switch (bytes.front()) {
        case 0:
            if (bytes.size() < 2) return std::unexpected(DecodeError::incomplete);
            length = bytes[offset++];
            if (!length) return std::unexpected(DecodeError::malformed);
            break;
        case 1: family = 4; length = 4; break;
        case 2: family = 6; length = 16; break;
        case 255:
            if (network == NX_TCP) return std::unexpected(DecodeError::malformed);
            target = {.network = network, .family = 255};
            return 1;
        default: return std::unexpected(DecodeError::malformed);
        }
        if (offset + length + 2 > bytes.size()) return std::unexpected(DecodeError::incomplete);
        target = {.network = network, .family = family, .length = length,
                  .port = get(bytes.data() + offset + length)};
        std::memcpy(target.host, bytes.data() + offset, length);
        return offset + length + 2;
    }

    [[nodiscard]] inline auto read_target(Bytes bytes, Byte network) noexcept
        -> std::expected<Target, DecodeError> {
        Target result;
        auto size = read_target(bytes, network, result.destination);
        if (!size) return std::unexpected(size.error());
        result.size = *size;
        return result;
    }

    [[nodiscard]] inline auto write_target(Byte* out, nx_destination const& target) noexcept
        -> std::size_t {
        auto* start = out;
        if (target.family == 4 && target.length == 4) *out++ = 1;
        else if (target.family == 6 && target.length == 16) *out++ = 2;
        else if (!target.family && target.length) {
            *out++ = 0;
            *out++ = target.length;
        } else return 0;
        std::memcpy(out, target.host, target.length);
        put(out + target.length, target.port);
        return static_cast<std::size_t>(out - start) + target.length + 2;
    }

    struct Packet {
        std::uint16_t association, id;
        Byte count, index;
        nx_destination target;
        Bytes payload;
    };

    [[nodiscard]] inline auto decode_packet(Bytes wire) noexcept -> std::optional<Packet> {
        if (wire.size() < 11 || wire[7] >= wire[6] || wire[6] > 64) return {};
        Packet packet;
        auto size = read_target(wire.subspan(10), NX_UDP, packet.target);
        if (!size) return {};
        packet.payload = wire.subspan(10 + *size);
        if (packet.payload.size() != get(wire.data() + 8)) return {};
        packet.association = get(wire.data() + 2);
        packet.id = get(wire.data() + 4);
        packet.count = wire[6];
        packet.index = wire[7];
        return packet;
    }

    // Only incomplete packets allocate. The completing fragment borrows
    // input through the synchronous delivery. A rejected completion keeps
    // the previously accepted parts until their original expiry.
    class Fragments {
        struct Partial {
            std::uint16_t association, id;
            Byte count;
            std::uint64_t expiry, stamp, present{};
            std::size_t bytes{};
            nx_destination target;
            std::vector<std::vector<Byte>> parts;
            explicit Partial(Packet const& p, std::uint64_t now)
                : association(p.association), id(p.id), count(p.count),
                  expiry(std::min<std::uint64_t>(now, UINT64_MAX - ttl) + ttl),
                  stamp(0), target(p.target), parts(p.count) {}
        };
        static constexpr std::uint64_t ttl = 5'000'000'000;
        static constexpr std::size_t limit = 64;
        std::vector<std::unique_ptr<Partial>> packets_;
        std::uint64_t stamp_{}, expiry_{};

        auto remove(this Fragments& self, std::size_t i) noexcept -> void {
            auto& packets = self.packets_;
            auto earliest = self.expiry_ == packets[i]->expiry;
            if (i + 1 != packets.size()) packets[i] = std::move(packets.back());
            packets.pop_back();
            if (earliest) {
                self.expiry_ = 0;
                for (auto const& packet : packets)
                    if (!self.expiry_ || self.expiry_ > packet->expiry) self.expiry_ = packet->expiry;
            }
        }
    public:
        [[nodiscard]] auto pending(this Fragments const& self) noexcept -> std::size_t { return self.packets_.size(); }
        [[nodiscard]] auto expiry(this Fragments const& self) noexcept -> std::uint64_t { return self.expiry_; }

        auto expire(this Fragments& self, std::uint64_t now, std::optional<std::uint16_t> id = {}) noexcept -> void {
            if (!id && (!self.expiry_ || self.expiry_ > now)) return;
            self.expiry_ = 0;
            for (std::size_t i = 0; i < self.packets_.size();) {
                auto& item = *self.packets_[i];
                if (item.expiry <= now || item.association == id) self.remove(i);
                else {
                    if (!self.expiry_ || item.expiry < self.expiry_) self.expiry_ = item.expiry;
                    ++i;
                }
            }
        }

        auto feed(this Fragments& self, Packet const& p, std::uint64_t now, auto&& deliver) -> void {
            self.expire(now);
            if (p.count == 1) {
                deliver(p.target, p.payload);
                return;
            }
            auto& packets = self.packets_;
            std::size_t i = 0, oldest = 0;
            for (; i < packets.size(); ++i) {
                auto const& item = *packets[i];
                if (item.association == p.association && item.id == p.id) break;
                if (item.stamp < packets[oldest]->stamp) oldest = i;
            }
            if (i == packets.size()) {
                if (i == limit) { self.remove(oldest); --i; }
                auto& first = *packets.emplace_back(std::make_unique<Partial>(p, now));
                if (!self.expiry_ || first.expiry < self.expiry_) self.expiry_ = first.expiry;
            }
            auto& item = *packets[i];
            auto& target = item.target;
            if (target.family == 255) target = p.target;
            if (item.count != p.count || (p.target.family != 255 &&
                (target.family != p.target.family || target.port != p.target.port ||
                 target.length != p.target.length || std::memcmp(target.host, p.target.host, target.length)))) {
                self.remove(i);
                return;
            }
            auto bit = std::uint64_t{1} << p.index;
            if (item.present & bit) return;
            if (p.payload.size() > 65535 - item.bytes) {
                self.remove(i);
                return;
            }
            if (std::popcount(item.present) + 1 == p.count) {
                auto total = item.bytes + p.payload.size();
                auto storage = std::make_unique_for_overwrite<Byte[]>(total);
                auto* out = storage.get();
                for (std::size_t n = 0; n < p.count; ++n) {
                    auto source = n == p.index ? p.payload : Bytes(item.parts[n]);
                    out = std::ranges::copy(source, out).out;
                }
                if (deliver(target, Bytes(storage.get(), total))) self.remove(i);
                return;
            }
            item.parts[p.index].assign(p.payload.begin(), p.payload.end());
            item.present |= bit;
            item.bytes += p.payload.size();
            item.stamp = ++self.stamp_;
        }
    };

    [[nodiscard]] inline auto transmit(nx_quic_port_v1 const& port, nx_destination const& target,
        std::uint16_t id, std::uint16_t packet, Bytes payload, bool stream, std::size_t mtu, bool early) -> int {
        std::array<Byte, 10 + 4 + 255> header;
        auto address_size = write_target(header.data() + 10, target);
        auto length = 10 + address_size;
        if (!address_size || mtu <= length || payload.size() > 65535) return NX_QUIC_ERROR;
        auto chunk = mtu - length;
        header[0] = version;
        header[1] = static_cast<Byte>(Command::packet);
        put(header.data() + 2, id);
        put(header.data() + 4, packet);
        nx_quic_bytes prefix{header.data(), length};
        // A single DATAGRAM is atomic. The host already tests queue space
        // before accepting it, and BLOCKED consumes neither borrowed range.
        if (!stream && payload.size() <= chunk) {
            header[6] = 1;
            header[7] = 0;
            put(header.data() + 8, static_cast<std::uint16_t>(payload.size()));
            return port.datagram(port.context, -1, prefix, view(payload));
        }
        auto count = payload.size() <= chunk ? 1 : 1 + (payload.size() - 1) / chunk;
        if (count > 64) return NX_QUIC_ERROR;
        auto credit = port.forward->available(port.context);
        if (stream ? credit.uni_streams < count + early : credit.datagrams < count) return NX_QUIC_BLOCKED;
        header[6] = static_cast<Byte>(count);
        for (Byte i = 0; i < count; ++i) {
            auto part = payload.first(std::min(payload.size(), chunk));
            header[7] = i;
            put(header.data() + 8, static_cast<std::uint16_t>(part.size()));
            if (stream) {
                auto* uni = port.open(port.context, NX_QUIC_UNIDIRECTIONAL);
                if (!uni || port.write_record(port.context, uni->id, prefix, view(part))) return NX_QUIC_ERROR;
                std::size_t ignored{};
                if (port.write(port.context, uni->id, {}, NX_QUIC_END, &ignored)) return NX_QUIC_ERROR;
            } else if (port.datagram(port.context, -1, prefix, view(part))) return NX_QUIC_ERROR;
            payload = payload.subspan(part.size());
        }
        return NX_QUIC_OK;
    }
}
