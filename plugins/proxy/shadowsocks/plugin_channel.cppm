module;
#include <nexus/protocol_plugin.h>
export module plugin.shadowsocks.channel;
import std;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.wire;

export namespace ss2022 {
    inline constexpr std::size_t max_response_overhead = 2 * 32 + header_size + 2 * tag_size;

    class Channel {
        Crypto crypto_;
        Aead key_;
        std::array<Byte, 12> nonce_{};
        bool active_ = false;

        // Each authenticated length and body consumes one little-endian
        // nonce. A provider error or overflow closes this direction.
        [[nodiscard]] auto apply(this Channel& self, bool sealing, Bytes input, Writable out) noexcept -> Result<void> {
            if (!std::exchange(self.active_, false)) return std::unexpected(Error::state);
            auto result = sealing ? self.crypto_.seal(self.key_, self.nonce_, {}, input, out)
                                  : self.crypto_.open(self.key_, self.nonce_, input, out);
            if (!result) return result;
            for (auto& byte : self.nonce_) {
                if (++byte) {
                    self.active_ = true;
                    break;
                }
            }
            return {};
        }

    public:
        explicit Channel(Crypto crypto) : crypto_(crypto) {}
        [[nodiscard]] auto started(this Channel const& self) noexcept -> bool { return self.key_ != nullptr; }

        [[nodiscard]] auto start(this Channel& self, Bytes key, Bytes salt) -> Result<void> {
            if (self.started()) return std::unexpected(Error::state);
            self.key_ = self.crypto_.session(key, salt);
            if (!self.key_) return std::unexpected(Error::backend);
            self.active_ = true;
            return {};
        }

        [[nodiscard]] auto seal(this Channel& self, Bytes input, Writable out) noexcept -> Result<void> {
            if (input.size() > max_body || out.size() != input.size() + tag_size)
                return std::unexpected(Error::length);
            return self.apply(true, input, out);
        }

        [[nodiscard]] auto open(this Channel& self, Bytes input, Writable out) noexcept -> Result<void> {
            if (out.size() > max_body || input.size() != out.size() + tag_size)
                return std::unexpected(Error::length);
            return self.apply(false, input, out);
        }

        [[nodiscard]] auto frame(this Channel& self, Bytes data, Writable out) noexcept -> Result<std::size_t> {
            if (data.empty() || data.size() > max_body || out.size() < data.size() + frame_overhead)
                return std::unexpected(Error::length);
            std::array<Byte, 2> length;
            write_be(length.data(), static_cast<std::uint16_t>(data.size()));
            auto header = self.seal(length, out.first<2 + tag_size>());
            if (!header) return std::unexpected(header.error());
            auto body = self.seal(data, out.subspan(2 + tag_size, data.size() + tag_size));
            if (!body) return std::unexpected(body.error());
            return data.size() + frame_overhead;
        }

        [[nodiscard]] auto prefix(this Channel& self, Id time, Bytes binding, std::size_t length,
                                  Writable out) noexcept -> Result<void> {
            if (length > max_body || (!binding.empty() && !valid_key_size(binding.size())))
                return std::unexpected(Error::length);
            std::array<Byte, header_size + 32> header;
            auto plain = Writable{header}.first(header_size + binding.size());
            write_prefix(plain, time, binding, static_cast<std::uint16_t>(length));
            return self.seal(plain, out);
        }
    };

    [[nodiscard]] inline auto packet_address(nx_destination const& target, Writable output) noexcept -> Result<Bytes> {
        if (!target.port || !target.length) return std::unexpected(Error::address);
        std::size_t start = 1;
        if (!target.family) {
            output[0] = 3;
            output[start++] = target.length;
        } else if (target.family == 4 && target.length == 4) {
            output[0] = 1;
        } else if (target.family == 6 && target.length == 16) {
            output[0] = 4;
        } else {
            return std::unexpected(Error::address);
        }
        std::memcpy(output.data() + start, target.host, target.length);
        write_be(output.data() + start + target.length, target.port);
        return output.first(start + target.length + 2);
    }

    [[nodiscard]] inline auto destination(nx_destination const& target, Writable output) noexcept -> Result<Bytes> {
        if (target.network == NX_UDP) {
            output[0] = 3;
            output[1] = static_cast<Byte>(udp_marker.size());
            std::memcpy(output.data() + 2, udp_marker.data(), udp_marker.size());
            write_be(output.data() + 2 + udp_marker.size(), std::uint16_t{});
            return output.first(udp_marker.size() + 4);
        }
        if (target.network != NX_TCP) return std::unexpected(Error::address);
        return packet_address(target, output);
    }

    [[nodiscard]] inline auto parse_destination(Bytes address, bool uot, nx_destination& target) noexcept
        -> Result<void> {
        auto number = port(address);
        auto type = address.front();
        auto host = address.subspan(type == 3 ? 2 : 1);
        host = host.first(host.size() - 2);
        if (!number) {
            if (!uot || type != 3 || host.size() != udp_marker.size() ||
                std::memcmp(host.data(), udp_marker.data(), host.size())) return std::unexpected(Error::address);
            target = {.network = NX_UDP};
            return {};
        }
        target.network = NX_TCP;
        target.family = type == 1 ? 4 : type == 4 ? 6 : 0;
        target.port = number;
        target.length = static_cast<Byte>(host.size());
        std::memcpy(target.host, host.data(), host.size());
        return {};
    }
}
