export module plugin.naive.frames;
import std;

export namespace naive {
    inline constexpr std::uint8_t frame_count = 8;
    inline constexpr std::size_t payload_limit = 65535;
    inline constexpr std::size_t frame_overhead = 3 + 255;
    inline constexpr std::size_t max_growth = frame_count * frame_overhead;

    struct Encoder {
        std::uint8_t frames = 0;

        [[nodiscard]] auto finished(this Encoder const& self) noexcept -> bool {
            return self.frames == frame_count;
        }

        // The caller reserves frame headroom and supplies one random
        // byte per possible frame. Each payload is copied directly to wire.
        [[nodiscard]] auto write(this Encoder& self, std::span<std::uint8_t const> input,
                                 std::span<std::uint8_t> output,
                                 std::span<std::uint8_t const, frame_count> random) noexcept -> std::size_t {
            auto* cursor = output.data();
            if (input.empty()) return 0;
            while (!self.finished()) {
                auto count = std::min(input.size(), payload_limit);
                auto sample = random[self.frames++];
                auto padding = static_cast<std::uint8_t>(
                    count < 100 ? 255 - count + sample % (count + 1) : sample % 65);
                *cursor++ = static_cast<std::uint8_t>(count >> 8);
                *cursor++ = static_cast<std::uint8_t>(count);
                *cursor++ = padding;
                std::memcpy(cursor, input.data(), count);
                cursor += count;
                std::memset(cursor, 0, padding);
                cursor += padding;
                if (count == input.size()) return static_cast<std::size_t>(cursor - output.data());
                input = input.subspan(count);
            }
            std::memcpy(cursor, input.data(), input.size());
            return static_cast<std::size_t>(cursor - output.data()) + input.size();
        }
    };

    struct Decoded {
        std::size_t consumed, produced;
    };

    struct Decoder {
        std::uint16_t payload = 0;
        std::uint8_t frames = 0, header_bytes = 0, padding = 0;

        [[nodiscard]] auto finished(this Decoder const& self) noexcept -> bool {
            return self.frames == frame_count;
        }

        [[nodiscard]] auto at_boundary(this Decoder const& self) noexcept -> bool {
            return self.header_bytes == 0;
        }

        // Only a split header needs a byte count. Leave it at three while
        // draining the payload or padding so EOF still detects truncation.
        auto header(this Decoder& self, std::span<std::uint8_t const> bytes) noexcept -> std::size_t {
            if (!self.header_bytes && bytes.size() >= 3) {
                self.payload = static_cast<std::uint16_t>((bytes[0] << 8) | bytes[1]);
                self.padding = bytes[2];
                self.header_bytes = 3;
                return 3;
            }
            std::size_t used = 0;
            if (!self.header_bytes) {
                self.payload = static_cast<std::uint16_t>(bytes[used++] << 8);
                self.header_bytes = 1;
            }
            if (self.header_bytes == 1 && used < bytes.size()) {
                self.payload |= bytes[used++];
                self.header_bytes = 2;
            }
            if (self.header_bytes == 2 && used < bytes.size()) {
                self.padding = bytes[used++];
                self.header_bytes = 3;
            }
            return used;
        }

        [[nodiscard]] auto read(this Decoder& self, std::span<std::uint8_t const> input,
                                std::span<std::uint8_t> output) noexcept -> Decoded {
            std::size_t pos = 0, written = 0;
            auto copy = [&](std::size_t count) noexcept {
                count = std::min({count, input.size() - pos, output.size() - written});
                if (count && output.data() + written != input.data() + pos)
                    std::memmove(output.data() + written, input.data() + pos, count);
                written += count;
                pos += count;
                return count;
            };
            while (pos < input.size()) {
                if (self.finished()) {
                    copy(input.size() - pos);
                    break;
                }
                if (self.header_bytes != 3) {
                    pos += self.header(input.subspan(pos));
                    if (self.header_bytes != 3) break;
                }
                if (self.payload) {
                    self.payload -= static_cast<std::uint16_t>(copy(self.payload));
                    if (self.payload) break;
                }
                auto skip = std::min<std::size_t>(input.size() - pos, self.padding);
                pos += skip;
                self.padding -= static_cast<std::uint8_t>(skip);
                if (self.padding) break;
                self.header_bytes = 0;
                ++self.frames;
            }
            return {pos, written};
        }
    };
}
