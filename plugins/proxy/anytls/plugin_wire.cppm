module;
#include <nexus/protocol_multiplex.h>

export module plugin.anytls.wire;
import std;

export namespace anytls {
    using Byte = std::uint8_t;
    using Input = std::span<Byte const>;
    using Bytes = std::span<Byte>;
    using Id = std::uint32_t;
    inline constexpr std::size_t header_size = 7, max_payload = 65535;
    inline constexpr std::string_view udp_destination = "sp.v2.udp-over-tcp.arpa";

    enum class Command : Byte {
        waste, syn, push, fin, settings, alert, padding, syn_ack,
        heart_request, heart_response, server_settings
    };

    auto bytes(std::string_view text) noexcept -> Input {
        return {reinterpret_cast<Byte const*>(text.data()), text.size()};
    }

    auto text(Input input) noexcept -> std::string_view {
        if (input.empty()) return {};
        return {reinterpret_cast<char const*>(input.data()), input.size()};
    }

    [[nodiscard]] auto decimal(std::string_view number) noexcept -> std::optional<std::uint32_t> {
        if (number.empty()) return {};
        std::uint32_t result;
        auto [end, error] = std::from_chars(number.data(), number.data() + number.size(), result);
        if (error != std::errc{} || end != number.data() + number.size()) return {};
        return result;
    }

    auto line(std::string_view& input) noexcept -> std::string_view {
        auto end = input.find('\n');
        auto result = input.substr(0, end);
        input.remove_prefix(end == input.npos ? input.size() : end + 1);
        return result;
    }

    struct Settings {
        std::uint32_t version = 0;
        std::string_view hash;
    };

    [[nodiscard]] auto parse_settings(Input payload, bool from_client) noexcept -> std::optional<Settings> {
        if (payload.size() > 8192) return {};
        auto rest = text(payload);
        Settings result;
        bool metadata = false;
        for (unsigned lines = 0; !rest.empty(); ++lines) {
            if (lines == 64) return {};
            auto item = line(rest);
            if (item.empty()) continue;
            if (std::ranges::any_of(item, [](unsigned char ch) { return ch < 32 || ch == 127; })) return {};
            auto pos = item.find('=');
            if (!pos || pos > 128) return {};
            auto key = item.substr(0, pos);
            auto value = item.substr(pos + 1);
            if (key == "v") {
                auto version = decimal(value);
                if (result.version || !version || !*version) return {};
                result.version = *version;
            } else if (key == "client") {
                if (std::exchange(metadata, true) || value.size() > 256) return {};
            } else if (key == "padding-md5") {
                if (!result.hash.empty() || value.size() != 32 ||
                    value.find_first_not_of("0123456789abcdef") != value.npos) return {};
                result.hash = value;
            }
        }
        if (!result.version || (from_client && result.hash.empty())) return {};
        return result;
    }

    auto read16(Byte const* p) noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>(p[0] << 8 | p[1]);
    }

    auto write16(Byte* p, std::uint16_t value) noexcept -> void {
        p[0] = static_cast<Byte>(value >> 8);
        p[1] = static_cast<Byte>(value);
    }

    auto header(Byte* p, Command command, Id id, std::size_t length = 0) noexcept -> void {
        p[0] = std::to_underlying(command);
        write16(p + 1, static_cast<std::uint16_t>(id >> 16));
        write16(p + 3, static_cast<std::uint16_t>(id));
        write16(p + 5, static_cast<std::uint16_t>(length));
    }

    // Power-of-two storage can become a stream's byte ring without copying.
    // Only a frame spanning multiple carrier reads can offer this ownership.
    struct Assembly {
        std::unique_ptr<Byte[]> data;
        std::size_t capacity = 0;

        auto take(this Assembly& self) noexcept -> std::unique_ptr<Byte[]> {
            self.capacity = 0;
            return std::move(self.data);
        }
    };

    struct Frame {
        Command command;
        Id id;
        Input payload;
        Assembly* assembly = nullptr;

        static auto parse(Input raw) noexcept -> Frame {
            auto id = (Id{read16(raw.data() + 1)} << 16) | read16(raw.data() + 3);
            return {static_cast<Command>(raw.front()), id, raw.subspan(header_size)};
        }
    };

    // Keep the header inline and leave payloads aligned at the start of
    // their allocation. A blocked frame remains pending until resume.
    class Decoder {
    public:
        enum class Waste : Byte { retain, discard };

    private:
        std::array<Byte, header_size> header_;
        Waste waste_;
        std::size_t prefix_ = 0, filled_ = 0;
        Assembly assembly_;

        auto append(this Decoder& self, Input& input, std::size_t length) -> void {
            auto n = std::min(input.size(), length - self.filled_);
            if (!n) return;
            auto& body = self.assembly_;
            if (length > body.capacity) {
                auto capacity = std::bit_ceil(length);
                body.data = std::make_unique_for_overwrite<Byte[]>(capacity);
                body.capacity = capacity;
            }
            std::copy_n(input.data(), n, body.data.get() + self.filled_);
            self.filled_ += n;
            input = input.subspan(n);
        }

    public:
        explicit Decoder(Waste waste = Waste::retain) noexcept : waste_(waste) {}

        template<class Dispatch>
        [[nodiscard]] auto feed(this Decoder& self, Input& input, Dispatch dispatch) -> int {
            while (!input.empty() || self.prefix_ == header_size) {
                if (!self.prefix_ && input.size() >= header_size) {
                    auto size = header_size + read16(input.data() + 5);
                    if (input.size() >= size) {
                        auto result = dispatch(Frame::parse(input.first(size)));
                        if (result != NX_READY) return result;
                        input = input.subspan(size);
                        continue;
                    }
                }
                if (self.prefix_ < header_size) {
                    auto part = input.first(std::min(input.size(), header_size - self.prefix_));
                    std::ranges::copy(part, self.header_.data() + self.prefix_);
                    self.prefix_ += part.size();
                    input = input.subspan(part.size());
                    if (self.prefix_ < header_size) break;
                }
                auto length = read16(self.header_.data() + 5);
                auto frame = Frame::parse(self.header_);
                if (self.waste_ == Waste::discard && frame.command == Command::waste) {
                    // Count fragmented padding without materializing it. A
                    // header alone still cannot acknowledge a stream open.
                    auto n = std::min(input.size(), length - self.filled_);
                    self.filled_ += n;
                    input = input.subspan(n);
                    if (self.filled_ < length) break;
                    auto result = dispatch(frame);
                    if (result != NX_READY) return result;
                    self.filled_ = 0;
                } else if (!self.filled_ && input.size() >= length) {
                    // Only the header crossed the read boundary.
                    frame.payload = input.first(length);
                    auto result = dispatch(frame);
                    if (result != NX_READY) {
                        if (result == NX_WAIT) self.append(input, length);
                        return result;
                    }
                    input = input.subspan(length);
                } else {
                    self.append(input, length);
                    if (self.filled_ < length) break;
                    frame.payload = {self.assembly_.data.get(), length};
                    frame.assembly = &self.assembly_;
                    auto result = dispatch(frame);
                    if (result != NX_READY) return result;
                    self.filled_ = 0;
                    if (self.assembly_.capacity > 4096) self.assembly_ = {};
                }
                self.prefix_ = 0;
            }
            return NX_READY;
        }
    };

    [[nodiscard]] auto encode_target(nx_destination const& d, Byte* output) noexcept -> std::size_t {
        if (d.network == NX_UDP) {
            output[0] = 3;
            output[1] = static_cast<Byte>(udp_destination.size());
            std::ranges::copy(udp_destination, output + 2);
            // The actual destination and port follow in the UoT preface.
            write16(output + 2 + udp_destination.size(), 0);
            return udp_destination.size() + 4;
        }
        if (d.network != NX_TCP || !d.port ||
            !(d.family == 4 ? d.length == 4 : d.family == 6 ? d.length == 16 : !d.family && d.length))
            return 0;
        output[0] = d.family == 4 ? 1 : d.family == 6 ? 4 : 3;
        std::size_t pos = 1;
        if (!d.family) output[pos++] = d.length;
        std::copy_n(d.host, d.length, output + pos);
        write16(output + pos + d.length, d.port);
        return pos + d.length + 2;
    }

    // Only the request prefix is retained. The rest of the same PUSH
    // belongs to the logical stream, including any pipelined UoT request.
    class Target {
        std::array<Byte, 259> raw_{};
        std::size_t size_ = 0;
    public:
        [[nodiscard]] auto parse(this Target& self, Input& data, nx_destination& d) noexcept -> int {
            auto take = [&](std::size_t n) {
                if (self.size_ < n) {
                    auto slice = data.first(std::min(n - self.size_, data.size()));
                    std::ranges::copy(slice, self.raw_.data() + self.size_);
                    self.size_ += slice.size();
                    data = data.subspan(slice.size());
                }
                return self.size_ >= n;
            };
            if (!take(1)) return NX_WAIT;
            std::size_t offset = 1;
            auto const* p = self.raw_.data();
            switch (p[0]) {
            case 1: d.family = 4; d.length = 4; break;
            case 4: d.family = 6; d.length = 16; break;
            case 3:
                if (!take(2)) return NX_WAIT;
                if (!p[1]) return -1;
                d.family = 0;
                d.length = p[1];
                offset = 2;
                break;
            default: return -1;
            }
            if (!take(offset + d.length + 2)) return NX_WAIT;
            std::copy_n(p + offset, d.length, d.host);
            d.port = read16(p + offset + d.length);
            d.network = !d.family && text({d.host, d.length}) == udp_destination ? NX_UDP : NX_TCP;
            return d.network == NX_UDP || d.port ? NX_READY : -1;
        }
    };
}
