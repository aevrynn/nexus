export module plugin.vless.wire;
import std;

export namespace nexus::vless {
    using Byte = std::uint8_t;
    using Bytes = std::span<Byte const>;
    using Buffer = std::span<Byte>;
    using UserId = std::array<Byte, 16>;

    inline constexpr std::string_view packet_address = "sp.packet-addr.v2fly.arpa";
    inline constexpr std::string_view vision_flow = "xtls-rprx-vision";
    // Version + ID + addon length + addons + command + port + kind + length + host.
    inline constexpr std::size_t max_request = 1 + 16 + 1 + 255 + 1 + 2 + 1 + 1 + 255;

    enum class Error { incomplete, malformed, unsupported, size, auth, closed, exhausted, random };
    enum class Command : Byte { connect = 1, datagram = 2, multiplex = 3 };
    enum class Family : Byte { domain = 0, ipv4 = 4, ipv6 = 6 };

    [[nodiscard]] inline auto bytes(std::string_view text) noexcept -> Bytes {
        return {reinterpret_cast<Byte const*>(text.data()), text.size()};
    }

    [[nodiscard]] inline auto text(Bytes data) noexcept -> std::string_view {
        return {reinterpret_cast<char const*>(data.data()), data.size()};
    }

    [[nodiscard]] inline auto word(Bytes in) noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>((in[0] << 8) | in[1]);
    }

    inline auto put(Buffer out, std::size_t value) noexcept -> void {
        out[0] = static_cast<Byte>(value >> 8);
        out[1] = static_cast<Byte>(value);
    }

    // Views never outlive the caller's wire buffer.
    struct Address {
        Family family{};
        std::uint16_t port{};
        Bytes host;

        [[nodiscard]] auto valid(this Address const& self) noexcept -> bool {
            switch (self.family) {
                case Family::ipv4: return self.host.size() == 4;
                case Family::ipv6: return self.host.size() == 16;
                case Family::domain: return !self.host.empty() && self.host.size() <= 255;
            }
            return false;
        }

        [[nodiscard]] auto is_packet_address(this Address const& self) noexcept -> bool {
            return self.family == Family::domain && text(self.host) == packet_address;
        }

        [[nodiscard]] auto wire_size(this Address const& self) noexcept -> std::size_t {
            return 3 + (self.family == Family::domain) + self.host.size();
        }

        auto write(this Address const& self, Buffer out) noexcept -> void {
            put(out, self.port);
            out[2] = self.family == Family::ipv4 ? 1 : self.family == Family::ipv6 ? 3 : 2;
            if (self.family == Family::domain) out[3] = static_cast<Byte>(self.host.size());
            std::ranges::copy(self.host, out.begin() + 3 + (self.family == Family::domain));
        }

        [[nodiscard]] static auto parse(Bytes input) noexcept -> std::expected<Address, Error> {
            if (input.size() < 3) return std::unexpected(Error::incomplete);
            Address result{.port = word(input)};
            std::size_t size;
            auto host = input.subspan(3);
            switch (input[2]) {
                case 1: result.family = Family::ipv4; size = 4; break;
                case 3: result.family = Family::ipv6; size = 16; break;
                case 2:
                    if (host.empty()) return std::unexpected(Error::incomplete);
                    size = host.front();
                    if (!size) return std::unexpected(Error::malformed);
                    host = host.subspan(1);
                    break;
                default: return std::unexpected(Error::unsupported);
            }
            if (size > host.size()) return std::unexpected(Error::incomplete);
            result.host = host.first(size);
            return result;
        }
    };

    struct Request {
        std::span<Byte const, 16> user;
        Command command;
        bool vision;
        Address target{};
        std::size_t consumed{};

        [[nodiscard]] auto valid(this Request const& self) noexcept -> bool {
            if (self.command == Command::multiplex) return true;
            auto const& address = self.target;
            if (!address.valid()) return false;
            if (!address.port && !(self.command == Command::datagram && address.is_packet_address())) return false;
            if (self.command == Command::datagram && self.vision) return false;
            return address.family != Family::domain || std::ranges::all_of(address.host, [](Byte c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
            });
        }

        [[nodiscard]] auto write(this Request const& self, Buffer out) noexcept
            -> std::expected<std::size_t, Error> {
            if (!self.valid()) return std::unexpected(Error::malformed);
            auto const addon = self.vision ? vision_flow.size() + 2 : 0;
            auto const total = 19 + addon + (self.command == Command::multiplex ? 0 : self.target.wire_size());
            if (total > out.size()) return std::unexpected(Error::size);
            out[0] = 0;
            std::ranges::copy(self.user, out.begin() + 1);
            out[17] = static_cast<Byte>(addon);
            if (self.vision) {
                out[18] = 0x0a;
                out[19] = static_cast<Byte>(vision_flow.size());
                std::ranges::copy(vision_flow, out.begin() + 20);
            }
            out[18 + addon] = std::to_underlying(self.command);
            if (self.command != Command::multiplex) self.target.write(out.subspan(19 + addon));
            return total;
        }
    };

    [[nodiscard]] inline auto varint(Bytes& input) noexcept -> std::optional<std::uint64_t> {
        std::uint64_t value = 0;
        for (unsigned shift = 0; shift < 64 && !input.empty(); shift += 7) {
            Byte next = input.front();
            input = input.subspan(1);
            if (shift == 63 && next > 1) return {};
            value |= static_cast<std::uint64_t>(next & 127) << shift;
            if (!(next & 128)) return value;
        }
        return {};
    }

    // Addons are protobuf messages. Unknown fields are skipped by wire type.
    [[nodiscard]] inline auto parse_flow(Bytes addons) noexcept -> std::expected<void, Error> {
        bool match = false;
        while (!addons.empty()) {
            auto tag = varint(addons);
            if (!tag || *tag < 8 || (*tag >> 3) > 0x1fffffff) return std::unexpected(Error::malformed);
            auto field = *tag >> 3;
            auto wire = *tag & 7;
            if (field <= 2 && wire != 2) return std::unexpected(Error::malformed);
            std::size_t count;
            switch (wire) {
                case 0:
                    if (!varint(addons)) return std::unexpected(Error::malformed);
                    continue;
                case 1: count = 8; break;
                case 2: {
                    auto length = varint(addons);
                    if (!length || *length > addons.size()) return std::unexpected(Error::malformed);
                    count = static_cast<std::size_t>(*length);
                    break;
                }
                case 5: count = 4; break;
                default: return std::unexpected(Error::unsupported);
            }
            if (count > addons.size()) return std::unexpected(Error::malformed);
            if (field == 1) match = text(addons.first(count)) == vision_flow;
            addons = addons.subspan(count);
        }
        if (!match) return std::unexpected(Error::unsupported);
        return {};
    }

    [[nodiscard]] inline auto parse_request(Bytes input) noexcept -> std::expected<Request, Error> {
        if (input.empty()) return std::unexpected(Error::incomplete);
        if (input.front() != 0) return std::unexpected(Error::unsupported);
        if (input.size() < 19) return std::unexpected(Error::incomplete);
        std::size_t addon = input[17];
        if (input.size() < 19 + addon) return std::unexpected(Error::incomplete);
        if (addon) {
            auto flow = parse_flow(input.subspan(18, addon));
            if (!flow) return std::unexpected(flow.error());
        }
        Request request{input.subspan<1, 16>(), static_cast<Command>(input[18 + addon]), addon != 0};
        request.consumed = 19 + addon;
        switch (request.command) {
            case Command::multiplex: return request;
            case Command::connect:
            case Command::datagram: break;
            default: return std::unexpected(Error::unsupported);
        }
        auto address = Address::parse(input.subspan(request.consumed));
        if (!address) return std::unexpected(address.error());
        request.target = *address;
        if (!request.valid()) return std::unexpected(Error::malformed);
        request.consumed += address->wire_size();
        return request;
    }

    // The request may be written before any response is available. Drop
    // the response prefix on the first receive, even across record splits.
    class Response {
        enum class Stage { version, length, addon };
        Stage stage_ = Stage::version;
        std::size_t remaining_ = 0;
    public:
        [[nodiscard]] auto complete(this Response const& self) noexcept -> bool {
            return self.stage_ == Stage::addon && self.remaining_ == 0;
        }
        [[nodiscard]] auto receive(this Response& self, Bytes input) noexcept
            -> std::expected<std::size_t, Error> {
            auto rest = input;
            if (self.stage_ == Stage::version && !rest.empty()) {
                if (rest.front() != 0) return std::unexpected(Error::unsupported);
                self.stage_ = Stage::length;
                rest = rest.subspan(1);
            }
            if (self.stage_ == Stage::length && !rest.empty()) {
                self.remaining_ = rest.front();
                self.stage_ = Stage::addon;
                rest = rest.subspan(1);
            }
            auto skip = std::min(self.remaining_, rest.size());
            self.remaining_ -= skip;
            return input.size() - rest.size() + skip;
        }
    };
}
