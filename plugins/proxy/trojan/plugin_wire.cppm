export module plugin.trojan.wire;
import std;

export namespace trojan {
    using Byte = std::uint8_t;
    using Input = std::span<Byte const>;
    inline constexpr std::size_t digest_size = 28;
    inline constexpr std::size_t key_size = 2 * digest_size;
    inline constexpr std::size_t address_offset = key_size + 4; // CRLF, command, address type
    inline constexpr std::size_t max_header = address_offset + 1 + 255 + 4;

    template<std::size_t N>
    class Secret {
        std::array<Byte, N> bytes_;

    public:
        Secret() = default;
        Secret(Secret const&) = delete;
        auto operator=(Secret const&) -> Secret& = delete;

        ~Secret() {
            for (auto& byte : std::span<volatile Byte>{bytes_.data(), N}) byte = 0;
        }

        auto bytes(this Secret& self) noexcept -> std::span<Byte, N> { return self.bytes_; }
        auto bytes(this Secret const& self) noexcept -> std::span<Byte const, N> { return self.bytes_; }
    };

    using Key = Secret<key_size>;

    inline auto encode_key(Key& key, Secret<digest_size> const& digest) noexcept -> void {
        constexpr std::string_view hex = "0123456789abcdef";
        auto out = key.bytes().begin();
        for (auto byte : digest.bytes()) {
            *out++ = hex[byte >> 4];
            *out++ = hex[byte & 15];
        }
    }

    enum class Command : Byte { connect = 1, associate = 3 };
    enum class Family : Byte { domain = 0, ipv4 = 4, ipv6 = 6 };
    enum class Tag : Byte { ipv4 = 1, domain = 3, ipv6 = 4 };
    enum class Error { key = -1, command = -2, address = -3, frame = -4, no_space = -5 };

    struct Request {
        Command command;
        Family family;
        Input host;
        std::uint16_t port;

        [[nodiscard]] auto size(this Request const& self) noexcept -> std::size_t {
            return address_offset + (self.family == Family::domain) + self.host.size() + 4;
        }

        [[nodiscard]] auto valid(this Request const& self) noexcept -> bool {
            if (!self.port && self.command == Command::connect) return false;
            switch (self.family) {
            case Family::ipv4: return self.host.size() == 4;
            case Family::ipv6: return self.host.size() == 16;
            case Family::domain:
                return !self.host.empty() && self.host.size() <= 255 &&
                    std::ranges::all_of(self.host, [](Byte c) { return c >= 33 && c <= 126; });
            }
            return false;
        }

        [[nodiscard]] auto write(this Request const& self, Key const& key, std::span<Byte> buffer) noexcept
            -> std::expected<std::size_t, Error> {
            if (!self.valid()) return std::unexpected(Error::address);
            if (buffer.size() < self.size()) return std::unexpected(Error::no_space);
            auto next = std::ranges::copy(key.bytes(), buffer.begin()).out;
            *next++ = '\r';
            *next++ = '\n';
            *next++ = std::to_underlying(self.command);
            switch (self.family) {
            case Family::ipv4: *next++ = std::to_underlying(Tag::ipv4); break;
            case Family::ipv6: *next++ = std::to_underlying(Tag::ipv6); break;
            case Family::domain:
                *next++ = std::to_underlying(Tag::domain);
                *next++ = static_cast<Byte>(self.host.size());
                break;
            }
            next = std::ranges::copy(self.host, next).out;
            *next++ = static_cast<Byte>(self.port >> 8);
            *next++ = static_cast<Byte>(self.port);
            *next++ = '\r';
            *next = '\n';
            return self.size();
        }
    };

    // The host keeps the prefix intact. Only inspect newly arrived password bytes.
    // A successful empty result requests another read without consuming the prefix.
    [[nodiscard]] inline auto parse(Input prefix, std::size_t checked) noexcept
        -> std::expected<std::optional<Request>, Error> {
        auto key = prefix.first(std::min(key_size, prefix.size()));
        for (auto c : key.subspan(checked))
            if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return std::unexpected(Error::key);

        if (prefix.size() <= key_size) return std::nullopt;
        if (prefix[key_size] != '\r' ||
            (prefix.size() > key_size + 1 && prefix[key_size + 1] != '\n'))
            return std::unexpected(Error::frame);
        if (prefix.size() <= key_size + 2) return std::nullopt;
        auto command = static_cast<Command>(prefix[key_size + 2]);
        if (command != Command::connect && command != Command::associate)
            return std::unexpected(Error::command);

        if (prefix.size() < address_offset) return std::nullopt;
        std::size_t start = address_offset;
        std::size_t length;
        Family family;
        switch (static_cast<Tag>(prefix[address_offset - 1])) {
        case Tag::ipv4: family = Family::ipv4; length = 4; break;
        case Tag::ipv6: family = Family::ipv6; length = 16; break;
        case Tag::domain:
            if (prefix.size() == start) return std::nullopt;
            family = Family::domain;
            length = prefix[start++];
            if (!length) return std::unexpected(Error::address);
            break;
        default: return std::unexpected(Error::address);
        }

        auto end = start + length;
        if (prefix.size() < end + 2) return std::nullopt;
        Request request{command, family, prefix.subspan(start, length),
                        static_cast<std::uint16_t>((prefix[end] << 8) | prefix[end + 1])};
        if (!request.valid()) return std::unexpected(Error::address);
        if (prefix.size() < end + 4) return std::nullopt;
        if (prefix[end + 2] != '\r' || prefix[end + 3] != '\n') return std::unexpected(Error::frame);
        return request;
    }
}
