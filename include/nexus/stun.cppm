export module plugin.sdk.stun;
import std;

export namespace nexus::stun {
    using Bytes = std::span<std::uint8_t const>;
    using Transaction = std::array<std::uint8_t, 12>;
    inline constexpr std::size_t header_size = 20;
    inline constexpr std::array<std::uint8_t, 4> cookie{0x21, 0x12, 0xa4, 0x42};

    struct Endpoint {
        std::uint8_t family{};
        std::array<std::uint8_t, 16> address{};
        std::uint16_t port{};
        auto operator==(Endpoint const&) const -> bool = default;
    };

    enum class Error {
        incomplete, not_stun, wrong_type, invalid_length, invalid_attribute, invalid_address,
        wrong_transaction, missing_software, missing_fingerprint, invalid_fingerprint, conflicting_address
    };

    struct Message {
        std::uint16_t type;
        Transaction transaction;
        Bytes attributes;
        std::size_t consumed;
    };

    struct Response {
        Transaction transaction;
        Endpoint mapped;
        std::size_t consumed;
    };

    struct EncodedResponse {
        std::array<std::uint8_t, 44> bytes{};
        std::size_t size{};
        [[nodiscard]] auto view(this EncodedResponse const& self) noexcept -> Bytes {
            return std::span(self.bytes).first(self.size);
        }
    };

    namespace detail {
        [[nodiscard]] inline auto u16(Bytes bytes) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t(bytes[0]) << 8) | bytes[1]);
        }

        [[nodiscard]] inline auto u32(Bytes bytes) noexcept -> std::uint32_t {
            return (std::uint32_t(bytes[0]) << 24) | (std::uint32_t(bytes[1]) << 16) |
                   (std::uint32_t(bytes[2]) << 8) | bytes[3];
        }

        inline auto write16(std::span<std::uint8_t> bytes, std::uint16_t value) noexcept -> void {
            bytes[0] = static_cast<std::uint8_t>(value >> 8);
            bytes[1] = static_cast<std::uint8_t>(value);
        }

        inline auto write32(std::span<std::uint8_t> bytes, std::uint32_t value) noexcept -> void {
            for (unsigned i = 0; i < 4; ++i)
                bytes[i] = static_cast<std::uint8_t>(value >> (24 - i * 8));
        }

        [[nodiscard]] inline auto fingerprint(Bytes bytes) noexcept -> std::uint32_t {
            std::uint32_t crc = 0xffffffff;
            for (auto byte : bytes) {
                crc ^= byte;
                for (unsigned bit = 0; bit < 8; ++bit)
                    crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
            }
            return (~crc) ^ 0x5354554e;
        }

        [[nodiscard]] inline auto normalize(Endpoint peer) noexcept -> Endpoint {
            if (peer.family == 6 && peer.address[10] == 0xff && peer.address[11] == 0xff &&
                std::ranges::all_of(std::span(peer.address).first<10>(), [](auto b) { return b == 0; })) {
                auto bytes = peer.address;
                peer.family = 4;
                peer.address = {};
                std::copy_n(bytes.begin() + 12, 4, peer.address.begin());
            }
            return peer;
        }

        [[nodiscard]] inline auto mapped(Bytes attr, Transaction const& transaction, bool xored) noexcept
            -> std::expected<Endpoint, Error> {
            if (attr.size() < 4) return std::unexpected(Error::invalid_attribute);
            auto size = attr[1] == 1 ? 4u : attr[1] == 2 ? 16u : 0u;
            if (!size || attr.size() < 4 + size) return std::unexpected(Error::invalid_address);
            Endpoint out{size == 4 ? std::uint8_t{4} : std::uint8_t{6}, {}, u16(attr.subspan(2))};
            if (xored) out.port ^= 0x2112;
            for (unsigned i = 0; i < size; ++i)
                out.address[i] = attr[4 + i] ^ (xored ? (i < 4 ? cookie[i] : transaction[i - 4]) : 0);
            return normalize(out);
        }

        struct Attribute {
            std::uint16_t type;
            Bytes value;
        };

        // A fingerprint, when supplied, authenticates the preceding prefix
        // against transmission errors and must be the final attribute.
        class Attributes {
            Bytes packet_, remaining_;
        public:
            Attributes(Bytes packet, Message const& message) noexcept
                : packet_(packet), remaining_(message.attributes) {}

            [[nodiscard]] auto more(this Attributes const& self) noexcept -> bool {
                return !self.remaining_.empty();
            }

            [[nodiscard]] auto next(this Attributes& self) noexcept -> std::expected<Attribute, Error> {
                auto data = self.remaining_;
                if (data.size() < 4) return std::unexpected(Error::invalid_attribute);
                auto type = u16(data);
                auto size = u16(data.subspan(2));
                auto padded = (std::size_t(size) + 3) & ~std::size_t{3};
                if (padded > data.size() - 4) return std::unexpected(Error::invalid_attribute);
                auto value = data.subspan(4, size);
                if (type == 0x8028) {
                    auto offset = static_cast<std::size_t>(data.data() - self.packet_.data());
                    if (size != 4 || data.size() != 8 || u32(value) != fingerprint(self.packet_.first(offset)))
                        return std::unexpected(Error::invalid_fingerprint);
                }
                self.remaining_ = data.subspan(4 + padded);
                return Attribute{type, value};
            }
        };
    }

    [[nodiscard]] inline auto parse_message(Bytes packet) noexcept -> std::expected<Message, Error> {
        if (packet.size() < header_size) return std::unexpected(Error::incomplete);
        if ((packet.front() & 0xc0) || !std::ranges::equal(packet.subspan(4, 4), cookie))
            return std::unexpected(Error::not_stun);
        auto size = detail::u16(packet.subspan(2));
        if (size % 4) return std::unexpected(Error::invalid_length);
        if (packet.size() - header_size < size) return std::unexpected(Error::incomplete);
        Message result{detail::u16(packet), {}, packet.subspan(header_size, size), header_size + size};
        std::copy_n(packet.begin() + 8, result.transaction.size(), result.transaction.begin());
        return result;
    }

    [[nodiscard]] inline auto parse_response(Bytes packet, std::optional<Transaction> expected = {}) noexcept
        -> std::expected<Response, Error> {
        auto message = parse_message(packet);
        if (!message) return std::unexpected(message.error());
        if (message->type != 0x0101) return std::unexpected(Error::wrong_type);
        if (expected && message->transaction != *expected) return std::unexpected(Error::wrong_transaction);
        std::optional<Endpoint> canonical, fallback;
        for (detail::Attributes it(packet, *message); it.more();) {
            auto item = it.next();
            if (!item) return std::unexpected(item.error());
            if (item->type != 0x0020 && item->type != 0x8020 && item->type != 0x0001) continue;
            bool xored = item->type != 0x0001;
            auto address = detail::mapped(item->value, message->transaction, xored);
            if (!address) return std::unexpected(address.error());
            auto& destination = xored ? canonical : fallback;
            if (destination && *destination != *address) return std::unexpected(Error::conflicting_address);
            destination = *address;
        }
        if (canonical) return Response{message->transaction, *canonical, message->consumed};
        if (fallback) return Response{message->transaction, *fallback, message->consumed};
        return std::unexpected(Error::invalid_address);
    }

    [[nodiscard]] inline auto parse_binding_request(Bytes packet, std::optional<std::string_view> software) noexcept
        -> std::expected<Transaction, Error> {
        auto message = parse_message(packet);
        if (!message) return std::unexpected(message.error());
        if (message->type != 0x0001) return std::unexpected(Error::wrong_type);
        if (message->consumed != packet.size()) return std::unexpected(Error::invalid_length);
        bool named = false, fingerprint = false;
        for (detail::Attributes it(packet, *message); it.more();) {
            auto item = it.next();
            if (!item) return std::unexpected(item.error());
            if (item->type == 0x8022 && software &&
                std::string_view(reinterpret_cast<char const*>(item->value.data()), item->value.size()) == *software)
                named = true;
            if (item->type == 0x8028) fingerprint = true;
        }
        if (software && !named) return std::unexpected(Error::missing_software);
        if (software && !fingerprint) return std::unexpected(Error::missing_fingerprint);
        return message->transaction;
    }

    // The caller supplies its SOFTWARE attribute. The terminal NUL is
    // excluded and each value is padded to the next four-byte boundary.
    template<std::size_t N>
        requires (N > 1 && N <= 764)
    [[nodiscard]] auto encode_request(Transaction const& transaction, char const (&software)[N]) noexcept
        -> std::array<std::uint8_t, 32 + ((N + 2) & ~std::size_t{3})> {
        constexpr auto padded = (N + 2) & ~std::size_t{3};
        std::array<std::uint8_t, 32 + padded> result{};
        result[1] = 1;
        auto buffer = std::span(result);
        detail::write16(buffer.subspan(2), 12 + padded);
        std::ranges::copy(cookie, result.begin() + 4);
        std::ranges::copy(transaction, result.begin() + 8);
        detail::write16(buffer.subspan(20), 0x8022);
        detail::write16(buffer.subspan(22), N - 1);
        std::copy_n(software, N - 1, result.begin() + 24);
        auto tail = buffer.last(8);
        detail::write16(tail, 0x8028);
        detail::write16(tail.subspan(2), 4);
        detail::write32(tail.subspan(4), detail::fingerprint(buffer.first(24 + padded)));
        return result;
    }

    [[nodiscard]] inline auto encode_response(Transaction const& transaction, Endpoint peer) noexcept
        -> std::expected<EncodedResponse, Error> {
        peer = detail::normalize(peer);
        auto size = peer.family == 4 ? 4u : peer.family == 6 ? 16u : 0u;
        if (!size) return std::unexpected(Error::invalid_address);
        EncodedResponse result;
        result.size = 28 + size;
        auto output = std::span(result.bytes);
        detail::write16(output, 0x0101);
        detail::write16(output.subspan(2), static_cast<std::uint16_t>(8 + size));
        std::ranges::copy(cookie, output.begin() + 4);
        std::ranges::copy(transaction, output.begin() + 8);
        detail::write16(output.subspan(20), 0x0020);
        detail::write16(output.subspan(22), static_cast<std::uint16_t>(4 + size));
        output[25] = size == 4 ? 1 : 2;
        detail::write16(output.subspan(26), peer.port ^ 0x2112);
        for (unsigned i = 0; i < size; ++i)
            output[28 + i] = peer.address[i] ^ (i < 4 ? cookie[i] : transaction[i - 4]);
        return result;
    }
}
