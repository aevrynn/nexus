export module plugin.wireguard.packet;
import std;

export namespace wireguard {
    using Key = std::array<std::uint8_t, 32>;
    using Mac = std::array<std::uint8_t, 16>;
    using Timestamp = std::array<std::uint8_t, 12>;
    using Bytes = std::span<std::uint8_t const>;
    using Clock = std::chrono::steady_clock;
    enum class Error {
        invalid_type, invalid_length, invalid_reserved, invalid_key, invalid_state, invalid_timestamp,
        authentication, replay, expired, too_old, counter_exhausted, not_confirmed, source, backend
    };
    enum class MessageType : std::uint8_t { initiation = 1, response = 2, cookie = 3, transport = 4 };
    inline constexpr std::size_t initiation_size = 148, response_size = 92, cookie_size = 64;
    inline constexpr std::size_t transport_header_size = 16, transport_overhead = 32;
    inline constexpr std::size_t max_datagram_size = 65535;
    inline constexpr std::uint64_t reject_after_messages = std::numeric_limits<std::uint64_t>::max() - 8192;
    inline constexpr auto reject_after_time = std::chrono::seconds(180);
    inline constexpr auto cookie_refresh_time = std::chrono::seconds(120);

    struct EndpointAddress {
        std::uint8_t family{};
        std::array<std::uint8_t, 16> address{};
        std::uint16_t port{};
        auto operator==(EndpointAddress const&) const -> bool = default;
    };

    inline auto ticks(Clock::time_point at) noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(at.time_since_epoch()).count());
    }
    template<class SourceClock = Clock>
    inline auto time_point(std::uint64_t ticks) noexcept -> typename SourceClock::time_point {
        return typename SourceClock::time_point(std::chrono::duration_cast<typename SourceClock::duration>(
            std::chrono::nanoseconds(ticks)));
    }
    template<std::endian Order, std::unsigned_integral T>
    inline auto load_integer(std::span<std::uint8_t const, sizeof(T)> data) noexcept -> T {
        T value;
        std::memcpy(&value, data.data(), sizeof(T));
        if constexpr (Order != std::endian::native) value = std::byteswap(value);
        return value;
    }
    inline auto load_le32(std::span<std::uint8_t const, 4> bytes) noexcept -> std::uint32_t {
        return load_integer<std::endian::little, std::uint32_t>(bytes);
    }
    template<std::endian Order, std::unsigned_integral T>
    inline auto store_integer(std::span<std::uint8_t, sizeof(T)> data, T value) noexcept -> void {
        if constexpr (Order != std::endian::native) value = std::byteswap(value);
        std::memcpy(data.data(), &value, sizeof(T));
    }
    struct PacketFields {
        std::uint32_t receiver;
        std::uint64_t counter;
    };
    struct Initiation {
        std::uint32_t sender{};
        Key ephemeral{};
        std::array<std::uint8_t, 48> encrypted_static{};
        std::array<std::uint8_t, 28> encrypted_timestamp{};
        Mac mac1{}, mac2{};
    };
    struct Response {
        std::uint32_t sender{}, receiver{};
        Key ephemeral{};
        Mac encrypted_empty{}, mac1{}, mac2{};
    };
    struct CookieReply {
        std::uint32_t receiver{};
        std::array<std::uint8_t, 24> nonce{};
        Key encrypted_cookie{};
    };
    struct TransportView {
        std::uint32_t receiver;
        std::uint64_t counter;
        Bytes ciphertext;
    };

    // The multi-peer receiver needs the receiver index before it can select
    // a reserved-byte profile. All other callers require canonical packets.
    [[nodiscard]] inline auto message_type(Bytes wire, PacketFields* fields = nullptr,
                                           bool* peer_reserved = nullptr) noexcept
        -> std::expected<MessageType, Error> {
        if (wire.size() < 4) return std::unexpected(Error::invalid_length);
        bool reserved = (wire[1] | wire[2] | wire[3]) != 0;
        if (peer_reserved) *peer_reserved = reserved;
        else if (reserved) return std::unexpected(Error::invalid_reserved);
        auto type = static_cast<MessageType>(wire[0]);
        switch (type) {
        case MessageType::initiation:
            if (wire.size() != initiation_size) return std::unexpected(Error::invalid_length);
            break;
        case MessageType::response:
            if (wire.size() != response_size) return std::unexpected(Error::invalid_length);
            if (fields) fields->receiver = load_le32(wire.subspan<8, 4>());
            break;
        case MessageType::cookie:
            if (wire.size() != cookie_size) return std::unexpected(Error::invalid_length);
            if (fields) fields->receiver = load_le32(wire.subspan<4, 4>());
            break;
        case MessageType::transport:
            if (wire.size() < transport_overhead || wire.size() > max_datagram_size)
                return std::unexpected(Error::invalid_length);
            if (fields) {
                fields->receiver = load_le32(wire.subspan<4, 4>());
                fields->counter = load_integer<std::endian::little, std::uint64_t>(wire.subspan<8, 8>());
            }
            break;
        default: return std::unexpected(Error::invalid_type);
        }
        return type;
    }
    inline auto encode(Initiation const& m) noexcept -> std::array<std::uint8_t, initiation_size> {
        std::array<std::uint8_t, initiation_size> out;
        store_integer<std::endian::little>(std::span(out).first<4>(), std::uint32_t{1});
        store_integer<std::endian::little>(std::span(out).subspan<4, 4>(), m.sender);
        std::ranges::copy(m.ephemeral, out.begin() + 8);
        std::ranges::copy(m.encrypted_static, out.begin() + 40);
        std::ranges::copy(m.encrypted_timestamp, out.begin() + 88);
        std::ranges::copy(m.mac1, out.begin() + 116);
        std::ranges::copy(m.mac2, out.begin() + 132);
        return out;
    }
    inline auto encode(Response const& m) noexcept -> std::array<std::uint8_t, response_size> {
        std::array<std::uint8_t, response_size> out;
        store_integer<std::endian::little>(std::span(out).first<4>(), std::uint32_t{2});
        store_integer<std::endian::little>(std::span(out).subspan<4, 4>(), m.sender);
        store_integer<std::endian::little>(std::span(out).subspan<8, 4>(), m.receiver);
        std::ranges::copy(m.ephemeral, out.begin() + 12);
        std::ranges::copy(m.encrypted_empty, out.begin() + 44);
        std::ranges::copy(m.mac1, out.begin() + 60);
        std::ranges::copy(m.mac2, out.begin() + 76);
        return out;
    }
    inline auto encode(CookieReply const& m) noexcept -> std::array<std::uint8_t, cookie_size> {
        std::array<std::uint8_t, cookie_size> out;
        store_integer<std::endian::little>(std::span(out).first<4>(), std::uint32_t{3});
        store_integer<std::endian::little>(std::span(out).subspan<4, 4>(), m.receiver);
        std::ranges::copy(m.nonce, out.begin() + 8);
        std::ranges::copy(m.encrypted_cookie, out.begin() + 32);
        return out;
    }
    [[nodiscard]] inline auto parse_initiation(Bytes wire) noexcept -> std::expected<Initiation, Error> {
        auto type = message_type(wire);
        if (!type) return std::unexpected(type.error());
        if (*type != MessageType::initiation) return std::unexpected(Error::invalid_type);
        Initiation out;
        out.sender = load_le32(wire.subspan<4, 4>());
        std::ranges::copy(wire.subspan<8, 32>(), out.ephemeral.begin());
        std::ranges::copy(wire.subspan<40, 48>(), out.encrypted_static.begin());
        std::ranges::copy(wire.subspan<88, 28>(), out.encrypted_timestamp.begin());
        std::ranges::copy(wire.subspan<116, 16>(), out.mac1.begin());
        std::ranges::copy(wire.subspan<132, 16>(), out.mac2.begin());
        return out;
    }
    [[nodiscard]] inline auto parse_response(Bytes wire) noexcept -> std::expected<Response, Error> {
        PacketFields fields;
        auto type = message_type(wire, &fields);
        if (!type) return std::unexpected(type.error());
        if (*type != MessageType::response) return std::unexpected(Error::invalid_type);
        Response out;
        out.sender = load_le32(wire.subspan<4, 4>());
        out.receiver = fields.receiver;
        std::ranges::copy(wire.subspan<12, 32>(), out.ephemeral.begin());
        std::ranges::copy(wire.subspan<44, 16>(), out.encrypted_empty.begin());
        std::ranges::copy(wire.subspan<60, 16>(), out.mac1.begin());
        std::ranges::copy(wire.subspan<76, 16>(), out.mac2.begin());
        return out;
    }
    [[nodiscard]] inline auto parse_cookie(Bytes wire) noexcept -> std::expected<CookieReply, Error> {
        PacketFields fields;
        auto type = message_type(wire, &fields);
        if (!type) return std::unexpected(type.error());
        if (*type != MessageType::cookie) return std::unexpected(Error::invalid_type);
        CookieReply out;
        out.receiver = fields.receiver;
        std::ranges::copy(wire.subspan<8, 24>(), out.nonce.begin());
        std::ranges::copy(wire.subspan<32, 32>(), out.encrypted_cookie.begin());
        return out;
    }
    [[nodiscard]] inline auto parse_transport(Bytes wire) noexcept -> std::expected<TransportView, Error> {
        PacketFields fields;
        auto type = message_type(wire, &fields);
        if (!type) return std::unexpected(type.error());
        if (*type != MessageType::transport) return std::unexpected(Error::invalid_type);
        return TransportView{fields.receiver, fields.counter, wire.subspan(transport_header_size)};
    }
    inline auto write_transport_header(std::span<std::uint8_t, transport_header_size> out,
                                       std::uint32_t receiver, std::uint64_t counter) noexcept -> void {
        store_integer<std::endian::little>(out.first<4>(), std::uint32_t{4});
        store_integer<std::endian::little>(out.subspan<4, 4>(), receiver);
        store_integer<std::endian::little>(out.subspan<8, 8>(), counter);
    }
    inline auto transport_nonce(std::uint64_t counter) noexcept -> std::array<std::uint8_t, 12> {
        std::array<std::uint8_t, 12> result{};
        store_integer<std::endian::little>(std::span(result).subspan<4, 8>(), counter);
        return result;
    }
    [[nodiscard]] inline auto make_timestamp(std::uint64_t seconds, std::uint32_t nanoseconds,
                                            bool coarse = true) noexcept -> std::expected<Timestamp, Error> {
        constexpr std::uint64_t base = 0x400000000000000a;
        if (seconds > std::numeric_limits<std::uint64_t>::max() - base || nanoseconds >= 1000000000)
            return std::unexpected(Error::invalid_timestamp);
        Timestamp result;
        if (coarse) nanoseconds &= ~std::uint32_t{0xffffff};
        store_integer<std::endian::big>(std::span(result).first<8>(), seconds + base);
        store_integer<std::endian::big>(std::span(result).last<4>(), nanoseconds);
        return result;
    }

    // One executor owns this RFC 6479 window. Only authenticated ciphertext
    // may advance it. Call check before AEAD and commit after a successful open.
    class ReplayWindow {
        std::array<std::uint64_t, 128> ring_{};
        std::uint64_t last_{};
    public:
        inline static constexpr std::uint64_t window_size = 8128;
        [[nodiscard]] auto check(this ReplayWindow const& self, std::uint64_t counter) noexcept
            -> std::expected<void, Error> {
            if (counter >= reject_after_messages) return std::unexpected(Error::counter_exhausted);
            if (counter > self.last_) return {};
            if (self.last_ - counter > window_size) return std::unexpected(Error::too_old);
            if (self.ring_[(counter >> 6) & 127] & (std::uint64_t{1} << (counter & 63)))
                return std::unexpected(Error::replay);
            return {};
        }
        auto commit_authenticated(this ReplayWindow& self, std::uint64_t counter) noexcept -> void {
            if (counter > self.last_) {
                auto current = self.last_ >> 6;
                auto blocks = (counter >> 6) - current;
                if (blocks >= self.ring_.size()) self.ring_.fill(0);
                else for (std::uint64_t i = 1; i <= blocks; ++i) self.ring_[(current + i) & 127] = 0;
                self.last_ = counter;
            }
            self.ring_[(counter >> 6) & 127] |= std::uint64_t{1} << (counter & 63);
        }
        auto last(this ReplayWindow const& self) noexcept -> std::uint64_t { return self.last_; }
    };
    class SendCounter {
        std::uint64_t next_=0;
    public:
        explicit SendCounter(std::uint64_t next=0) noexcept : next_(next) {}
        auto take(this SendCounter& self) noexcept -> std::expected<std::uint64_t,Error> {
            if (self.next_>=reject_after_messages) return std::unexpected(Error::counter_exhausted);
            return self.next_++;
        }
        auto next(this SendCounter const& self) noexcept -> std::uint64_t { return self.next_; }
    };
    enum class Provider { standard,warp };
    class ReservedProfile {
        Provider provider_=Provider::standard;
        std::array<std::uint8_t,3> bytes_{};
        ReservedProfile(Provider provider,std::array<std::uint8_t,3> bytes) noexcept : provider_(provider),bytes_(bytes) {}
    public:
        ReservedProfile()=default;
        [[nodiscard]] auto provider(this ReservedProfile const& self) noexcept -> Provider { return self.provider_; }
        auto operator==(ReservedProfile const&) const noexcept -> bool = default;
        static auto create(Provider provider,std::span<std::uint8_t const> bytes) noexcept -> std::expected<ReservedProfile,Error> {
            if (bytes.size()!=3 || (provider!=Provider::standard && provider!=Provider::warp) ||
                (provider==Provider::standard && std::ranges::any_of(bytes,[](auto c) { return c!=0; }))) return std::unexpected(Error::invalid_reserved);
            std::array<std::uint8_t,3> result; std::ranges::copy(bytes,result.begin()); return ReservedProfile(provider,result);
        }
        // The standard codec and MAC always see zero reserved bytes. The
        // provider value overwrites outbound bytes only after MAC generation;
        // replies need not echo it. Source authorization precedes restore.
        auto apply(this ReservedProfile const& self,std::span<std::uint8_t> wire) noexcept -> std::expected<void,Error> {
            auto type=message_type(wire); if (!type) return std::unexpected(type.error());
            std::ranges::copy(self.bytes_,wire.begin()+1); return {};
        }
        auto restore(this ReservedProfile const& self,std::span<std::uint8_t> wire,bool source_authorized,PacketFields* fields=nullptr) noexcept -> std::expected<MessageType,Error> {
            if (!source_authorized) return std::unexpected(Error::source);
            if (wire.size()<4) return std::unexpected(Error::invalid_length);
            if (self.provider_==Provider::standard && std::ranges::any_of(wire.subspan(1,3),[](auto c) { return c!=0; }))
                return std::unexpected(Error::invalid_reserved);
            auto original=std::array<std::uint8_t,3>{wire[1],wire[2],wire[3]};
            std::fill_n(wire.begin()+1,3,0);
            auto type=message_type(wire,fields);
            if (!type) { std::ranges::copy(original,wire.begin()+1); return std::unexpected(type.error()); }
            return *type;
        }
    };
}
