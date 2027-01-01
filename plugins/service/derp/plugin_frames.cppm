module;
#include <nexus/protocol_services.h>
export module plugin.derp.frames;
import std;

export namespace derp {
    using Key = std::array<std::uint8_t, 32>;
    using Bytes = std::span<std::uint8_t const>;
    inline constexpr std::size_t info_limit = 4096;
    inline constexpr std::size_t envelope_size = 32 + 24 + 16;
    inline constexpr std::size_t packet_limit = 65536;
    enum class Type : std::uint8_t {
        server_key = 1, client_info = 2, server_info = 3, send = 4, receive = 5,
        keepalive = 6, preferred = 7, gone = 8, forward = 10, ping = 18, pong = 19, health = 20
    };

    [[nodiscard]] inline auto text(std::string_view s) noexcept -> nx_option_text {
        return {s.data(), s.size()};
    }
    [[nodiscard]] inline auto bytes(std::string_view s) noexcept -> Bytes {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }
    [[nodiscard]] inline auto view(nx_option_text s) noexcept -> std::string_view {
        return s.size ? std::string_view(s.data, s.size) : std::string_view{};
    }

    struct Frame {
        Type type;
        Bytes payload;
    };
    enum class DecodeError { oversize, malformed };

    // Complete frames borrow the read buffer. Across reads we retain only
    // what the relay consumes, but always wait for the entire frame before
    // reporting activity or replying. An ignored frame needs no payload.
    class Decoder {
        static constexpr std::size_t header_size = 5;
        std::array<std::uint8_t, header_size> header_;
        std::uint8_t used_{};
        Type type_{};
        std::array<std::uint8_t, 8> ping_;
        std::uint32_t remaining_{}, retained_{}, buffered_{}, capacity_{};
        std::unique_ptr<std::uint8_t[]> scratch_;

        [[nodiscard]] auto parse_header(this Decoder& self, std::uint8_t const* header)
            noexcept -> std::expected<void, DecodeError> {
            self.type_ = static_cast<Type>(header[0]);
            auto len = std::uint32_t(header[1]) << 24 | std::uint32_t(header[2]) << 16 |
                       std::uint32_t(header[3]) << 8 | header[4];
            self.remaining_ = len;
            self.retained_ = len;
            switch (self.type_) {
            case Type::send:
                if (len < 32) return std::unexpected(DecodeError::malformed);
                if (len > packet_limit + 32) return std::unexpected(DecodeError::oversize);
                break;
            case Type::client_info:
                if (len <= envelope_size) return std::unexpected(DecodeError::malformed);
                if (len > info_limit + envelope_size) return std::unexpected(DecodeError::oversize);
                break;
            case Type::preferred:
                if (len != 1) return std::unexpected(DecodeError::malformed);
                break;
            case Type::ping:
                if (len < 8) return std::unexpected(DecodeError::malformed);
                if (len > 1024 * 1024) return std::unexpected(DecodeError::oversize);
                self.retained_ = 8;
                break;
            default: {
                auto limit = self.type_ == Type::receive ? packet_limit + 32 :
                             self.type_ == Type::forward ? packet_limit + 64 : 1024 * 1024;
                if (len > limit) return std::unexpected(DecodeError::oversize);
                self.retained_ = 0;
                break;
            }
            }
            return {};
        }

        // Only a split SendPacket or ClientInfo can need heap storage.
        [[nodiscard]] auto fragment(this Decoder& self, Bytes& data) -> std::optional<Frame> {
            auto n = std::min<std::size_t>(self.remaining_, data.size());
            auto take = std::min<std::size_t>(self.retained_ - self.buffered_, n);
            auto storage = self.retained_ <= self.ping_.size() ? self.ping_.data() : self.scratch_.get();
            if (take) {
                if (self.retained_ > self.ping_.size() && self.capacity_ < self.retained_) {
                    self.scratch_ = std::make_unique_for_overwrite<std::uint8_t[]>(self.retained_);
                    self.capacity_ = self.retained_;
                    storage = self.scratch_.get();
                }
                std::copy_n(data.data(), take, storage + self.buffered_);
                self.buffered_ += static_cast<std::uint32_t>(take);
            }
            data = data.subspan(n);
            self.remaining_ -= static_cast<std::uint32_t>(n);
            if (self.remaining_) return std::nullopt;
            self.buffered_ = 0;
            return Frame{self.type_, {storage, self.retained_}};
        }

    public:
        [[nodiscard]] auto next(this Decoder& self, Bytes& data)
            -> std::expected<std::optional<Frame>, DecodeError> {
            if (!self.remaining_) {
                auto header = data.data();
                if (!self.used_ && data.size() >= header_size) {
                    data = data.subspan(header_size);
                } else {
                    auto n = std::min(header_size - self.used_, data.size());
                    std::copy_n(data.data(), n, self.header_.data() + self.used_);
                    self.used_ += static_cast<std::uint8_t>(n);
                    data = data.subspan(n);
                    if (self.used_ != header_size) return std::nullopt;
                    self.used_ = 0;
                    header = self.header_.data();
                }
                if (auto result = self.parse_header(header); !result) return std::unexpected(result.error());
            }
            // A read may end exactly after the header. A contiguous payload
            // on the next call can still be borrowed in full.
            if (self.buffered_ || data.size() < self.remaining_) return self.fragment(data);
            auto payload = data.first(self.retained_);
            data = data.subspan(self.remaining_);
            self.remaining_ = 0;
            return Frame{self.type_, payload};
        }
    };

    struct Channel {
        nx_service_channel_v1 const& host;

        // Prefix and body are copied straight to the destination's write
        // queue. No intermediate event vector or borrowed tail escapes.
        template<std::size_t N = 0>
        [[nodiscard]] auto send(this Channel const& self, std::uint64_t id, Type type,
                                std::array<std::uint8_t, N> const& prefix = {},
                                Bytes body = {}, bool finish = false) noexcept -> bool {
            auto length = prefix.size() + body.size();
            std::array<std::uint8_t, N + 5> header{
                std::to_underlying(type),
                static_cast<std::uint8_t>(length >> 24), static_cast<std::uint8_t>(length >> 16),
                static_cast<std::uint8_t>(length >> 8), static_cast<std::uint8_t>(length)};
            if constexpr (N) std::ranges::copy(prefix, header.begin() + 5);
            return self.host.send(self.host.context, id, header.data(), header.size(),
                                  body.data(), body.size(), finish) != 0;
        }

        auto drain(this Channel const& self, std::uint64_t id) noexcept -> void {
            (void)self.host.send(self.host.context, id, nullptr, 0, nullptr, 0, 1);
        }
    };
}
