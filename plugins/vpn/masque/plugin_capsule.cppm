export module plugin.masque.capsule;
import std;

export namespace plugin::masque {
    using Bytes = std::span<std::uint8_t const>;
    using Buffer = std::span<std::uint8_t>;
    using Storage = std::vector<std::uint8_t>;
    inline constexpr std::size_t max_udp_payload = 65527;
    inline constexpr unsigned max_link_mtu = 1500;
    enum class Capsule : std::uint64_t { datagram, assign, request, routes };
    enum class DecodeError { malformed, too_large, rejected };

    // RFC 9000 integers are allowed to be longer than the shortest encoding.
    // Keep just the accumulator across fragments, never a borrowed pointer.
    class Integer {
        std::uint64_t value_ = 0;
        unsigned pending_ = 0;
    public:
        [[nodiscard]] auto partial(this Integer const& self) noexcept -> bool { return self.pending_ != 0; }

        [[nodiscard]] auto read(this Integer& self, Bytes& input) noexcept -> std::optional<std::uint64_t> {
            if (!self.pending_) {
                if (input.empty()) return {};
                auto first = input.front();
                input = input.subspan(1);
                self.value_ = first & 63;
                self.pending_ = (1u << (first >> 6)) - 1;
            }
            while (self.pending_ && !input.empty()) {
                self.value_ = (self.value_ << 8) | input.front();
                input = input.subspan(1);
                --self.pending_;
            }
            if (self.pending_) return {};
            return self.value_;
        }
    };

    // Only encoded values already in [0, 2^62) reach the writer.
    constexpr auto width(std::uint64_t value) noexcept -> std::size_t {
        return value < 64 ? 1 : value < 16384 ? 2 : value < (1u << 30) ? 4 : 8;
    }

    inline auto write_integer(Buffer output, std::uint64_t value) noexcept -> std::size_t {
        auto length = width(value);
        for (auto i = length; i; --i) {
            output[i - 1] = static_cast<std::uint8_t>(value);
            value >>= 8;
        }
        output.front() |= static_cast<std::uint8_t>(std::countr_zero(length) << 6);
        return length;
    }

    // One continuous HTTP request stream. A complete capsule in an input
    // slice takes the borrowed path. Only a split, recognized body is copied.
    class Reader {
        enum class Phase { type, length, context, body, skip };
        Phase phase_ = Phase::type;
        Integer integer_;
        Capsule kind_{};
        std::uint64_t remaining_ = 0;
        Storage storage_;

    public:
        [[nodiscard]] auto complete(this Reader const& self) noexcept -> bool {
            return self.phase_ == Phase::type && !self.integer_.partial();
        }

        template<class Emit>
        [[nodiscard]] auto feed(this Reader& self, Bytes input, bool ip, std::size_t mtu, Emit emit)
            -> std::expected<void, DecodeError> {
            while (!input.empty()) {
                if (self.phase_ == Phase::type) {
                    auto value = self.integer_.read(input);
                    if (!value) break;
                    self.kind_ = static_cast<Capsule>(*value);
                    self.phase_ = Phase::length;
                }
                if (self.phase_ == Phase::length) {
                    auto length = self.integer_.read(input);
                    if (!length) break;
                    self.remaining_ = *length;
                    if (self.kind_ == Capsule::datagram) {
                        self.phase_ = Phase::context;
                    } else if (ip && self.kind_ <= Capsule::routes) {
                        if (*length > 65535) return std::unexpected(DecodeError::too_large);
                        self.phase_ = Phase::body;
                    } else {
                        self.phase_ = Phase::skip;
                    }
                }
                if (self.phase_ == Phase::context) {
                    auto head = input.first(std::min<std::uint64_t>(input.size(), self.remaining_));
                    auto available = head.size();
                    auto context = self.integer_.read(head);
                    auto used = available - head.size();
                    self.remaining_ -= used;
                    input = input.subspan(used);
                    if (!context) {
                        if (!self.remaining_) return std::unexpected(DecodeError::malformed);
                        break;
                    }
                    if (!ip && !*context && self.remaining_ > max_udp_payload)
                        return std::unexpected(DecodeError::too_large);
                    self.phase_ = *context || self.remaining_ > mtu ? Phase::skip : Phase::body;
                }
                auto chunk = input.first(std::min<std::uint64_t>(input.size(), self.remaining_));
                input = input.subspan(chunk.size());
                self.remaining_ -= chunk.size();
                if (self.phase_ == Phase::body) {
                    if (self.remaining_ || !self.storage_.empty()) {
                        // Reserve only for a split, recognized body with
                        // actual data. Larger capsules grow with input.
                        if (!chunk.empty()) {
                            auto size = self.remaining_ + chunk.size();
                            if (self.storage_.empty() && size <= max_link_mtu)
                                self.storage_.reserve(static_cast<std::size_t>(size));
                            self.storage_.append_range(chunk);
                        }
                        chunk = self.storage_;
                    }
                    if (!self.remaining_) {
                        if (!emit(self.kind_, chunk)) return std::unexpected(DecodeError::rejected);
                        self.storage_.clear();
                    }
                }
                if (!self.remaining_) self.phase_ = Phase::type;
            }
            return {};
        }
    };

    // Context zero is the default IP or UDP payload. Unknown contexts are
    // ignored. A zero-length UDP packet still receives a delivery callback.
    template<class Emit>
    [[nodiscard]] inline auto datagram(Bytes input, bool ip, std::size_t mtu, Emit emit) -> bool {
        if (input.empty()) return false;
        if (!input.front()) input = input.subspan(1);
        else {
            Integer integer;
            auto context = integer.read(input);
            if (!context) return false;
            if (*context) return true;
        }
        if (!ip && input.size() > max_udp_payload) return false;
        return input.size() > mtu || emit(input);
    }

    // A datagram capsule has two variable-length integers followed by the
    // zero context. Build the header directly before the borrowed payload.
    inline auto datagram_prefix(std::array<std::uint8_t, 6>& scratch, std::size_t bytes) noexcept -> Bytes {
        scratch[0] = 0;
        auto size = write_integer(Buffer(scratch).subspan(1), bytes + 1);
        scratch[size + 1] = 0;
        return Bytes(scratch).first(size + 2);
    }
}
