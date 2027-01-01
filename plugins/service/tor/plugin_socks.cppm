export module plugin.tor.socks;
import std;

export namespace tor::socks {
    using Byte = std::uint8_t;
    using Buffer = std::span<Byte>;
    inline constexpr std::size_t capacity = 4 + 1 + 255 + 2;
    inline constexpr std::size_t words = 2;

    enum class Isolation { shared, per_stream };
    enum class Family : Byte { domain = 0, ipv4 = 4, ipv6 = 6 };
    enum class Type : Byte { ipv4 = 1, domain = 3, ipv6 = 4 };

    struct Destination {
        Family family;
        std::span<Byte const> host;
        std::uint16_t port;

        [[nodiscard]] auto type(this Destination const& self) noexcept -> std::optional<Type> {
            if (self.port) {
                switch (self.family) {
                case Family::domain: if (!self.host.empty() && self.host.size() <= 255) return Type::domain; break;
                case Family::ipv4: if (self.host.size() == 4) return Type::ipv4; break;
                case Family::ipv6: if (self.host.size() == 16) return Type::ipv6; break;
                }
            }
            return std::nullopt;
        }

        [[nodiscard]] auto connect(this Destination const& self, Buffer buffer, Type type) noexcept -> std::size_t {
            buffer[0] = 5;
            buffer[1] = 1;
            buffer[2] = 0;
            buffer[3] = std::to_underlying(type);
            auto pos = buffer.begin() + 4;
            if (type == Type::domain) *pos++ = static_cast<Byte>(self.host.size());
            pos = std::ranges::copy(self.host, pos).out;
            *pos++ = static_cast<Byte>(self.port >> 8);
            *pos++ = static_cast<Byte>(self.port);
            return static_cast<std::size_t>(pos - buffer.begin());
        }
    };

    enum class Action { write, read, ready };
    struct Step {
        Action action;
        std::size_t size;
    };
    enum class Error { phase, length, address, method, auth, connect };
    enum class Phase : std::uint64_t {
        initial, greeting_sent, choice, auth_sent, auth_result, connect_sent, header, domain_length, address, done
    };

    class Policy {
        Isolation isolation_;
        mutable std::atomic<std::uint64_t> sequence_{};

        // The largest username and password together fit in 60 bytes. Write
        // decimal digits directly into the stable exchange area.
        static auto credential(Buffer target, std::string_view prefix, std::uint64_t suffix) noexcept -> std::size_t {
            constexpr auto digits = std::numeric_limits<std::uint64_t>::digits10 + 1;
            std::ranges::copy(prefix, target.begin() + 1);
            auto first = reinterpret_cast<char*>(target.data() + 1 + prefix.size());
            auto number = std::to_chars(first, first + digits, suffix);
            target[0] = static_cast<Byte>(prefix.size() + (number.ptr - first));
            return 1u + target[0];
        }

        [[nodiscard]] auto authenticate(this Policy const& self, Buffer buffer) noexcept -> std::size_t {
            auto sequence = self.sequence_.fetch_add(1, std::memory_order_relaxed) + 1;
            buffer[0] = 1;
            auto next = 1 + credential(buffer.subspan(1), "nexus-iso-", sequence);
            return next + credential(buffer.subspan(next), "stream-", sequence ^ 0x9e3779b97f4a7c15ULL);
        }

    public:
        explicit Policy(Isolation isolation) : isolation_(isolation) {}

        [[nodiscard]] auto advance(this Policy const& self, std::span<std::uint64_t, words> state,
                                   Destination const& target, Buffer buffer, std::size_t received) noexcept
            -> std::expected<Step, Error> {
            auto type = target.type();
            if (!type) return std::unexpected(Error::address);
            auto& phase = state[0];
            auto& remaining = state[1];
            auto next = [&](Phase step, Action action, std::size_t size) -> Step {
                phase = std::to_underlying(step);
                remaining = action == Action::read ? size : 0;
                return {action, size};
            };
            if (received != remaining) return std::unexpected(Error::length);
            auto isolate = self.isolation_ == Isolation::per_stream;
            switch (static_cast<Phase>(phase)) {
            case Phase::initial:
                buffer[0] = 5;
                buffer[1] = isolate ? 2 : 1;
                buffer[2] = 0;
                if (isolate) buffer[3] = 2;
                return next(Phase::greeting_sent, Action::write, isolate ? 4 : 3);
            case Phase::greeting_sent:
                return next(Phase::choice, Action::read, 2);
            case Phase::choice:
                if (buffer[0] != 5) return std::unexpected(Error::method);
                if (buffer[1] == 2 && isolate)
                    return next(Phase::auth_sent, Action::write, self.authenticate(buffer));
                if (buffer[1] != 0) return std::unexpected(Error::method);
                break;
            case Phase::auth_sent:
                return next(Phase::auth_result, Action::read, 2);
            case Phase::auth_result:
                if (buffer[0] != 1 || buffer[1]) return std::unexpected(Error::auth);
                break;
            case Phase::connect_sent:
                return next(Phase::header, Action::read, 4);
            case Phase::header:
                if (buffer[0] != 5 || buffer[1] || buffer[2]) return std::unexpected(Error::connect);
                switch (static_cast<Type>(buffer[3])) {
                case Type::ipv4: return next(Phase::address, Action::read, 6);
                case Type::ipv6: return next(Phase::address, Action::read, 18);
                case Type::domain: return next(Phase::domain_length, Action::read, 1);
                }
                return std::unexpected(Error::address);
            case Phase::domain_length:
                if (!buffer[0]) return std::unexpected(Error::address);
                return next(Phase::address, Action::read, buffer[0] + 2u);
            case Phase::address: return next(Phase::done, Action::ready, 0);
            default: return std::unexpected(Error::phase);
            }
            return next(Phase::connect_sent, Action::write, target.connect(buffer, *type));
        }
    };
}
