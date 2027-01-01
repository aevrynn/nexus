module;
#include <nexus/protocol_keyed.h>
export module plugin.masque.address;
import std;

export namespace plugin::masque {
    using Ip = std::array<std::uint8_t, 16>;

    inline constexpr auto address_family = [](auto const& item) noexcept { return item.family; };

    constexpr auto octets(std::uint8_t family) noexcept -> std::size_t {
        return family == 4 ? 4 : family == 6 ? 16 : 0;
    }

    inline auto mapped(std::span<std::uint8_t const, 16> address) noexcept -> bool {
        static constexpr std::array<std::uint8_t, 12> signature{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255};
        return std::ranges::starts_with(address, signature);
    }

    inline auto usable(std::uint8_t family, Ip const& ip) noexcept -> bool {
        if (family == 4)
            return ip[0] && ip[0] != 127 && ip[0] < 224 && !(ip[0] == 169 && ip[1] == 254);
        static constexpr Ip loopback{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        return family == 6 && ip != Ip{} && ip != loopback && !mapped(ip) && ip[0] != 255 &&
            !(ip[0] == 254 && (ip[1] & 192) == 128);
    }

    struct Prefix {
        std::uint8_t family = 0, bits = 0;
        Ip ip{};
        auto operator==(Prefix const&) const -> bool = default;

        [[nodiscard]] auto includes(this Prefix const& self, std::span<std::uint8_t const, 16> address) noexcept -> bool {
            auto whole = self.bits / 8;
            auto part = self.bits % 8;
            return !std::memcmp(self.ip.data(), address.data(), whole) &&
                (!part || !((self.ip[whole] ^ address[whole]) & (255u << (8 - part))));
        }
        [[nodiscard]] auto edge(this Prefix const& self, std::uint8_t fill) noexcept -> Ip {
            Ip out = self.ip;
            auto first = self.bits / 8;
            if (auto part = self.bits % 8) {
                auto mask = 255u >> part;
                out[first] = static_cast<std::uint8_t>((out[first] & ~mask) | (fill & mask));
                ++first;
            }
            std::fill(out.begin() + first, out.begin() + octets(self.family), fill);
            return out;
        }
        [[nodiscard]] auto aligned(this Prefix const& self) noexcept -> bool {
            return self.bits <= 8 * octets(self.family) && self.ip == self.edge(0);
        }
    };

    [[nodiscard]] inline auto number(std::string_view text, unsigned limit) noexcept -> std::optional<unsigned> {
        if (text.empty()) return {};
        unsigned n;
        auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
        if (ec != std::errc{} || end != text.data() + text.size() || n > limit) return {};
        return n;
    }

    [[nodiscard]] inline auto parse_address(nx_key_services_v1 const& services, std::string_view text)
        -> std::optional<Prefix> {
        auto slash = text.find('/');
        auto name = text.substr(0, slash);
        Prefix result;
        auto family = services.parse_ip(name.data(), name.size(), result.ip.data());
        if (family != 4 && family != 6) return {};
        result.family = static_cast<std::uint8_t>(family);
        result.bits = family == 4 ? 32 : 128;
        if (slash != text.npos) {
            auto bits = number(text.substr(slash + 1), result.bits);
            if (!bits) return {};
            result.bits = static_cast<std::uint8_t>(*bits);
        }
        return result;
    }

    struct Range {
        std::uint8_t family = 0, protocol = 0;
        Ip first{}, last{};
        auto operator==(Range const&) const -> bool = default;

        [[nodiscard]] auto matches(this Range const& self, std::uint8_t family,
                                   std::uint8_t protocol, Ip const& address) noexcept -> bool {
            auto icmp = protocol == (family == 4 ? 1 : 58);
            return family == self.family && (!self.protocol || self.protocol == protocol || icmp) &&
                self.first <= address && address <= self.last;
        }
        [[nodiscard]] auto intersection(this Range const& a, Range const& b) noexcept -> std::optional<Range> {
            if (a.family != b.family || (a.protocol && b.protocol && a.protocol != b.protocol)) return {};
            auto first = std::max(a.first, b.first);
            auto last = std::min(a.last, b.last);
            if (first > last) return {};
            return Range{a.family, a.protocol ? a.protocol : b.protocol, first, last};
        }
    };

    inline auto range(Prefix const& p) noexcept -> Range {
        return {p.family, 0, p.edge(0), p.edge(255)};
    }

    struct Scope {
        std::optional<Range> target;
        std::optional<std::uint8_t> protocol;

        [[nodiscard]] auto apply(this Scope const& self, Range value) noexcept -> std::optional<Range> {
            if (self.protocol) {
                if (value.protocol && *self.protocol != value.protocol) return {};
                value.protocol = *self.protocol;
            }
            return self.target ? self.target->intersection(value) : value;
        }
        [[nodiscard]] auto matches(this Scope const& self, std::uint8_t family,
                                   std::uint8_t protocol, Ip const& ip) noexcept -> bool {
            auto icmp = protocol == (family == 4 ? 1 : 58);
            return (!self.protocol || *self.protocol == protocol || icmp) &&
                (!self.target || self.target->matches(family, protocol, ip));
        }
    };

    // CIDR host space may be huge. Enumerate only the bounded set of
    // candidates kept by this profile. The lease token indexes the exact
    // granted slots and cannot release a different session's new address.
    class LeasePool {
        struct Slot {
            Prefix address;
            bool active = false;
        };
        struct Family {
            std::vector<Slot> entries;
            std::size_t cursor = 0;

            auto acquire(this Family& self) noexcept -> Slot* {
                for (std::size_t i = 0; i < self.entries.size(); ++i) {
                    auto& entry = self.entries[self.cursor];
                    self.cursor = (self.cursor + 1) % self.entries.size();
                    if (!std::exchange(entry.active, true)) return &entry;
                }
                return nullptr;
            }
        };
        std::array<Family, 2> families_;
        std::mutex lock_;

    public:
        class Lease {
            friend class LeasePool;
            LeasePool& owner_;
            std::array<Slot*, 2> slots_{};
            std::array<Prefix, 2> addresses_{};
            std::size_t count_ = 0;
        public:
            explicit Lease(LeasePool& owner) : owner_(owner) {
                std::lock_guard guard(owner.lock_);
                for (auto& family : owner.families_) {
                    if (auto* slot = family.acquire()) {
                        slots_[count_] = slot;
                        addresses_[count_++] = slot->address;
                    }
                }
            }
            Lease(Lease const&) = delete;
            auto operator=(Lease const&) -> Lease& = delete;
            ~Lease() {
                std::lock_guard guard(owner_.lock_);
                for (auto* slot : std::span(slots_).first(count_)) slot->active = false;
            }
            [[nodiscard]] auto addresses(this Lease const& self) noexcept -> std::span<Prefix const> {
                return std::span(self.addresses_).first(self.count_);
            }
        };

        [[nodiscard]] auto has(this LeasePool const& self, std::uint8_t family) noexcept -> bool {
            return !self.families_[family == 6].entries.empty();
        }

        // Only configuration can populate the pool. Slots stay at stable
        // addresses for the lifetime of every worker and its active leases.
        auto add(this LeasePool& self, Prefix prefix, std::span<Prefix const> local,
                 Prefix const& listen, bool fixed) -> void {
            auto family = prefix.family;
            auto& entries = self.families_[family == 6].entries;
            auto append = [&](Prefix value) {
                if (entries.size() >= 256) return;
                if (listen.family == family && listen.ip == value.ip) return;
                if (std::ranges::any_of(local, [&](Prefix const& p) {
                    return p.family == family && p.ip == value.ip;
                })) return;
                if (!std::ranges::contains(entries, value, &Slot::address)) entries.push_back({value});
            };
            auto full = static_cast<std::uint8_t>(octets(family) * 8);
            if (fixed || prefix.bits == full) {
                append(prefix);
                return;
            }
            auto current = prefix.edge(0);
            auto last = prefix.edge(255);
            while (current < last && entries.size() < 256) {
                for (auto i = octets(family); i && ++current[i - 1] == 0; --i) {}
                if (current == last && family == 4 && prefix.bits <= 30) break;
                append(Prefix{family, full, current});
            }
        }
    };
}
