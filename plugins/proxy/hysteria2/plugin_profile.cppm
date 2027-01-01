module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_quic_profile.h>
export module plugin.hysteria2.profile;
import std;
import plugin.hysteria2.wire;
import plugin.hysteria2.cover;

export namespace hy2_plugin {
    using Node = nx_option_node;
    using Value = nx_option_value;

    [[nodiscard]] inline auto option(nx_option_text value) noexcept -> Text {
        return {value.data, value.size};
    }
    [[nodiscard]] inline auto string(Value const& value) noexcept -> std::optional<Text> {
        if (value.tag.data || value.kind != NX_OPTION_STRING) return {};
        return option(value.text);
    }
    [[nodiscard]] inline auto number(Value const& value) noexcept -> std::optional<std::uint64_t> {
        if (value.kind == NX_OPTION_UINT) return value.u64;
        if (value.kind == NX_OPTION_INT && value.i64 >= 0) return static_cast<std::uint64_t>(value.i64);
        return {};
    }
    [[nodiscard]] inline auto scalar(Node const& node) noexcept -> Value const* {
        return !node.tag.data && !node.child_count && !node.property_count && node.argument_count == 1 &&
            !node.arguments->tag.data ? node.arguments : nullptr;
    }
    [[nodiscard]] inline auto secret(nx_options_v1 const& options, Value const& value) -> std::optional<Text> {
        auto path = string(value);
        nx_option_text raw{};
        if (!path || path->contains('\0') || !std::filesystem::path(*path).is_absolute() ||
            nx_options_password(&options, &value, &raw)) return {};
        return option(raw);
    }

    struct User {
        std::string name;
        std::vector<Byte> password;
    };

    // Normalize overlaps once, retaining cumulative endpoints for
    // logarithmic lookup by physical port or random ordinal.
    struct Hop {
        struct Range { std::uint16_t first, last; std::uint32_t end{}; };
        std::vector<Range> ranges;
        std::uint32_t minimum{}, maximum{};
        [[nodiscard]] auto parse(this Hop& self, Text spec) -> bool {
            if (spec.empty() || spec.size() > 512) return false;
            for (auto part : spec | std::views::split(',')) {
                Text range(part);
                auto dash = range.find('-');
                auto low = decimal<std::uint16_t>(range.substr(0, dash));
                auto high = dash == range.npos ? low : decimal<std::uint16_t>(range.substr(dash + 1));
                if (!low || !high || !*low || *low > *high) return false;
                self.ranges.push_back({*low, *high});
            }
            std::ranges::sort(self.ranges, {}, &Range::first);
            std::size_t count = 0;
            for (auto r : self.ranges) {
                if (count && r.first <= self.ranges[count - 1].last + 1)
                    self.ranges[count - 1].last = std::max(self.ranges[count - 1].last, r.last);
                else self.ranges[count++] = r;
            }
            self.ranges.resize(count);
            std::uint32_t total{};
            for (auto& range : self.ranges) {
                total += range.last + 1 - range.first;
                range.end = total;
            }
            return total != 0;
        }
        [[nodiscard]] auto index(this Hop const& self, std::uint16_t port) noexcept -> std::optional<std::uint32_t> {
            auto pos = std::ranges::lower_bound(self.ranges, port, {}, &Range::last);
            if (pos == self.ranges.end() || port < pos->first) return {};
            return pos->end - (pos->last + 1 - port);
        }

        [[nodiscard]] auto next(this Hop const& self, nx_host_v1 const& host,
                                std::uint16_t current, std::uint32_t& delay) noexcept -> std::uint16_t {
            auto previous = self.index(current);
            auto const total = self.ranges.back().end;
            auto exclude = previous && total > 1;
            std::uint64_t ports = total - exclude;
            std::uint64_t span = self.maximum ? self.maximum - self.minimum + 1 : 1;
            delay = self.minimum;
            for (unsigned attempt = 0; attempt < 16; ++attempt) {
                std::array<std::uint64_t, 2> random;
                if (host.secure_random(reinterpret_cast<Byte*>(random.data()), sizeof(random))) break;
                if (random[0] < -ports % ports || random[1] < -span % span) continue;
                auto selected = random[0] % ports;
                if (exclude && previous && selected >= *previous) ++selected;
                auto range = std::ranges::upper_bound(self.ranges, selected, {}, &Range::end);
                delay += random[1] % span;
                return static_cast<std::uint16_t>(range->last + 1 - (range->end - selected));
            }
            return previous ? current : self.ranges.front().first;
        }
    };

    struct Profile {
        nx_key_services_v1 const& keys;
        bool server, lazy = false, ignore = false, compensate = true, udp = true;
        std::uint64_t send{}, receive{};
        Hop hop;
        Cover cover;
        std::vector<Byte> mask;
        std::vector<User> users;
        std::vector<std::uint32_t> buckets;
        std::array<Byte, 16> seed{};

        Profile(nx_key_services_v1 const& services, bool inbound) : keys(services), server(inbound) {}
        Profile(Profile const&) = delete;
        auto operator=(Profile const&) -> Profile& = delete;
        ~Profile() {
            for (auto& user : users) keys.host->crypto->cleanse(user.password.data(), user.password.size());
            keys.host->crypto->cleanse(mask.data(), mask.size());
            keys.host->crypto->cleanse(seed.data(), seed.size());
        }
        [[nodiscard]] auto bucket(this Profile const& self, Bytes secret) noexcept -> std::optional<std::size_t> {
            std::uint64_t hash;
            if (self.keys.siphash24(self.seed.data(), {secret.data(), secret.size()}, &hash)) return {};
            auto pos = hash & (self.buckets.size() - 1);
            while (auto index = self.buckets[pos]) {
                auto& candidate = self.users[index - 1].password;
                if (candidate.size() == secret.size() && self.keys.equal(candidate.data(), secret.data(), secret.size())) break;
                pos = (pos + 1) & (self.buckets.size() - 1);
            }
            return pos;
        }
        [[nodiscard]] auto authenticate(this Profile const& self, Text credential) noexcept -> User const* {
            auto pos = self.bucket({reinterpret_cast<Byte const*>(credential.data()), credential.size()});
            if (!pos || !self.buckets[*pos]) return nullptr;
            return &self.users[self.buckets[*pos] - 1];
        }
        [[nodiscard]] auto load_users(this Profile& self, nx_options_v1 const& options, Node const& n) -> bool {
            if (n.tag.data || n.argument_count || n.property_count || !n.child_count ||
                n.child_count > UINT32_MAX || (!self.server && n.child_count != 1)) return false;
            self.users.reserve(n.child_count);
            if (self.server) {
                if (self.keys.host->secure_random(self.seed.data(), self.seed.size())) return false;
                self.buckets.resize(std::bit_ceil(n.child_count * 2));
            }
            std::set<Text> names;
            for (auto const& child : std::span(n.children, n.child_count)) {
                auto& user = self.users.emplace_back();
                Value const* file;
                if (self.server) {
                    if (option(child.name) != "user" || child.tag.data || child.child_count || child.argument_count != 1 ||
                        child.property_count != 1 || option(child.properties->name) != "password-file") return false;
                    auto name = string(*child.arguments);
                    if (!name || name->empty() || name->size() > 255 || name->contains('\0') || !names.insert(*name).second)
                        return false;
                    user.name.assign(*name);
                    file = &child.properties->value;
                } else {
                    if (option(child.name) != "password-file") return false;
                    file = scalar(child);
                }
                if (!file) return false;
                auto password = secret(options, *file);
                if (!password || password->starts_with(' ') || password->ends_with(' ')) return false;
                user.password.assign(password->begin(), password->end());
                if (self.server) {
                    auto pos = self.bucket(user.password);
                    if (!pos || self.buckets[*pos]) return false;
                    self.buckets[*pos] = static_cast<std::uint32_t>(self.users.size());
                }
            }
            return true;
        }
    };

    [[nodiscard]] inline auto transform(void const* config, int sending, Byte* data, std::size_t size) noexcept -> int {
        auto const& profile = *static_cast<Profile const*>(config);
        if (size < 8 || (sending && profile.keys.host->secure_random(data, 8))) return NX_QUIC_ERROR;
        std::array<Byte, 32> mask;
        if (profile.keys.blake2b_256({profile.mask.data(), profile.mask.size()}, {data, 8}, mask.data()))
            return NX_QUIC_ERROR;
        auto payload = std::span(data + 8, size - 8);
        while (payload.size() >= mask.size()) {
            for (std::size_t i = 0; i < mask.size(); ++i) payload[i] ^= mask[i];
            payload = payload.subspan(mask.size());
        }
        for (std::size_t i = 0; i < payload.size(); ++i) payload[i] ^= mask[i];
        profile.keys.host->crypto->cleanse(mask.data(), mask.size());
        return NX_QUIC_OK;
    }
}
