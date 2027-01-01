module;
#include <nexus/protocol_keyed.h>
export module plugin.vless.encryption;
import std;
import plugin.vless.wire;
export import plugin.vless.crypto;
export import plugin.vless.tickets;

export namespace nexus::vless::encryption {
    enum class Mode { native, xorpub, random };

    struct Rule {
        std::uint32_t probability{}, minimum{}, maximum{};
    };
    struct Fragment {
        std::size_t size{};
        std::uint32_t delay{};
    };

    [[nodiscard]] inline auto number(std::string_view input) noexcept -> std::optional<std::uint32_t> {
        if (input.empty()) return {};
        std::uint32_t result;
        auto [ptr, ec] = std::from_chars(input.data(), input.data() + input.size(), result);
        if (ec != std::errc{} || ptr != input.data() + input.size() || result > INT32_MAX) return {};
        return result;
    }

    [[nodiscard]] inline auto pop(std::string_view& input, char separator = '.') noexcept -> std::string_view {
        auto end = input.find(separator);
        auto part = input.substr(0, end);
        input.remove_prefix(end == input.npos ? input.size() : end + 1);
        return part;
    }

    [[nodiscard]] inline auto decode(std::string_view value, Buffer out) noexcept -> std::optional<std::size_t> {
        if (value.ends_with("=")) {
            if (value.size() % 4) return {};
            value.remove_suffix(1);
            if (value.ends_with("=")) value.remove_suffix(1);
        }
        std::size_t count = 0;
        unsigned bits = 0, carry = 0;
        for (char c : value) {
            unsigned digit;
            if (c >= 'A' && c <= 'Z') digit = c - 'A';
            else if (c >= 'a' && c <= 'z') digit = c - 'a' + 26;
            else if (c >= '0' && c <= '9') digit = c - '0' + 52;
            else if (c == '-') digit = 62;
            else if (c == '_') digit = 63;
            else return {};
            carry = (carry << 6) | digit;
            bits += 6;
            if (bits < 8) continue;
            if (count == out.size()) return {};
            bits -= 8;
            out[count++] = static_cast<Byte>(carry >> bits);
            carry &= (1u << bits) - 1;
        }
        if (carry || bits >= 6) return {};
        return count;
    }

    struct Relay {
        std::vector<Byte> public_key;
        std::optional<Secret<32>> private_key;
        Mlkem kem;
        Digest digest{};

        explicit Relay(Services const& services) : kem(nullptr, services.mlkem768_destroy) {}
        [[nodiscard]] auto size(this Relay const& self) noexcept -> std::size_t {
            return self.public_key.size() == 32 ? 32 : 1088;
        }
        [[nodiscard]] auto load(this Relay& self, Services const& services, std::string_view value, bool server) -> bool {
            if (server) {
                Secret<64> private_key(services);
                auto n = decode(value, private_key.data);
                if (!n) return false;
                if (*n == 32) {
                    self.public_key.resize(32);
                    auto& secret = self.private_key.emplace(services);
                    std::copy_n(private_key.data.begin(), 32, secret.data.begin());
                    if (services.x25519_public(secret.data.data(), self.public_key.data())) return false;
                } else if (*n == 64) {
                    self.kem.reset(services.mlkem768_private_from_seed(private_key.data.data()));
                    self.public_key.resize(1184);
                    if (!self.kem || services.mlkem768_public_key(self.kem.get(), self.public_key.data())) return false;
                } else return false;
            } else {
                self.public_key.resize(1184);
                auto n = decode(value, self.public_key);
                if (!n || (*n != 32 && *n != 1184)) return false;
                self.public_key.resize(*n);
            }
            return derive(services, {}, self.public_key, self.digest);
        }
    };

    struct Config {
        Services const& services;
        bool server, resume{};
        Mode mode{};
        std::uint32_t from{}, to{};
        std::size_t bytes{};
        std::vector<Rule> padding;
        std::vector<Relay> relays;
        mutable Tickets tickets;

        Config(Services const& api, bool inbound) : services(api), server(inbound), tickets(api) {}
        [[nodiscard]] auto load(this Config& self, std::string_view spec) -> bool {
            if (spec.size() > 65536 || spec.ends_with('.') || pop(spec) != "mlkem768x25519plus") return false;
            auto mode = pop(spec);
            if (mode == "native") self.mode = Mode::native;
            else if (mode == "xorpub") self.mode = Mode::xorpub;
            else if (mode == "random") self.mode = Mode::random;
            else return false;
            auto timing = pop(spec);
            if (self.server) {
                if (timing.ends_with('s')) timing.remove_suffix(1);
                if (timing.ends_with('-')) return false;
                auto first = number(pop(timing, '-'));
                auto second = timing.empty() ? std::optional<std::uint32_t>{0} : number(timing);
                if (!first || !second) return false;
                self.from = *first;
                self.to = *second;
                self.resume = self.from || self.to;
            } else if (timing == "0rtt") self.resume = true;
            else if (timing != "1rtt") return false;
            std::size_t total = 0;
            while (!spec.empty()) {
                auto part = pop(spec);
                if (part.size() >= 20 || !self.relays.empty()) {
                    auto& relay = self.relays.emplace_back(self.services);
                    if (!relay.load(self.services, part, self.server)) return false;
                    self.bytes += relay.size() + (self.relays.size() == 1 ? 0 : 32);
                } else {
                    auto probability = number(pop(part, '-'));
                    auto low = number(pop(part, '-'));
                    auto high = number(part);
                    if (!probability || !low || !high) return false;
                    auto [minimum, maximum] = std::minmax(*low, *high);
                    if (self.padding.empty() && (*probability < 100 || minimum < 35)) return false;
                    if (self.padding.size() % 2 == 0) {
                        if (maximum > 65553 - total) return false;
                        total += maximum;
                    }
                    self.padding.push_back({*probability, minimum, maximum});
                }
            }
            if (self.padding.empty()) self.padding = {{100, 111, 1111}, {75, 0, 111}, {50, 0, 3333}};
            return !self.relays.empty();
        }

        [[nodiscard]] auto plan(this Config const& self, std::size_t prefix, std::vector<Fragment>& fragments)
            -> std::expected<std::size_t, Error> {
            using Sample = std::array<std::uint64_t, 2>;
            std::array<Sample, 8> local;
            auto count = self.padding.size();
            std::unique_ptr<Sample[]> large;
            if (count > local.size()) large = std::make_unique_for_overwrite<Sample[]>(count);
            auto* samples = large ? large.get() : local.data();
            if (!random(self.services, {reinterpret_cast<Byte*>(samples), sizeof(Sample) * count}))
                return std::unexpected(Error::random);
            std::size_t length = 0;
            fragments.reserve((count + 1) / 2);
            for (std::size_t i = 0; i < count; ++i) {
                auto const& rule = self.padding[i];
                auto value = samples[i][0] % 101 <= rule.probability ?
                    rule.minimum + static_cast<std::uint32_t>(samples[i][1] % (rule.maximum - rule.minimum + 1)) : 0;
                if (i % 2) fragments.back().delay = value;
                else {
                    length += value;
                    fragments.push_back({value + (!i ? prefix : 0), 0});
                }
            }
            return length;
        }
    };

    [[nodiscard]] inline auto ephemeral(Services const& services, Bytes peer, Buffer share, Buffer secret) -> bool {
        Secret<32> key(services);
        return random(services, key.data) && !services.x25519_public(key.data.data(), share.data()) &&
               !services.x25519(key.data.data(), peer.data(), secret.data());
    }

    // Relay hashes mask the first bytes of the next share. A hash and the
    // next 32 bytes use consecutive counters, even across relay algorithms.
    [[nodiscard]] inline auto exchange(Config const& cfg, Bytes iv, Buffer wire, Buffer nfs) -> bool {
        auto const& api = cfg.services;
        std::optional<Counter> chain;
        for (std::size_t i = 0; i < cfg.relays.size(); ++i) {
            auto const& relay = cfg.relays[i];
            auto share = wire.first(relay.size());
            if (cfg.server) {
                if (chain && !chain->apply(share.first(32))) return false;
                if (cfg.mode != Mode::native && !mask(api, relay.public_key, iv, share)) return false;
                if (relay.kem) {
                    if (api.mlkem768_decapsulate(relay.kem.get(), share.data(), nfs.data())) return false;
                } else if ((share[31] & 128) || !relay.private_key ||
                           api.x25519(relay.private_key->data.data(), share.data(), nfs.data())) return false;
            } else {
                if (share.size() == 32) {
                    if (!ephemeral(api, relay.public_key, share, nfs)) return false;
                } else if (api.mlkem768_encapsulate(relay.public_key.data(), share.data(), nfs.data())) return false;
                if (cfg.mode != Mode::native && !mask(api, relay.public_key, iv, share)) return false;
                if (chain && !chain->apply(share.first(32))) return false;
            }
            if (i + 1 == cfg.relays.size()) break;
            auto digest = wire.subspan(share.size(), 32);
            auto const& expected = cfg.relays[i + 1].digest;
            if (!cfg.server) std::ranges::copy(expected, digest.begin());
            auto& ctr = chain.emplace(api);
            if (!ctr.start(nfs, iv) || !ctr.apply(digest)) return false;
            if (cfg.server && !api.equal(digest.data(), expected.data(), 32)) return false;
            wire = wire.subspan(share.size() + 32);
        }
        return true;
    }
}
