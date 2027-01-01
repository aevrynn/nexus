module;
#include <nexus/protocol_multiplex.h>
#include <nexus/protocol_keyed.h>

export module plugin.anytls.config;
import std;
import plugin.anytls.wire;
import plugin.anytls.padding;

export namespace anytls {
    using Key = std::array<Byte, 32>;

    class Configuration {
        static constexpr auto empty = std::numeric_limits<std::uint32_t>::max();
        std::vector<Key> users_;
        std::vector<std::uint32_t> slots_;
        std::uint64_t seed_ = 0;

        auto bucket(this Configuration const& self, std::span<Byte const, 32> key) noexcept -> std::size_t {
            auto hash = self.seed_;
            for (auto b : key) hash = (hash ^ b) * 0x100000001b3ULL;
            return (hash ^ (hash >> 32)) & (self.slots_.size() - 1);
        }

    public:
        nx_host_v1 const& host;
        bool const client;
        Padding const defaults;

        Configuration(nx_host_v1 const& h, bool c, Padding p)
            : host(h), client(c), defaults(std::move(p)) {}
        Configuration(Configuration const&) = delete;
        ~Configuration() {
            if (!users_.empty()) host.crypto->cleanse(reinterpret_cast<Byte*>(users_.data()), users_.size() * sizeof(Key));
        }

        [[nodiscard]] auto load(this Configuration& self, nx_passwords_v1 const& p) -> bool {
            if ((self.client && p.count != 1) || p.count >= empty || p.count > SIZE_MAX / 4 / sizeof(Key)) return false;
            auto& host = self.host;
            if (p.count > 1) {
                if (host.secure_random(reinterpret_cast<Byte*>(&self.seed_), sizeof(self.seed_))) return false;
                self.slots_.assign(std::bit_ceil(p.count * 2), empty);
            }
            self.users_.resize(p.count);
            for (std::size_t i = 0; i < p.count; ++i) {
                auto& key = self.users_[i];
                if (p.digest(p.context, i, NX_SHA256, key.data(), key.size())) return false;
                if (p.count == 1) break;
                auto slot = self.bucket(key);
                while (self.slots_[slot] != empty) {
                    if (host.keys->equal(self.users_[self.slots_[slot]].data(), key.data(), key.size())) return false;
                    slot = (slot + 1) & (self.slots_.size() - 1);
                }
                self.slots_[slot] = static_cast<std::uint32_t>(i);
            }
            return true;
        }

        [[nodiscard]] auto authenticate(this Configuration const& self, std::span<Byte const, 32> key) -> std::size_t {
            if (self.users_.size() == 1)
                return self.host.keys->equal(self.key().data(), key.data(), key.size()) ? 0 : NX_MULTIPLEX_NO_USER;
            auto pos = self.bucket(key);
            while (self.slots_[pos] != empty) {
                auto i = self.slots_[pos];
                if (self.host.keys->equal(self.users_[i].data(), key.data(), key.size())) return i;
                pos = (pos + 1) & (self.slots_.size() - 1);
            }
            return NX_MULTIPLEX_NO_USER;
        }

        auto key(this Configuration const& self) noexcept -> Key const& { return self.users_.front(); }
    };

    struct Worker {
        Configuration const& config;
        // The worker is the sole writer. Replacements apply at the next
        // packet boundary, including on another connection in this pool.
        std::optional<Padding> negotiated;

        auto padding(this Worker const& self) noexcept -> Padding const& {
            return self.negotiated ? *self.negotiated : self.config.defaults;
        }
    };

    [[nodiscard]] auto parse_pool(nx_option_node const& pool, nx_multiplex_policy& policy)
        -> std::expected<void, char const*> {
        if (pool.tag.data || pool.argument_count || pool.property_count || (pool.child_count && !pool.children))
            return std::unexpected("pool");
        constexpr std::array fields{"max-sessions", "min-idle", "idle-timeout-ms", "check-interval-ms"};
        std::array<bool, fields.size()> seen{};
        for (auto const& field : std::span(pool.children, pool.child_count)) {
            if (!field.name.data) return std::unexpected("pool");
            auto it = std::ranges::find(fields, std::string_view(field.name.data, field.name.size));
            if (it == fields.end()) return std::unexpected("pool");
            auto index = static_cast<std::size_t>(it - fields.begin());
            if (std::exchange(seen[index], true) || field.tag.data || field.argument_count != 1 ||
                !field.arguments || field.property_count || field.child_count) return std::unexpected(*it);
            auto const& arg = field.arguments[0];
            if (arg.tag.data || !(arg.kind == NX_OPTION_UINT || (arg.kind == NX_OPTION_INT && arg.i64 >= 0)))
                return std::unexpected(*it);
            auto value = arg.kind == NX_OPTION_UINT ? arg.u64 : static_cast<std::uint64_t>(arg.i64);
            if (!std::in_range<std::size_t>(value) || (index >= 2 && (!value || value > 86400000)))
                return std::unexpected(*it);
            if (index == 0) policy.max_sessions = static_cast<std::size_t>(value);
            else if (index == 1) policy.min_idle = static_cast<std::size_t>(value);
            else if (index == 2) policy.idle_timeout_ms = static_cast<std::uint32_t>(value);
            else policy.check_interval_ms = static_cast<std::uint32_t>(value);
        }
        if (policy.max_sessions && policy.min_idle > policy.max_sessions) return std::unexpected("min-idle");
        return {};
    }

    auto prepare(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options, nx_multiplex_policy* policy)
        -> void* {
        if (!host || host->version != NX_HOST_ABI || host->size < offsetof(nx_host_v1, keys) + sizeof(host->keys) ||
            !host->monotonic_ms || !host->secure_random || !host->crypto || host->crypto->version != NX_CRYPTO_ABI ||
            host->crypto->size < offsetof(nx_crypto_v1, cleanse) + sizeof(host->crypto->cleanse) || !host->crypto->cleanse ||
            !host->keys || host->keys->version != NX_KEY_SERVICES_ABI ||
            host->keys->size < offsetof(nx_key_services_v1, md5_fingerprint) + sizeof(host->keys->md5_fingerprint) ||
            !host->keys->equal || !host->keys->md5_fingerprint || !nx_options_valid(options) ||
            !policy || (role != NX_INBOUND && role != NX_OUTBOUND)) return nullptr;
        auto reject = [&](char const* field) -> void* {
            nx_options_error(options, field);
            return nullptr;
        };
        bool client = role == NX_OUTBOUND;
        *policy = {.max_streams = client ? 1u : 0u, .idle_timeout_ms = 30000, .check_interval_ms = 30000,
                   .open_timeout_ms = 10000, .write_timeout_ms = 5000};
        if (options->count) {
            auto const& node = options->nodes[0];
            if (!client || options->count != 1 || !node.name.data ||
                std::string_view(node.name.data, node.name.size) != "pool") return reject("pool");
            auto parsed = parse_pool(node, *policy);
            if (!parsed) return reject(parsed.error());
        }
        auto defaults = Padding::parse(default_padding, *host);
        if (!defaults) return nullptr;
        auto config = std::make_unique<Configuration>(*host, client, std::move(*defaults));
        if (!options->passwords || !config->load(*options->passwords)) return reject("password-file");
        return config.release();
    }
}
