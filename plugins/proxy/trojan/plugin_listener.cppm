module;
#include <nexus/protocol_admission.h>
export module plugin.trojan.listener;
import std;
import plugin.trojan.wire;

export namespace trojan {
    enum class ConfigError {
        users = NX_INVALID_USERS, duplicate = NX_DUPLICATE_KEY, alpn = NX_INVALID_ALPN,
        backend = NX_INVALID_BACKEND, capacity = NX_ADMISSION_MEMORY
    };

    [[nodiscard]] inline auto derive(nx_passwords_v1 const& source, std::size_t index, Key& key)
        -> std::expected<void, ConfigError> {
        Secret<digest_size> hash;
        if (source.digest(source.context, index, NX_SHA224, hash.bytes().data(), digest_size))
            return std::unexpected(ConfigError::users);
        encode_key(key, hash);
        return {};
    }

    // Both tables are immutable after preparation. Slots contain indices into
    // configuration order, so neither lookups nor collisions copy secrets.
    class Index {
        std::vector<std::uint32_t> slots_;

        [[nodiscard]] auto locate(this Index const& self, std::uint64_t seed, auto bytes, auto matches)
            -> std::size_t {
            auto hash = seed ^ 0xcbf29ce484222325ULL;
            for (auto byte : bytes) hash = (hash ^ static_cast<Byte>(byte)) * 0x100000001b3ULL;
            hash = (hash ^ (hash >> 30)) * 0xbf58476d1ce4e5b9ULL;
            hash = (hash ^ (hash >> 27)) * 0x94d049bb133111ebULL;
            auto mask = self.slots_.size() - 1;
            auto slot = static_cast<std::size_t>(hash ^ (hash >> 31)) & mask;
            while (self.slots_[slot] && !matches(self.slots_[slot] - 1)) slot = (slot + 1) & mask;
            return slot;
        }

    public:
        [[nodiscard]] auto reserve(this Index& self, std::size_t count) -> std::expected<void, ConfigError> {
            if (count >= UINT32_MAX || count > std::bit_floor(self.slots_.max_size()) / 2)
                return std::unexpected(ConfigError::capacity);
            if (count) self.slots_.resize(std::bit_ceil(count * 2));
            return {};
        }

        [[nodiscard]] auto insert(this Index& self, std::uint64_t seed, auto bytes, auto matches, std::size_t index)
            -> bool {
            auto& slot = self.slots_[self.locate(seed, bytes, matches)];
            if (slot) return false;
            slot = static_cast<std::uint32_t>(index + 1);
            return true;
        }

        [[nodiscard]] auto find(this Index const& self, std::uint64_t seed, auto bytes, auto matches)
            -> std::optional<std::size_t> {
            if (self.slots_.empty()) return std::nullopt;
            auto slot = self.slots_[self.locate(seed, bytes, matches)];
            if (!slot) return std::nullopt;
            return slot - 1;
        }
    };

    class Listener {
        std::uint64_t seed_{};
        decltype(nx_admission_config::equal) equal_;
        std::unique_ptr<Key[]> keys_;
        Index users_;
        bool single_user_{};
        std::vector<char> storage_;
        std::vector<nx_text_view> preferences_;
        std::vector<std::string_view> overrides_;
        Index backends_;
        bool required_{};
        bool default_backend_{};

        [[nodiscard]] auto matches(this Listener const& self, Input key) noexcept {
            return [&self, key](std::size_t index) {
                return self.equal_(self.keys_[index].bytes().data(), key.data(), key_size) != 0;
            };
        }

        [[nodiscard]] auto prepare_users(this Listener& self, nx_passwords_v1 const& source)
            -> std::expected<void, ConfigError> {
            constexpr auto max_entries = std::numeric_limits<std::ptrdiff_t>::max() / sizeof(Key);
            if (source.count > max_entries) return std::unexpected(ConfigError::capacity);
            self.single_user_ = source.count == 1;
            if (!self.single_user_) {
                if (auto ok = self.users_.reserve(source.count); !ok) return ok;
            }
            self.keys_ = std::make_unique_for_overwrite<Key[]>(source.count);
            for (std::size_t i = 0; i < source.count; ++i) {
                if (auto ok = derive(source, i, self.keys_[i]); !ok) return ok;
                auto key = self.keys_[i].bytes();
                if (!self.single_user_ && !self.users_.insert(self.seed_, key, self.matches(key), i))
                    return std::unexpected(ConfigError::duplicate);
            }
            return {};
        }

        [[nodiscard]] auto override_index(this Listener const& self, std::string_view name)
            -> std::optional<std::size_t> {
            return self.backends_.find(self.seed_, name, [&](auto i) { return self.overrides_[i] == name; });
        }

        [[nodiscard]] auto store(this Listener& self, nx_text_view value) -> std::string_view {
            auto first = self.storage_.size();
            self.storage_.append_range(std::string_view{value.data, value.size});
            return {self.storage_.data() + first, value.size};
        }

        [[nodiscard]] auto prepare_alpn(this Listener& self, nx_admission_config const& settings)
            -> std::expected<void, ConfigError> {
            auto valid = [](nx_backend_view const& backend) {
                return backend.host_size && backend.host_size <= 253 && backend.port;
            };
            if (settings.fallback && !valid(*settings.fallback)) return std::unexpected(ConfigError::backend);
            if (settings.carrier > NX_CARRIER_HTTP_TUNNEL || (settings.alpn_count && !settings.alpn) ||
                (settings.override_count && !settings.overrides) || settings.override_count >= UINT32_MAX ||
                settings.alpn_count >= UINT32_MAX || settings.alpn_count > self.preferences_.max_size() ||
                settings.override_count > self.preferences_.max_size() - settings.alpn_count)
                return std::unexpected(ConfigError::alpn);

            std::span explicit_names{settings.alpn, settings.alpn_count};
            std::span overrides{settings.overrides, settings.override_count};
            bool plain = settings.carrier == NX_CARRIER_TLS;
            std::size_t bytes = 0;
            auto measure = [&](nx_text_view name, bool retain) {
                if (!name.data || !name.size || name.size > 255 || name.size > self.storage_.max_size() - bytes)
                    return false;
                if (retain) bytes += name.size;
                return true;
            };
            for (auto name : explicit_names)
                if (!measure(name, true)) return std::unexpected(ConfigError::alpn);
            for (auto const& target : overrides)
                if (!valid(target) || !measure(target.alpn, plain)) return std::unexpected(ConfigError::alpn);

            self.default_backend_ = plain && settings.fallback;
            self.storage_.reserve(bytes);
            self.preferences_.reserve(explicit_names.size() + (plain ? overrides.size() : 0));
            if (plain) self.overrides_.reserve(overrides.size());
            Index index;
            if (auto ok = index.reserve(overrides.size()); !ok) return ok;
            for (std::size_t i = 0; i < overrides.size(); ++i) {
                auto name = overrides[i].alpn;
                std::string_view id{name.data, name.size};
                auto matches = [&](auto previous) {
                    auto other = overrides[previous].alpn;
                    return std::string_view{other.data, other.size} == id;
                };
                if (!index.insert(self.seed_, id, matches, i))
                    return std::unexpected(ConfigError::alpn);
                if (plain) self.overrides_.push_back(self.store(name));
            }
            if (plain) self.backends_ = std::move(index);

            // Preserve the configured preference order. Only plain TLS can replay
            // to a fallback, so HTTP and gRPC never advertise extra protocols.
            std::vector<bool> present(plain ? overrides.size() : 0);
            for (auto value : explicit_names) {
                auto name = self.store(value);
                self.preferences_.push_back({name.data(), name.size()});
                if (plain) {
                    if (auto i = self.override_index(name)) present[*i] = true;
                }
            }
            if (plain) {
                for (std::size_t i = 0; i < overrides.size(); ++i) {
                    auto name = self.overrides_[i];
                    if (!present[i]) self.preferences_.push_back({name.data(), name.size()});
                }
            } else if (explicit_names.empty()) {
                self.required_ = true;
                self.preferences_.push_back(settings.carrier == NX_CARRIER_HTTP_TUNNEL
                    ? nx_text_view{"h2", 2} : nx_text_view{"http/1.1", 8});
            }
            return {};
        }

    public:
        [[nodiscard]] static auto create(nx_host_v1 const& host, nx_admission_config const& settings)
            -> std::expected<std::unique_ptr<Listener>, ConfigError> {
            auto listener = std::make_unique<Listener>();
            auto& seed = listener->seed_;
            if (host.secure_random(reinterpret_cast<Byte*>(&seed), sizeof(seed)))
                return std::unexpected(ConfigError::users);
            listener->equal_ = settings.equal;
            if (auto ok = listener->prepare_users(*settings.options->passwords); !ok) return std::unexpected(ok.error());
            if (auto ok = listener->prepare_alpn(settings); !ok) return std::unexpected(ok.error());
            return listener;
        }

        [[nodiscard]] auto authenticate(this Listener const& self, std::span<Byte const, key_size> key)
            -> std::optional<std::size_t> {
            if (self.single_user_) {
                if (self.matches(key)(0)) return 0;
                return std::nullopt;
            }
            return self.users_.find(self.seed_, key, self.matches(key));
        }

        [[nodiscard]] auto fallback(this Listener const& self, std::string_view name) -> std::size_t {
            if (!name.empty()) {
                if (auto i = self.override_index(name)) return *i;
            }
            return self.default_backend_ ? NX_DEFAULT_BACKEND : NX_NO_INDEX;
        }

        [[nodiscard]] auto preferences(this Listener const& self) noexcept -> std::span<nx_text_view const> {
            return self.preferences_;
        }

        [[nodiscard]] auto required(this Listener const& self) noexcept -> bool { return self.required_; }
    };
}
