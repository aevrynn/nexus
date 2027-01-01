module;
#include <nexus/protocol_listener.h>
export module plugin.shadowsocks.profile;
import std;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.directory;

export namespace ss2022 {
    struct Identity {
        Secret key;
        Block next;
    };

    class Profile {
        std::unique_ptr<Directory const> fixed_;
        mutable std::mutex mutex_;
        std::shared_ptr<Directory const> dynamic_;
        std::atomic<bool> overlay_ = false;

        Profile(Crypto crypto, std::uint32_t role, std::uint32_t mode, Bytes key)
            : crypto(crypto), inbound(role == NX_INBOUND), mode(mode), key(crypto.copy(key)) {}

    public:
        Crypto const crypto;
        bool const inbound;
        std::uint32_t const mode;
        Secret const key;
        std::vector<Identity> chain;
        std::shared_ptr<History> primary;
        Aes identity_key;

        // Outbound keys are [user, outermost, ..., innermost]. Cache each
        // hop's successor digest once for both stream and packet headers.
        [[nodiscard]] static auto create(Crypto crypto, std::uint32_t role,
            std::uint32_t mode, std::span<nx_key_view const> keys)
            -> Result<std::unique_ptr<Profile>> {
            if ((role != NX_OUTBOUND && role != NX_INBOUND) ||
                (mode && mode != NX_PACKET_STREAM && mode != NX_PACKET_NATIVE))
                return std::unexpected(Error::state);
            if (keys.empty() || keys.size() > 1 + max_identities ||
                ((role == NX_INBOUND || crypto.chacha()) && keys.size() != 1))
                return std::unexpected(Error::invalid_key);
            for (std::size_t i = 0; i < keys.size(); ++i) {
                auto item = keys[i];
                if (!item.data || item.size != crypto.width()) return std::unexpected(Error::invalid_key);
                for (auto previous : keys.first(i)) {
                    if (crypto.api.equal(previous.data, item.data, item.size)) return std::unexpected(Error::conflict);
                }
            }
            auto at = [&](std::size_t i) { return Bytes{keys[i].data, keys[i].size}; };
            auto profile = std::unique_ptr<Profile>(new Profile(crypto, role, mode, at(0)));
            if (role == NX_OUTBOUND) {
                profile->chain.reserve(keys.size() - 1);
                for (std::size_t i = 1; i < keys.size(); ++i) {
                    auto hash = crypto.identity(at(i + 1 == keys.size() ? 0 : i + 1));
                    if (!hash) return std::unexpected(hash.error());
                    profile->chain.push_back({crypto.copy(at(i)), *hash});
                }
            } else if (mode != NX_PACKET_NATIVE) {
                auto hash = crypto.identity<32>(at(0));
                if (!hash) return std::unexpected(hash.error());
                profile->primary = Histories::shared().primary(*hash);
            } else if (!crypto.chacha()) {
                profile->identity_key = crypto.block_key(at(0), false);
                if (!profile->identity_key) return std::unexpected(Error::backend);
            }
            return profile;
        }

        [[nodiscard]] auto directory_width(this Profile const& self) noexcept -> std::size_t {
            return self.inbound && !self.crypto.chacha() ? self.crypto.width() : 0;
        }

        [[nodiscard]] auto install(this Profile& self, std::span<nx_listener_user const> entries, bool overlay)
            -> Result<void> {
            if (!self.directory_width()) return std::unexpected(Error::invalid_key);
            if (!overlay && (self.fixed_ || self.overlay_.load(std::memory_order_acquire)))
                return std::unexpected(Error::state);
            auto next = Directory::create(self.crypto, self.key.get(), entries, overlay, self.mode == NX_PACKET_NATIVE);
            if (!next) return std::unexpected(next.error());
            if (overlay) {
                std::shared_ptr<Directory const> snapshot = std::move(*next);
                std::lock_guard lock(self.mutex_);
                self.dynamic_.swap(snapshot);
                self.overlay_.store(true, std::memory_order_release);
            } else if (!entries.empty()) {
                self.fixed_ = std::move(*next);
            }
            return {};
        }

        // No lock on the static-only path. Open holds a dynamic snapshot
        // until authentication selects one user, then drops the directory.
        [[nodiscard]] auto users(this Profile const& self) -> Users {
            if (!self.overlay_.load(std::memory_order_acquire)) return {self.fixed_.get(), {}};
            std::lock_guard lock(self.mutex_);
            return {self.fixed_.get(), self.dynamic_};
        }
    };

    [[nodiscard]] inline auto configure(nx_key_services_v1 const* services, std::uint32_t role, std::uint32_t mode,
        nx_options_v1 const* options, void* resource, nx_key_view const* keys, std::size_t count) noexcept -> void* try {
        if (!nx_key_services_base_valid(services) || services->host->record_abi != NX_RECORD_ABI ||
            !nx_options_valid(options) || resource) return nullptr;
        auto reject = [&](char const* field) -> void* {
            nx_options_error(options, field);
            return nullptr;
        };
        if (!keys || !count || count > max_identities + 1) return reject("host-key-file");
        if (options->passwords || options->count != 1) return reject("method");
        auto const& node = *options->nodes;
        if (node.name.data ? std::string_view{node.name.data, node.name.size} != "method" : node.name.size != 0)
            return reject("method");
        if (node.tag.data || node.property_count || node.child_count || !node.arguments || node.argument_count != 1)
            return reject("method");
        auto const& value = *node.arguments;
        if (value.kind != NX_OPTION_STRING || value.tag.data || value.file != NX_OPTION_NO_FILE ||
            !value.text.data || !value.text.size) return reject("method");
        auto method = std::string_view{value.text.data, value.text.size};
        auto crypto = Crypto::resolve(*services, method);
        if (!crypto) return reject("method");
        auto result = Profile::create(*crypto, role, mode, {keys, count});
        if (!result) {
            if (result.error() == Error::invalid_key || result.error() == Error::conflict) return reject("host-key-file");
            return nullptr;
        }
        return result->release();
    } catch (...) { return nullptr; }

    inline auto release(void* state) noexcept -> void { delete static_cast<Profile*>(state); }

    [[nodiscard]] inline auto key_bytes(void const* config) noexcept -> std::size_t {
        auto* profile = static_cast<Profile const*>(config);
        return profile ? profile->directory_width() : 0;
    }

    [[nodiscard]] inline auto install_users(void* config, nx_listener_user const* users, std::size_t count,
                                           int overlay) noexcept -> int try {
        auto* profile = static_cast<Profile*>(config);
        if (!profile || (!users && count) || (overlay != 0 && overlay != 1)) return -1;
        return profile->install({users, count}, overlay != 0) ? NX_READY : -1;
    } catch (...) { return -1; }
}
