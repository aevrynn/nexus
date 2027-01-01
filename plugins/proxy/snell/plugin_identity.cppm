module;
#include <nexus/protocol_keyed.h>
export module plugin.snell.identity;
import std;
import plugin.snell.crypto;

export namespace snell {
    struct Identity {
        std::size_t slot = std::numeric_limits<std::size_t>::max();
        std::string_view name;
    };

    // Fixed-width probes keep both the keyed hash and equality checks
    // independent of the configured key length. Slots hold indexes only.
    class Directory {
        using Id = std::array<Byte, 256>;
        static constexpr auto vacant = std::numeric_limits<std::uint32_t>::max();
        Services const& services_;
        Salt hash_key_;
        std::vector<Id> ids_;
        std::vector<std::string> names_;
        std::vector<std::uint32_t> slots_;

        [[nodiscard]] auto slot(this Directory const& self, Id const& id) noexcept -> Result<std::size_t> {
            std::uint64_t hash;
            if (self.services_.siphash24(self.hash_key_.data(), key_view(id), &hash)) return std::unexpected(Error::crypto);
            auto mask = self.slots_.size() - 1;
            auto pos = static_cast<std::size_t>(hash) & mask;
            while (self.slots_[pos] != vacant) {
                auto const& candidate = self.ids_[self.slots_[pos]];
                if (self.services_.equal(candidate.data(), id.data(), id.size())) break;
                pos = (pos + 1) & mask;
            }
            return pos;
        }
        static auto pad(Id& dst, View key) noexcept -> void {
            dst[0] = static_cast<Byte>(key.size());
            std::ranges::copy(key, dst.begin() + 1);
        }
    public:
        explicit Directory(Services const& services) noexcept : services_(services) {}
        Directory(Directory const&) = delete;
        ~Directory() {
            cleanse(services_, hash_key_);
            if (!ids_.empty()) services_.host->crypto->cleanse(reinterpret_cast<Byte*>(ids_.data()), ids_.size() * sizeof(Id));
        }
        [[nodiscard]] auto allocate(this Directory& self, std::size_t count) -> Result<void> {
            if (!count || count > vacant / 2 || count > self.ids_.max_size()) return std::unexpected(Error::size);
            if (auto r = random_bytes(self.services_, self.hash_key_); !r) return r;
            self.slots_.resize(std::max<std::size_t>(16, std::bit_ceil(count * 2)), vacant);
            self.ids_.reserve(count);
            self.names_.reserve(count);
            return {};
        }
        [[nodiscard]] auto add(this Directory& self, std::string_view name, View key) -> Result<void> {
            auto& id = self.ids_.emplace_back();
            pad(id, key);
            auto pos = self.slot(id);
            if (!pos) return std::unexpected(pos.error());
            if (self.slots_[*pos] != vacant) return std::unexpected(Error::policy);
            self.slots_[*pos] = static_cast<std::uint32_t>(self.names_.size());
            self.names_.emplace_back(name);
            return {};
        }
        [[nodiscard]] auto authenticate(this Directory const& self, View key) noexcept -> Result<Identity> {
            if (key.empty()) return std::unexpected(Error::authentication);
            Id probe{};
            Wipe wipe{self.services_, probe};
            pad(probe, key);
            auto pos = self.slot(probe);
            if (!pos) return std::unexpected(pos.error());
            auto index = self.slots_[*pos];
            if (index == vacant) return std::unexpected(Error::authentication);
            return Identity{index, self.names_[index]};
        }
    };
}
