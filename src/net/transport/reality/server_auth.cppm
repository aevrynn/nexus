export module reality.server_auth;
import std;
import containers.flat_hash_map;
import reality.auth;
import tls.hello;
import tls.key_share;

export namespace reality {
    class ReplayCache {
        std::mutex mutex_;
        std::size_t capacity_;
        using Id = std::array<std::uint8_t, 32>;
        struct Hash {
            auto operator()(Id const& id) const noexcept -> std::size_t {
                return std::hash<std::string_view>{}({reinterpret_cast<char const*>(id.data()), id.size()});
            }
        };
        containers::FlatHashMap<Id, std::uint64_t, Hash> entries_;
        std::deque<Id> fifo_;
    public:
        explicit ReplayCache(std::size_t capacity = 65536) noexcept : capacity_(capacity) {}
        [[nodiscard]] auto admit(this ReplayCache& self, std::span<std::uint8_t const> session_id,
                                 std::uint64_t now, std::uint64_t window) -> bool {
            if (session_id.size() != 32 || !self.capacity_) return session_id.size() == 32;
            Id id;
            std::ranges::copy(session_id, id.begin());
            std::lock_guard lock(self.mutex_);
            while (!self.fifo_.empty()) {
                auto entry = self.entries_.find(self.fifo_.front());
                if (entry->second > now) break;
                self.entries_.erase(entry);
                self.fifo_.pop_front();
            }
            if (self.entries_.find(id) != self.entries_.end()) return false;
            if (self.fifo_.size() == self.capacity_) {
                self.entries_.erase(self.fifo_.front());
                self.fifo_.pop_front();
            }
            auto expires = now + std::min(window, std::numeric_limits<std::uint64_t>::max() - now);
            self.entries_.try_emplace(id, expires);
            self.fifo_.push_back(id);
            return true;
        }
    };

    struct ServerPolicy {
        std::span<std::string const> server_names;
        std::span<std::array<std::uint8_t,8> const> short_ids;
        std::optional<std::array<std::uint8_t,3>> min_version,max_version;
        // Zero disables the clock-skew check.
        std::uint64_t max_time_difference_seconds=0;
        ReplayCache* replay_cache = nullptr;
    };
    // The caller owns all policy storage and private key. Authentication failure
    // means fallback; it does not itself send data or prove a TLS handshake.
    [[nodiscard]] auto authenticate_server_hello(std::span<std::uint8_t const> wire,
        crypto::X25519Private const& private_key,ServerPolicy const& policy,std::uint64_t now)
        -> std::optional<OpenedHello>;
}

namespace reality {
    auto authenticate_server_hello(std::span<std::uint8_t const> wire,
        crypto::X25519Private const& private_key,ServerPolicy const& policy,std::uint64_t now)
        -> std::optional<OpenedHello> {
        if (!valid_hello(wire)) return {};
        auto hello=tls::ClientHello::parse(wire.subspan(4),65535);
        if (!hello || !hello->validate_tls13() || hello->session_id.size()!=32) return {};
        auto sni=hello->extension(0);
        if (!sni || !std::ranges::any_of(policy.server_names,[&](auto const& expected) {
            auto data = std::span(sni->data);
            if (data.size() < 6 || data[2] || data.size() != 5 + expected.size() ||
                ((std::size_t{data[0]} << 8) | data[1]) != data.size() - 2 ||
                ((std::size_t{data[3]} << 8) | data[4]) != expected.size()) return false;
            auto lower = [](unsigned char c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; };
            return std::ranges::equal(data.subspan(5), expected, std::equal_to{}, lower, lower);
        })) return {};
        auto ext=hello->extension(51); if (!ext) return {};
        auto shares=tls::KeyShare::view_client(ext->data); if (!shares) return {};
        std::optional<std::span<std::uint8_t const>> x,hybrid; std::size_t cursor=0;
        while (auto share=shares->next(cursor)) {
            if (share->group==0x001d) {
                if (x || share->key_exchange.size()!=32) return {};
                x=share->key_exchange;
            }
            if (share->group==0x11ec) {
                if (hybrid || share->key_exchange.size()!=1216) return {};
                hybrid=share->key_exchange.last(32);
            }
        }
        if (!x) x=hybrid;
        if (!x) return {};
        auto opened=open_client_hello(wire,private_key,*x); if (!opened) return {};
        auto const& id=opened->identity;
        if ((policy.min_version && id.version < *policy.min_version) ||
            (policy.max_version && id.version > *policy.max_version)) return {};
        auto skew = now > id.timestamp ? now - id.timestamp : id.timestamp - now;
        auto tolerance = policy.max_time_difference_seconds;
        if (tolerance && skew > tolerance) return {};
        constexpr auto max = std::numeric_limits<std::uint64_t>::max();
        auto window = tolerance > max / 2 ? max : std::max<std::uint64_t>(120, tolerance * 2);
        bool match=false;
        for (auto const& candidate:policy.short_ids) match |= crypto::constant_time_equal(id.short_id,candidate);
        if (!match) return {};
        if (policy.replay_cache && !policy.replay_cache->admit(hello->session_id,now,window)) return {};
        return std::move(*opened);
    }
}
