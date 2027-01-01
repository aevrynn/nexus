// Private TPROXY UDP transparent socket & bounded reply-socket cache.
module relay:tproxy_reply_cache;
import std;
import config.listen_types;
import containers.cache_index;
import containers.swiss_group;
import net.udp_socket;
import :types;

namespace relay::tproxy_detail {
    struct Socket {
        int fd = -1;
        Socket() = default;
        Socket(Socket const&) = delete;
        auto operator=(Socket const&) -> Socket& = delete;
        Socket(Socket&& other) noexcept : fd(std::exchange(other.fd, -1)) {}
        auto operator=(Socket&& other) noexcept -> Socket& {
            if (this != &other) { close(); fd = std::exchange(other.fd, -1); }
            return *this;
        }
        ~Socket() { close(); }
        auto close() noexcept -> void;
        auto bind(net::UdpEndpoint const& local, bool receive, bool reuse, std::optional<std::uint32_t> mark = {},
            config::ListenOptions const* listen = nullptr) -> std::error_code;
        auto send_errno(net::UdpEndpoint const& endpoint, std::span<std::uint8_t const> bytes) const noexcept -> int;
    };

    auto current_netns_inode() noexcept -> std::uint64_t;

    // Bounded cache of IP_TRANSPARENT UDP reply sockets keyed by (family, source addr, port, mark, netns).
    // Avoids per-flow socket()/setsockopt()/bind()/close() churn across concurrent/short-lived UDP flows.
    class TproxyReplySocketCache {
    public:
        enum class SendResult : std::uint8_t { sent, dropped, failed };
        static constexpr std::size_t max_entries = 64;
        static constexpr auto idle_ttl = std::chrono::seconds(60);

    private:
        struct Key {
            std::uint8_t family = 0;
            std::array<std::uint8_t, 16> address{};
            std::uint16_t port = 0;
            bool has_mark = false;
            std::uint32_t mark = 0;
            std::uint64_t netns = 0;
            auto operator==(Key const&) const noexcept -> bool = default;
        };
        struct Entry {
            Key key;
            Socket socket;
            Clock::time_point last_used{};
        };

        containers::IntrusiveLruTable<Entry> entries_;
        std::uint64_t netns_ = 0;
        Clock::time_point last_reap_{};

        static auto make_key(net::UdpEndpoint const& source, std::optional<std::uint32_t> mark,
            std::uint64_t netns) noexcept -> Key {
            Key k{};
            k.family = source.family;
            auto len = source.family == 4 ? std::size_t{4} : std::size_t{16};
            std::copy_n(source.address.begin(), len, k.address.begin());
            k.port = source.port;
            k.has_mark = mark.has_value();
            k.mark = mark.value_or(0);
            k.netns = netns;
            return k;
        }

        static auto hash_key(Key const& k) noexcept -> std::size_t {
            auto h = containers::mul_mix64(
                containers::fast_hash_u64((static_cast<std::uint64_t>(k.family) << 24) | (static_cast<std::uint64_t>(k.has_mark) << 16) | k.port),
                containers::fast_hash_bytes(std::span<std::uint8_t const>(k.address.data(), k.family == 6 ? 16u : 8u)));
            return static_cast<std::size_t>(containers::mul_mix64(
                h, containers::mul_mix64(containers::fast_hash_u64(k.mark), containers::fast_hash_u64(k.netns))));
        }

        auto find_idx(Key const& key, std::size_t hash) const noexcept -> std::optional<std::uint32_t> {
            return entries_.find(hash, [&](Entry const& e) noexcept { return e.key == key; });
        }

        auto evict_expired(Clock::time_point now) noexcept -> void {
            while (auto tail = entries_.lru()) {
                if (now - entries_.at(*tail).last_used < idle_ttl) break;
                entries_.erase(*tail);
            }
        }

        auto evict_one(Clock::time_point now) noexcept -> void {
            evict_expired(now);
            if (entries_.size() < max_entries) return;
            if (auto tail = entries_.lru()) entries_.erase(*tail);
        }

    public:
        TproxyReplySocketCache() : entries_(max_entries), netns_(current_netns_inode()) {}

        auto clear() noexcept -> void { entries_.clear(); }

        auto refresh_netns() noexcept -> void {
            auto ns = current_netns_inode();
            if (ns != netns_) {
                entries_.clear();
                netns_ = ns;
            }
        }

        auto reap_idle(Clock::time_point now) noexcept -> void {
            if (now - last_reap_ < std::chrono::seconds(1)) return;
            last_reap_ = now;
            evict_expired(now);
        }

        auto ensure_bound(net::UdpEndpoint const& source, std::optional<std::uint32_t> mark,
            Clock::time_point now = Clock::now()) -> std::error_code {
            auto key = make_key(source, mark, netns_);
            auto h = hash_key(key);
            if (auto hit = find_idx(key, h)) {
                entries_.at(*hit).last_used = now;
                entries_.promote(*hit);
                return {};
            }
            Socket sock;
            if (auto ec = sock.bind(source, false, false, mark)) return ec;
            if (entries_.size() >= max_entries) evict_one(now);
            entries_.insert_front(h, Entry{key, std::move(sock), now});
            return {};
        }

        auto send(net::UdpEndpoint const& source, std::optional<std::uint32_t> mark,
            net::UdpEndpoint const& client, std::span<std::uint8_t const> bytes,
            Clock::time_point now = Clock::now()) -> SendResult;
    };
}
