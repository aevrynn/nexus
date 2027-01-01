export module relay:listener_users;
import containers.flat_hash_map;
import std;
import utility;
import relay.plugin_keys;

export namespace relay {
    struct ListenerAccount {
        struct StatDelta {
            std::uint64_t up_bytes = 0;
            std::uint64_t down_bytes = 0;
            std::uint64_t up_packets = 0;
            std::uint64_t down_packets = 0;
            std::uint32_t tcp_sessions = 0;
            std::uint32_t udp_sessions = 0;
        };

        std::string username;
        std::array<std::uint8_t, 32> key{};
        std::uint8_t key_len = 0;
        // Never reuse an admission token after replacing a credential. In-flight
        // handshakes must be charged to the exact user they authenticated.
        std::uint64_t token = 0;
        std::atomic<bool> enabled{true};
        std::atomic<bool> removed{false};
        std::atomic<std::uint64_t> byte_quota{0};
        // A rotated credential rejects further admission immediately. Writes
        // already submitted by the old connection still count towards the
        // same account, including completion after the next key is published.
        struct Usage {
            std::atomic<std::uint64_t> total_up_bytes{0};
            std::atomic<std::uint64_t> total_down_bytes{0};
            std::atomic<std::uint64_t> delta_up_bytes{0};
            std::atomic<std::uint64_t> delta_down_bytes{0};
            std::atomic<std::uint64_t> delta_up_packets{0};
            std::atomic<std::uint64_t> delta_down_packets{0};
            std::atomic<std::uint32_t> tcp_sessions{0};
            std::atomic<std::uint32_t> udp_sessions{0};
            Usage(std::uint64_t up, std::uint64_t down) : total_up_bytes(up), total_down_bytes(down) {}
        };
        std::shared_ptr<Usage> const usage;

        ListenerAccount(std::string name, std::span<std::uint8_t const> secret,
            std::uint64_t id, bool active, std::uint64_t quota, std::shared_ptr<Usage> counters)
            : username(std::move(name)), key_len(static_cast<std::uint8_t>(secret.size())),
              token(id), enabled(active), byte_quota(quota), usage(std::move(counters)) {
            if (secret.empty() || secret.size() > key.size())
                throw std::invalid_argument("invalid directory credential");
            std::ranges::copy(secret, key.begin());
        }
        ~ListenerAccount() { utility::secure_zero(std::span{key}); }

        [[nodiscard]] auto key_span() const noexcept -> std::span<std::uint8_t const> {
            return std::span<std::uint8_t const>(key.data(), key_len);
        }

        [[nodiscard]] auto admits() const noexcept -> bool {
            if (removed.load(std::memory_order_acquire) || !enabled.load(std::memory_order_acquire))
                return false;
            auto q = byte_quota.load(std::memory_order_acquire);
            if (!q) return true;
            auto up = usage->total_up_bytes.load(std::memory_order_relaxed);
            auto dn = usage->total_down_bytes.load(std::memory_order_relaxed);
            return up < q && dn < (q - up);
        }

        static auto sat_fetch_add(std::atomic<std::uint64_t>& target, std::uint64_t delta) noexcept -> void {
            constexpr auto max_v = std::numeric_limits<std::uint64_t>::max();
            auto cur = target.load(std::memory_order_relaxed);
            while (cur < max_v) {
                auto next = (cur > max_v - delta) ? max_v : (cur + delta);
                if (target.compare_exchange_weak(cur, next, std::memory_order_relaxed)) break;
            }
        }

        auto record_bytes(bool upstream, std::uint64_t bytes) noexcept -> void {
            if (!bytes) return;
            if (upstream) {
                sat_fetch_add(usage->total_up_bytes, bytes);
                sat_fetch_add(usage->delta_up_bytes, bytes);
            } else {
                sat_fetch_add(usage->total_down_bytes, bytes);
                sat_fetch_add(usage->delta_down_bytes, bytes);
            }
        }

        auto record_datagram(bool upstream, std::uint64_t bytes) noexcept -> void {
            record_bytes(upstream, bytes);
            if (upstream) usage->delta_up_packets.fetch_add(1, std::memory_order_relaxed);
            else usage->delta_down_packets.fetch_add(1, std::memory_order_relaxed);
        }

        [[nodiscard]] auto consume_deltas() noexcept -> StatDelta {
            return {
                usage->delta_up_bytes.exchange(0, std::memory_order_relaxed),
                usage->delta_down_bytes.exchange(0, std::memory_order_relaxed),
                usage->delta_up_packets.exchange(0, std::memory_order_relaxed),
                usage->delta_down_packets.exchange(0, std::memory_order_relaxed),
                usage->tcp_sessions.load(std::memory_order_relaxed),
                usage->udp_sessions.load(std::memory_order_relaxed),
            };
        }
    };

    class ListenerUserDirectory {
        using List = std::vector<std::shared_ptr<ListenerAccount>>;
        using Index = containers::FlatHashMap<std::string, std::size_t, containers::FlatStringHash, std::equal_to<>>;
        static auto next_id() noexcept -> std::uint64_t {
            static std::atomic<std::uint64_t> counter{1};
            return counter.fetch_add(1, std::memory_order_relaxed);
        }
        mutable std::mutex mu_;
        List entries_;
        Index index_;
        mutable std::shared_ptr<List const> snap_;
        // Profiles may be rebound to a new directory with the same number of
        // mutations. A process-wide revision identifies both in one atomic read.
        std::atomic<std::uint64_t> revision_{next_id()};

    public:
        auto upsert(std::string username, std::span<std::uint8_t const> raw_key,
            bool enabled, std::uint64_t byte_quota,
            std::uint64_t used_up = 0, std::uint64_t used_down = 0) -> void {
            if (raw_key.empty() || raw_key.size() > 32) throw std::invalid_argument("invalid directory credential");
            std::lock_guard lock(mu_);
            if (auto it = index_.find(username); it != index_.end()) {
                auto& cur = entries_[it->second];
                bool same_key = cur->key_len == raw_key.size() &&
                    plugin::key_services()->equal(cur->key.data(), raw_key.data(), raw_key.size());
                if (same_key) {
                    if (cur->enabled.load(std::memory_order_relaxed) == enabled &&
                        cur->byte_quota.load(std::memory_order_relaxed) == byte_quota) return;
                    cur->enabled.store(enabled, std::memory_order_release);
                    cur->byte_quota.store(byte_quota, std::memory_order_release);
                    cur->removed.store(false, std::memory_order_release);
                    revision_.store(next_id(), std::memory_order_release);
                    return;
                }
                auto entry = std::make_shared<ListenerAccount>(
                    std::move(username), raw_key, next_id(), enabled, byte_quota, cur->usage);
                cur->removed.store(true, std::memory_order_release);
                cur = std::move(entry);
                snap_.reset();
                revision_.store(next_id(), std::memory_order_release);
                return;
            }
            auto entry = std::make_shared<ListenerAccount>(std::move(username), raw_key, next_id(), enabled,
                byte_quota, std::make_shared<ListenerAccount::Usage>(used_up, used_down));
            std::size_t new_idx = entries_.size();
            entries_.push_back(std::move(entry));
            try {
                index_.emplace(entries_.back()->username, new_idx);
            } catch (...) {
                entries_.pop_back();
                throw;
            }
            snap_.reset();
            revision_.store(next_id(), std::memory_order_release);
        }

        auto remove(std::string_view username) -> bool {
            std::lock_guard lock(mu_);
            auto idx_it = index_.find(username);
            if (idx_it == index_.end()) return false;
            std::size_t idx = idx_it->second;
            entries_[idx]->removed.store(true, std::memory_order_release);
            std::size_t last = entries_.size() - 1;
            if (idx != last) {
                if (auto last_it = index_.find(entries_[last]->username); last_it != index_.end()) {
                    last_it->second = idx;
                }
                entries_[idx] = std::move(entries_[last]);
            }
            entries_.pop_back();
            index_.erase(idx_it);
            snap_.reset();
            revision_.store(next_id(), std::memory_order_release);
            return true;
        }

        [[nodiscard]] auto account(std::string_view name, std::uint64_t token) const
            -> std::shared_ptr<ListenerAccount> {
            if (!token) return {};
            std::lock_guard lock(mu_);
            auto it = index_.find(name);
            if (it == index_.end()) return {};
            auto const& entry = entries_[it->second];
            if (entry->token != token || !entry->admits()) return {};
            return entry;
        }

        [[nodiscard]] auto snapshot() const -> std::shared_ptr<List const> {
            std::lock_guard lock(mu_);
            if (!snap_) snap_ = std::make_shared<List const>(entries_);
            return snap_;
        }

        [[nodiscard]] auto revision() const noexcept -> std::uint64_t {
            return revision_.load(std::memory_order_acquire);
        }

        template<class Fn>
        auto drain_stats(Fn&& fn) const -> void {
            auto current = snapshot();
            for (auto const& e : *current) fn(e->username, e->consume_deltas());
        }
    };
}
