module;
#include "../../../include/nexus/protocol_listener.h"
export module relay:listener_users;
import containers.flat_hash_map;
import std;
import utility;
import relay.plugin_keys;

export namespace relay {
    struct ListenerAccount {
        struct Counters {
            std::uint64_t up_bytes = 0;
            std::uint64_t down_bytes = 0;
            std::uint64_t up_packets = 0;
            std::uint64_t down_packets = 0;

            auto operator==(Counters const&) const noexcept -> bool = default;
            [[nodiscard]] auto within(Counters const& total) const noexcept -> bool {
                return up_bytes <= total.up_bytes && down_bytes <= total.down_bytes &&
                    up_packets <= total.up_packets && down_packets <= total.down_packets;
            }
        };

        struct StatDelta {
            std::uint64_t up_bytes = 0;
            std::uint64_t down_bytes = 0;
            std::uint64_t up_packets = 0;
            std::uint64_t down_packets = 0;
            std::uint32_t tcp_sessions = 0;
            std::uint32_t udp_sessions = 0;
        private:
            friend struct ListenerAccount;
            Counters through_;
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
            std::atomic<std::uint64_t> total_up_packets{0};
            std::atomic<std::uint64_t> total_down_packets{0};
            std::atomic<std::uint32_t> tcp_sessions{0};
            std::atomic<std::uint32_t> udp_sessions{0};
            // Only the control thread reads or advances this reporting baseline.
            // Workers and admission checks always operate on lifetime totals.
            Counters cleared;

            Usage(Counters total, Counters baseline)
                : total_up_bytes(total.up_bytes), total_down_bytes(total.down_bytes),
                  total_up_packets(total.up_packets), total_down_packets(total.down_packets),
                  cleared(baseline) {}

            [[nodiscard]] auto totals() const noexcept -> Counters {
                return {total_up_bytes.load(std::memory_order_relaxed), total_down_bytes.load(std::memory_order_relaxed),
                        total_up_packets.load(std::memory_order_relaxed), total_down_packets.load(std::memory_order_relaxed)};
            }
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
            if (bytes) sat_fetch_add(upstream ? usage->total_up_bytes : usage->total_down_bytes, bytes);
        }

        auto record_datagram(bool upstream, std::uint64_t bytes) noexcept -> void {
            record_bytes(upstream, bytes);
            sat_fetch_add(upstream ? usage->total_up_packets : usage->total_down_packets, 1);
        }

        [[nodiscard]] auto stats() const noexcept -> StatDelta {
            auto const& base = usage->cleared;
            StatDelta result;
            result.through_ = usage->totals();
            auto const& total = result.through_;
            result.up_bytes = total.up_bytes - base.up_bytes;
            result.down_bytes = total.down_bytes - base.down_bytes;
            result.up_packets = total.up_packets - base.up_packets;
            result.down_packets = total.down_packets - base.down_packets;
            result.tcp_sessions = usage->tcp_sessions.load(std::memory_order_relaxed);
            result.udp_sessions = usage->udp_sessions.load(std::memory_order_relaxed);
            return result;
        }

        auto clear_stats(StatDelta const& reported) const noexcept -> void {
            // Commit exactly the observed totals, even if writes completed while
            // the response was being prepared or the credential was rotated.
            auto& base = usage->cleared;
            auto const& end = reported.through_;
            base.up_bytes = std::max(base.up_bytes, end.up_bytes);
            base.down_bytes = std::max(base.down_bytes, end.down_bytes);
            base.up_packets = std::max(base.up_packets, end.up_packets);
            base.down_packets = std::max(base.down_packets, end.down_packets);
        }
    };

    class ListenerUserDirectory {
        using List = std::vector<std::shared_ptr<ListenerAccount>>;
    public:
        struct CredentialSnapshot {
            std::shared_ptr<List const> accounts;
            std::vector<nx_listener_user> users;
            std::size_t width;
            std::uint64_t revision;
        };

    private:
        using Index = containers::FlatHashMap<std::string, std::size_t, containers::FlatStringHash, std::equal_to<>>;
        static auto next_id() noexcept -> std::uint64_t {
            static std::atomic<std::uint64_t> counter{1};
            return counter.fetch_add(1, std::memory_order_relaxed);
        }
        mutable std::mutex mu_;
        List entries_;
        Index index_;
        mutable std::shared_ptr<List const> snap_;
        mutable std::vector<std::shared_ptr<CredentialSnapshot const>> credentials_;
        // Profiles may be rebound to a new directory with the same number of
        // mutations. A process-wide revision identifies both in one atomic read.
        std::atomic<std::uint64_t> revision_{next_id()};
        std::atomic<std::uint64_t> credential_revision_{revision_.load(std::memory_order_relaxed)};

        auto changed(bool credentials) noexcept -> void {
            auto next = next_id();
            if (credentials) {
                credentials_.clear();
                credential_revision_.store(next, std::memory_order_release);
            }
            revision_.store(next, std::memory_order_release);
        }

        [[nodiscard]] auto snapshot_locked() const -> std::shared_ptr<List const> {
            if (!snap_) {
                if (entries_.size() == index_.size()) snap_ = std::make_shared<List const>(entries_);
                else {
                    auto live = std::make_shared<List>();
                    live->reserve(index_.size());
                    for (auto const& entry : entries_) if (entry) live->push_back(entry);
                    snap_ = std::move(live);
                }
            }
            return snap_;
        }

    public:
        [[nodiscard]] static auto valid_username(std::string_view name) noexcept -> bool {
            return !name.empty() && name.size() <= 255 &&
                std::ranges::all_of(name, [](unsigned char c) { return c >= 0x21 && c <= 0x7e && c != '/'; });
        }

        enum class Write { upsert, create, update };
        enum class Result { ok, invalid, exists, missing };

        // Check the requested operation, retain omitted policy fields and
        // publish the new token under the same lock and name lookup.
        [[nodiscard]] auto upsert(std::string_view username, std::span<std::uint8_t const> raw_key,
            std::optional<bool> active, std::optional<std::uint64_t> limit, Write mode = Write::upsert,
            ListenerAccount::Counters total = {}, ListenerAccount::Counters cleared = {}) -> Result {
            if (!valid_username(username) || raw_key.empty() || raw_key.size() > 32 || !cleared.within(total))
                return Result::invalid;
            std::lock_guard lock(mu_);
            if (auto it = index_.find(username); it != index_.end()) {
                if (mode == Write::create) return Result::exists;
                auto& cur = entries_[it->second];
                auto old_active = cur->enabled.load(std::memory_order_relaxed);
                auto old_limit = cur->byte_quota.load(std::memory_order_relaxed);
                auto enabled = active.value_or(old_active);
                auto quota = limit.value_or(old_limit);
                bool same_key = cur->key_len == raw_key.size() &&
                    plugin::key_services()->equal(cur->key.data(), raw_key.data(), raw_key.size());
                if (same_key) {
                    if (old_active == enabled && old_limit == quota) return Result::ok;
                    cur->enabled.store(enabled, std::memory_order_release);
                    cur->byte_quota.store(quota, std::memory_order_release);
                    changed(old_active != enabled);
                    return Result::ok;
                }
                auto entry = std::make_shared<ListenerAccount>(
                    std::string(username), raw_key, next_id(), enabled, quota, cur->usage);
                cur->removed.store(true, std::memory_order_release);
                cur = std::move(entry);
            } else {
                if (mode == Write::update) return Result::missing;
                auto entry = std::make_shared<ListenerAccount>(std::string(username), raw_key, next_id(),
                    active.value_or(true), limit.value_or(0), std::make_shared<ListenerAccount::Usage>(total, cleared));
                auto idx = entries_.size();
                entries_.push_back(std::move(entry));
                try {
                    index_.emplace(entries_.back()->username, idx);
                } catch (...) {
                    entries_.pop_back();
                    throw;
                }
            }
            snap_.reset();
            changed(true);
            return Result::ok;
        }

        auto remove(std::string_view username) -> bool {
            std::lock_guard lock(mu_);
            auto idx_it = index_.find(username);
            if (idx_it == index_.end()) return false;
            std::size_t idx = idx_it->second;
            entries_[idx]->removed.store(true, std::memory_order_release);
            index_.erase(idx_it);
            // Always append new users to retain insertion order. Defer moving
            // live entries until enough removals have paid for the compaction.
            entries_[idx].reset();
            while (!entries_.empty() && !entries_.back()) entries_.pop_back();
            if (index_.size() < entries_.size() - index_.size()) {
                std::erase(entries_, nullptr);
                for (std::size_t i = 0; i < entries_.size(); ++i) index_.find(entries_[i]->username)->second = i;
            }
            snap_.reset();
            changed(true);
            return true;
        }

        // Control-plane lookup also returns disabled or over-quota accounts.
        [[nodiscard]] auto find(std::string_view name) const -> std::shared_ptr<ListenerAccount> {
            std::lock_guard lock(mu_);
            auto it = index_.find(name);
            if (it == index_.end()) return {};
            return entries_[it->second];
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
            return snapshot_locked();
        }

        // The account snapshot pins names and keys through publication. Quota
        // changes affect live admission, without changing the credential view.
        [[nodiscard]] auto credentials(std::size_t width) const -> std::shared_ptr<CredentialSnapshot const> {
            std::lock_guard lock(mu_);
            for (auto const& cached : credentials_) if (cached->width == width) return cached;
            auto result = std::make_shared<CredentialSnapshot>(snapshot_locked(), std::vector<nx_listener_user>{},
                width, credential_revision_.load(std::memory_order_relaxed));
            result->users.reserve(result->accounts->size());
            for (auto const& entry : *result->accounts) {
                if (entry->key_len != width || !entry->enabled.load(std::memory_order_relaxed)) continue;
                result->users.push_back({entry->username.data(), entry->username.size(),
                    {entry->key.data(), entry->key_len}, entry->token});
            }
            credentials_.push_back(result);
            return result;
        }

        [[nodiscard]] auto revision() const noexcept -> std::uint64_t {
            return revision_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto credential_revision() const noexcept -> std::uint64_t {
            return credential_revision_.load(std::memory_order_acquire);
        }

        // Publish a validated startup directory in one step. Live accounts
        // cannot be replaced by a cache or partially restored on failure.
        [[nodiscard]] auto initialize(ListenerUserDirectory&& staged) -> bool {
            if (this == &staged) return false;
            std::scoped_lock lock(mu_, staged.mu_);
            if (!entries_.empty()) return false;
            entries_.swap(staged.entries_);
            index_.swap(staged.index_);
            snap_ = std::move(staged.snap_);
            changed(true);
            staged.changed(true);
            return true;
        }
    };
}
