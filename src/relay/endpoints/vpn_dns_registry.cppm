// Thread-safe shared snapshot registry for live VPN-pushed DNS servers & search domains.
export module relay.endpoints.vpn_dns_registry;
import std;
import corosio;
import platform.socket_fast_io;

export namespace relay::endpoints {
    [[nodiscard]] inline auto to_socket_peer(corosio::endpoint const& ep) noexcept -> platform::SocketPeer {
        platform::SocketPeer peer{};
        peer.port = ep.port();
        if (ep.address().is_v4()) {
            peer.family = 4;
            auto const b = ep.address().to_v4().to_bytes();
            std::ranges::copy(b, peer.address.begin());
        } else {
            peer.family = 6;
            auto const b = ep.address().to_v6().to_bytes();
            std::ranges::copy(b, peer.address.begin());
        }
        return peer;
    }
    enum class VpnDnsKind : std::uint8_t { openvpn, openconnect, plugin };

    struct VpnDnsSnapshot {
        std::vector<std::string> servers;
        std::vector<std::string> search_domains;
        std::uint64_t generation = 0;
        bool is_default = false;
        std::uint64_t config_generation = 0;

        auto operator==(VpnDnsSnapshot const&) const -> bool = default;
    };

    inline constexpr std::uint64_t kSystemVpnDnsGeneration = std::numeric_limits<std::uint64_t>::max();

    inline auto trim_crlf(std::string& s) noexcept -> void {
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    }

    namespace vpn_dns_gen_detail {
        inline auto current() noexcept -> std::uint64_t& {
            thread_local std::uint64_t value = 0;
            return value;
        }
        inline auto current_executor() noexcept -> void const*& {
            thread_local void const* value = nullptr;
            return value;
        }
        inline auto change_hook() noexcept -> std::atomic<void(*)() noexcept>& {
            static std::atomic<void(*)() noexcept> fn{nullptr};
            return fn;
        }
        inline auto notify_change() noexcept -> void {
            if (auto* fn = change_hook().load(std::memory_order_acquire)) fn();
        }
        inline auto has_nonempty_search(std::span<std::string const> domains) noexcept -> bool {
            for (auto const& raw : domains) {
                std::string_view v = raw;
                while (v.ends_with('.')) v.remove_suffix(1);
                if (!v.empty()) return true;
            }
            return false;
        }
    }

    inline auto set_vpn_dns_change_hook(void(*fn)() noexcept) noexcept -> void {
        vpn_dns_gen_detail::change_hook().store(fn, std::memory_order_release);
    }

    [[nodiscard]] inline auto current_vpn_dns_config_generation() noexcept -> std::uint64_t {
        return vpn_dns_gen_detail::current();
    }

    class ScopedVpnDnsConfigGeneration {
        std::uint64_t prev_;
    public:
        explicit ScopedVpnDnsConfigGeneration(std::uint64_t generation) noexcept
            : prev_(vpn_dns_gen_detail::current()) {
            vpn_dns_gen_detail::current() = generation;
        }
        ~ScopedVpnDnsConfigGeneration() { vpn_dns_gen_detail::current() = prev_; }
        ScopedVpnDnsConfigGeneration(ScopedVpnDnsConfigGeneration const&) = delete;
        auto operator=(ScopedVpnDnsConfigGeneration const&) -> ScopedVpnDnsConfigGeneration& = delete;
    };

    class ScopedVpnDnsExecutor {
        void const* prev_;
    public:
        explicit ScopedVpnDnsExecutor(void const* executor_id) noexcept
            : prev_(vpn_dns_gen_detail::current_executor()) {
            vpn_dns_gen_detail::current_executor() = executor_id;
        }
        ~ScopedVpnDnsExecutor() { vpn_dns_gen_detail::current_executor() = prev_; }
        ScopedVpnDnsExecutor(ScopedVpnDnsExecutor const&) = delete;
        auto operator=(ScopedVpnDnsExecutor const&) -> ScopedVpnDnsExecutor& = delete;
    };

    class VpnDnsRegistry {
        struct Key {
            VpnDnsKind kind = VpnDnsKind::openvpn;
            std::string tag;
            std::uint64_t config_generation = 0;
            auto operator<=>(Key const&) const = default;
        };
        struct PublisherEntry {
            VpnDnsSnapshot snapshot;
            void const* executor_id = nullptr;
            std::thread::id publisher_thread{};
        };

        mutable std::mutex mutex_;
        std::map<Key, std::vector<PublisherEntry>> keyed_entries_;
        std::uint64_t next_gen_ = 1;
        std::atomic<std::uint64_t> revision_{1};

        auto push_snapshot(std::vector<PublisherEntry>& bucket, PublisherEntry entry) -> void {
            bucket.push_back(std::move(entry));
            revision_.fetch_add(1, std::memory_order_release);
        }

    public:
        static auto global() noexcept -> VpnDnsRegistry& {
            static VpnDnsRegistry instance;
            return instance;
        }

        [[nodiscard]] auto revision() const noexcept -> std::uint64_t {
            return revision_.load(std::memory_order_acquire);
        }

        auto publish_keyed(VpnDnsKind kind, std::string_view tag,
                           std::vector<std::string> servers,
                           std::vector<std::string> search_domains = {},
                           bool is_default = false,
                           std::uint64_t config_generation = 0,
                           void const* executor_id = nullptr) -> std::uint64_t {
            if (tag.empty()) return 0;
            bool const effective_default = is_default || !vpn_dns_gen_detail::has_nonempty_search(search_domains);
            void const* const eff_exec = executor_id ? executor_id : vpn_dns_gen_detail::current_executor();
            std::uint64_t gen = 0;
            {
                std::lock_guard lock(mutex_);
                gen = next_gen_++;
                Key key{kind, std::string(tag), config_generation};
                push_snapshot(keyed_entries_[std::move(key)], PublisherEntry{
                    .snapshot = VpnDnsSnapshot{
                        .servers = std::move(servers),
                        .search_domains = std::move(search_domains),
                        .generation = gen,
                        .is_default = effective_default,
                        .config_generation = config_generation,
                    },
                    .executor_id = eff_exec,
                    .publisher_thread = std::this_thread::get_id(),
                });
            }
            vpn_dns_gen_detail::notify_change();
            return gen;
        }

        auto clear_keyed(VpnDnsKind kind, std::string_view tag, std::uint64_t config_generation = 0) -> void {
            if (tag.empty()) return;
            bool changed = false;
            {
                std::lock_guard lock(mutex_);
                Key key{kind, std::string(tag), config_generation};
                if (keyed_entries_.erase(key) > 0) {
                    revision_.fetch_add(1, std::memory_order_release);
                    changed = true;
                }
            }
            if (changed) vpn_dns_gen_detail::notify_change();
        }

        auto clear_keyed_if_generation(VpnDnsKind kind, std::string_view tag,
                                       std::uint64_t generation, std::uint64_t config_generation = 0) -> bool {
            if (tag.empty() || generation == 0) return false;
            bool removed = false;
            {
                std::lock_guard lock(mutex_);
                Key key{kind, std::string(tag), config_generation};
                auto it = keyed_entries_.find(key);
                if (it == keyed_entries_.end()) return false;
                auto& bucket = it->second;
                auto pos = std::ranges::find_if(bucket, [&](PublisherEntry const& e) {
                    return e.snapshot.generation == generation;
                });
                if (pos == bucket.end()) return false;
                bucket.erase(pos);
                if (bucket.empty()) keyed_entries_.erase(it);
                revision_.fetch_add(1, std::memory_order_release);
                removed = true;
            }
            if (removed) vpn_dns_gen_detail::notify_change();
            return removed;
        }

        [[nodiscard]] auto snapshot_keyed(VpnDnsKind kind, std::string_view tag,
                                          std::uint64_t config_generation = 0,
                                          void const* executor_id = nullptr,
                                          bool allow_fallback = true) const -> std::optional<VpnDnsSnapshot> {
            if (tag.empty()) return std::nullopt;
            void const* const eff_exec = executor_id ? executor_id : vpn_dns_gen_detail::current_executor();
            auto const this_tid = std::this_thread::get_id();
            std::lock_guard lock(mutex_);
            auto lookup_bucket = [&](std::uint64_t cgen) -> std::optional<VpnDnsSnapshot> {
                Key key{kind, std::string(tag), cgen};
                auto it = keyed_entries_.find(key);
                if (it == keyed_entries_.end() || it->second.empty()) return std::nullopt;
                auto const& bucket = it->second;
                if (eff_exec != nullptr) {
                    for (auto rit = bucket.rbegin(); rit != bucket.rend(); ++rit) {
                        if (rit->executor_id == eff_exec) return rit->snapshot;
                    }
                }
                for (auto rit = bucket.rbegin(); rit != bucket.rend(); ++rit) {
                    if (rit->executor_id == nullptr && rit->publisher_thread == this_tid) return rit->snapshot;
                }
                if (!allow_fallback) return std::nullopt;
                return bucket.back().snapshot;
            };
            if (auto found = lookup_bucket(config_generation)) return found;
            if (config_generation != kSystemVpnDnsGeneration) return lookup_bucket(kSystemVpnDnsGeneration);
            return std::nullopt;
        }

        auto clear_config_generation(std::uint64_t config_generation) -> void {
            bool removed = false;
            {
                std::lock_guard lock(mutex_);
                for (auto it = keyed_entries_.begin(); it != keyed_entries_.end();) {
                    if (it->first.config_generation == config_generation) {
                        it = keyed_entries_.erase(it);
                        removed = true;
                    } else {
                        ++it;
                    }
                }
                if (removed) revision_.fetch_add(1, std::memory_order_release);
            }
            if (removed) vpn_dns_gen_detail::notify_change();
        }
    };

    inline auto publish_vpn_dns(VpnDnsKind kind, std::string_view tag,
                                std::vector<std::string> servers,
                                std::vector<std::string> search_domains = {},
                                bool is_default = false,
                                std::uint64_t config_generation = 0,
                                void const* executor_id = nullptr) -> std::uint64_t {
        return VpnDnsRegistry::global().publish_keyed(
            kind, tag, std::move(servers), std::move(search_domains), is_default, config_generation, executor_id);
    }

    inline auto clear_vpn_dns(VpnDnsKind kind, std::string_view tag, std::uint64_t config_generation = 0) -> void {
        VpnDnsRegistry::global().clear_keyed(kind, tag, config_generation);
    }

    inline auto clear_vpn_dns_if_generation(VpnDnsKind kind, std::string_view tag,
                                            std::uint64_t generation, std::uint64_t config_generation = 0) -> bool {
        return VpnDnsRegistry::global().clear_keyed_if_generation(kind, tag, generation, config_generation);
    }

    [[nodiscard]] inline auto lookup_vpn_dns(VpnDnsKind kind, std::string_view tag,
                                             std::uint64_t config_generation = 0,
                                             void const* executor_id = nullptr,
                                             bool allow_fallback = true) -> std::optional<VpnDnsSnapshot> {
        return VpnDnsRegistry::global().snapshot_keyed(kind, tag, config_generation, executor_id, allow_fallback);
    }

    inline auto clear_vpn_dns_config_generation(std::uint64_t config_generation) -> void {
        VpnDnsRegistry::global().clear_config_generation(config_generation);
    }

    [[nodiscard]] inline auto vpn_dns_registry_revision() noexcept -> std::uint64_t {
        return VpnDnsRegistry::global().revision();
    }
}
