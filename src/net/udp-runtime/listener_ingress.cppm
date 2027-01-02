// Shared by native UDP generations on the owning worker executor.
module;
#include "../../../include/nexus/protocol_listener.h"
export module net.udp_runtime.listener_ingress;
import std;
import containers.flat_hash_map;
import utility;
import capy;
import corosio;
import crypto;
import relay;
import relay.plugin;
import relay.keyed_listener;
import relay.principal_limits;
import relay.session_quota;
import net.udp_flow_dispatch;
import platform.socket_fast_io;
import platform.wall_clock;

export namespace net::udp_flow::detail {
    struct UdpIdentityRoute {
        relay::plugin::Handle directory;
        std::uint64_t token = 0;
        std::string user;
        relay::PrincipalBudget const* principal = nullptr;
        std::shared_ptr<relay::ListenerAccount> dynamic_user{};
        bool base_only = false;
    };

    class UdpListenerIngress {
        using Endpoint = corosio::endpoint;
        static constexpr std::size_t kEmpty = std::numeric_limits<std::size_t>::max();
        struct Key {
            std::vector<std::uint8_t> bytes;
            nx_protocol_v4 const* api = nullptr;
            std::size_t hash = 0;
            std::shared_ptr<UdpServerSessions> sessions;
            bool quiescent = false;
            ~Key() { crypto::cleanse(bytes); }
        };
        struct ReplayBucket {
            std::size_t index = kEmpty;
            std::size_t hash = 0;
        };
    public:
        // Storage belongs to the socket and stays at a fixed address until
        // removal. Reply-only duplicates do not need a cancellation state.
        struct Registration {
            std::stop_source receiver{std::nostopstate};
            std::size_t binding = kEmpty;
        };
    private:
        struct Binding {
            Endpoint endpoint;
            std::uint64_t generation;
            std::uintptr_t handle;
            void* owner;
            std::size_t index;
            UdpIdentityRoute const* identity;
            bool (*receive)(void*, std::size_t, std::span<std::uint8_t const>, UdpPeer, bool, std::optional<UdpRequestIdentity>);
            Registration* registration;
        };
        struct EndpointKey {
            std::uint8_t family = 0;
            std::array<std::uint8_t, 16> addr{};
            std::uint32_t scope = 0;
            std::uint16_t port = 0;
            std::uint64_t hash = 0;
            auto operator==(EndpointKey const& k) const noexcept -> bool {
                return family == k.family && addr == k.addr && scope == k.scope && port == k.port;
            }
        };
        struct EndpointKeyHash {
            auto operator()(EndpointKey const& k) const noexcept -> std::size_t {
                return static_cast<std::size_t>(k.hash);
            }
        };
        struct RouteStage {
            relay::plugin::Profile const* directory = nullptr;
            std::uint64_t generation = 0;
            std::size_t plain_index = kEmpty;
            containers::FlatHashMap<std::uint64_t, std::size_t> by_token;
        };
        struct EndpointRouteIndex {
            std::vector<RouteStage> stages;
        };
        std::vector<std::unique_ptr<Key>> keys_;
        std::vector<ReplayBucket> key_buckets_;
        std::array<std::uint8_t, 16> replay_hash_key_{};
        std::size_t sweep_cursor_ = 0;
        std::size_t max_replay_keys_ = 0;
        std::vector<Binding> bindings_;
        // One receiver per endpoint and generation, regardless of how many
        // user credentials share the kernel queue.
        containers::FlatHashMap<EndpointKey, std::vector<Registration*>, EndpointKeyHash> receivers_;
        containers::FlatHashMap<EndpointKey, EndpointRouteIndex, EndpointKeyHash> route_index_;
        bool route_index_dirty_ = false;
        std::uint64_t generation_ = 0;
        std::shared_ptr<platform::WallClock> clock_;
        capy::async_event generation_event_;

        auto rebuild_route_index() -> void {
            route_index_.clear();
            for (std::size_t index = bindings_.size(); index-- > 0;) {
                auto const& binding = bindings_[index];
                if (binding.identity && binding.identity->base_only) continue;
                auto& stages = route_index_[make_endpoint_key(binding.endpoint)].stages;
                if (!binding.identity) {
                    auto& stage = stages.emplace_back();
                    stage.generation = binding.generation;
                    stage.plain_index = index;
                    continue;
                }
                auto* directory = binding.identity->directory.get();
                auto it = std::ranges::find(stages, directory, &RouteStage::directory);
                auto& stage = it == stages.end() ? stages.emplace_back() : *it;
                stage.directory = directory;
                stage.generation = binding.generation;
                stage.by_token.try_emplace(binding.identity->token, index);
            }
            // An old listener may still receive a directory update after a
            // candidate was staged. The published generation always tries first.
            for (auto& [key, index] : route_index_)
                std::ranges::stable_sort(index.stages, std::greater<>{}, &RouteStage::generation);
            route_index_dirty_ = false;
        }

        [[nodiscard]] auto siphash_key(std::span<std::uint8_t const> key,
            relay::plugin::ListenerBinding const& binding) const noexcept -> std::size_t {
            utility::SipHash24 hash(replay_hash_key_);
            hash.mix(reinterpret_cast<std::uintptr_t>(binding.api));
            hash.mix_bytes(binding.method);
            hash.mix_bytes(key);
            return static_cast<std::size_t>(hash.finish());
        }

        static auto insert_bucket(std::vector<ReplayBucket>& buckets, std::size_t idx, std::size_t hash) noexcept -> void {
            auto mask = buckets.size() - 1;
            auto pos = hash & mask;
            while (buckets[pos].index != kEmpty) pos = (pos + 1) & mask;
            buckets[pos] = {idx, hash};
        }

        auto erase_key_at(std::size_t idx) noexcept -> void {
            auto mask = key_buckets_.size() - 1;
            auto pos = keys_[idx]->hash & mask;
            while (key_buckets_[pos].index != idx) pos = (pos + 1) & mask;
            std::size_t hole = pos;
            for (std::size_t cur = (hole + 1) & mask; key_buckets_[cur].index != kEmpty; cur = (cur + 1) & mask) {
                std::size_t ideal = key_buckets_[cur].hash & mask;
                if (((cur - ideal) & mask) >= ((cur - hole) & mask)) {
                    key_buckets_[hole] = key_buckets_[cur];
                    hole = cur;
                }
            }
            key_buckets_[hole] = {};
            std::size_t last = keys_.size() - 1;
            if (idx != last) {
                auto lpos = keys_[last]->hash & mask;
                while (key_buckets_[lpos].index != last) lpos = (lpos + 1) & mask;
                key_buckets_[lpos].index = idx;
                keys_[idx] = std::move(keys_[last]);
            }
            keys_.pop_back();
        }

        struct Sample {
            std::chrono::steady_clock::time_point now;
            std::uint64_t wall;
        };
        auto sweep_dead(std::size_t budget, Sample const* sample = nullptr) noexcept -> void {
            for (std::size_t i = 0; i < budget && !keys_.empty(); ++i) {
                sweep_cursor_ %= keys_.size();
                auto const& item = keys_[sweep_cursor_];
                if (item->sessions.use_count() == 1) {
                    if (!item->sessions->has_history()) {
                        erase_key_at(sweep_cursor_);
                        if (keys_.empty()) sweep_cursor_ = 0;
                        continue;
                    }
                    // Once every dispatcher has drained, only the ingress can
                    // advance expiry. The module retains clock and ID history.
                    if (sample && !item->quiescent) {
                        try {
                            auto result = item->sessions->expire(sample->now, sample->wall);
                            if (result && !item->sessions->size()) item->quiescent = true;
                        } catch (std::bad_alloc const&) {
                            // Retry this sweep on the next maintenance pass.
                            return;
                        }
                    }
                }
                sweep_cursor_ = (sweep_cursor_ + 1) % keys_.size();
            }
        }
        auto init_replay_key() noexcept -> void {
            if (!crypto::random_bytes(replay_hash_key_)) {
                auto mix64 = [](std::uint64_t x) noexcept {
                    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
                    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
                    return x ^ (x >> 31);
                };
                auto t = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
                std::uint64_t k[2]{mix64(t ^ reinterpret_cast<std::uintptr_t>(this)), mix64(t ^ 0x9e3779b97f4a7c15ull)};
                std::memcpy(replay_hash_key_.data(), k, 16);
            }
        }
    public:
        explicit UdpListenerIngress(std::size_t max_replay_keys = 0, std::shared_ptr<platform::WallClock> clock = {})
            : max_replay_keys_(max_replay_keys), clock_(std::move(clock)) { init_replay_key(); }
        ~UdpListenerIngress() { crypto::cleanse(replay_hash_key_); }
        UdpListenerIngress(UdpListenerIngress const&) = delete;
        auto operator=(UdpListenerIngress const&) -> UdpListenerIngress& = delete;
        [[nodiscard]] auto generation() const noexcept -> std::uint64_t { return generation_; }
        [[nodiscard]] auto generation_event() noexcept -> capy::async_event& { return generation_event_; }
        [[nodiscard]] auto wall_seconds(std::chrono::steady_clock::time_point now) const noexcept -> std::int64_t {
            return platform::WallClock::seconds(clock_.get(), now);
        }
        auto collect_retired(std::uint64_t generation) noexcept -> void {
            if (generation != generation_ || keys_.empty()) return;
            auto now = std::chrono::steady_clock::now();
            auto wall = wall_seconds(now);
            if (wall < 0) return;
            Sample sample{now, static_cast<std::uint64_t>(wall)};
            sweep_dead(std::min<std::size_t>(keys_.size(), 256), &sample);
        }

        // A receive task caches only its immutable socket address. Bindings
        // and policies are looked up again after every generation change.
        [[nodiscard]] static auto make_endpoint_key(Endpoint const& ep) noexcept -> EndpointKey {
            EndpointKey k{};
            k.port = ep.port();
            if (ep.address().is_v4()) {
                k.family = 4;
                auto b = ep.address().to_v4().to_bytes();
                std::ranges::copy(b, k.addr.begin());
            } else if (ep.address().is_v6()) {
                k.family = 6;
                auto const v6 = ep.address().to_v6();
                auto b = v6.to_bytes();
                std::ranges::copy(b, k.addr.begin());
                k.scope = v6.scope_id();
            }
            std::uint64_t h = 14695981039346656037ull ^ k.family ^
                (static_cast<std::uint64_t>(k.port) << 8) ^ (static_cast<std::uint64_t>(k.scope) << 24);
            auto const address_bytes = k.family == 4 ? std::size_t{4} : k.family == 6 ? std::size_t{16} : std::size_t{0};
            for (std::size_t i = 0; i < address_bytes; ++i) { h ^= k.addr[i]; h *= 1099511628211ull; }
            k.hash = h ^ (h >> 33);
            return k;
        }

        // A single serialized association owner per credential and module,
        // shared across policy changes and staged listener replacements.
        [[nodiscard]] auto replay(relay::plugin::ListenerBinding const& binding,
            std::span<std::uint8_t const> key, relay::plugin::Profile const* prepared = nullptr)
            -> std::shared_ptr<UdpServerSessions> {
            sweep_dead(std::min<std::size_t>(keys_.size(), 16));
            auto hash = siphash_key(key, binding);
            if (!key_buckets_.empty()) {
                auto mask = key_buckets_.size() - 1;
                for (auto pos = hash & mask; key_buckets_[pos].index != kEmpty; pos = (pos + 1) & mask) {
                    auto const& item = keys_[key_buckets_[pos].index];
                    if (item->hash == hash && item->api == binding.api && item->sessions->method() == binding.method &&
                        crypto::constant_time_equal(item->bytes, key)) {
                        item->quiescent = false;
                        return item->sessions;
                    }
                }
            }
            if (max_replay_keys_ > 0 && keys_.size() >= max_replay_keys_) {
                sweep_dead(keys_.size());
                if (keys_.size() >= max_replay_keys_) return {};
            }
            if (key_buckets_.empty() || (keys_.size() + 1) * 4 >= key_buckets_.size() * 3) {
                std::size_t next_cap = key_buckets_.empty() ? 16 : key_buckets_.size() * 2;
                std::vector<ReplayBucket> next_buckets(next_cap);
                for (std::size_t i = 0; i < keys_.size(); ++i) insert_bucket(next_buckets, i, keys_[i]->hash);
                key_buckets_.swap(next_buckets);
            }
            relay::plugin::Handle owner;
            if (!prepared) {
                auto handle = binding.prepare(key, {}, true);
                if (!handle) return {};
                owner = std::move(*handle);
                prepared = owner.get();
            }
            auto sessions = UdpServerSessions::create(binding.listener->packets, prepared->configuration, 0, binding.method);
            if (!sessions) return {};
            auto state = std::make_unique<Key>();
            state->bytes.assign(key.begin(), key.end());
            state->api = binding.api;
            state->hash = hash;
            state->sessions = sessions;
            keys_.push_back(std::move(state));
            insert_bucket(key_buckets_, keys_.size() - 1, hash);
            return sessions;
        }

        struct Socket { std::uintptr_t handle = platform::kInvalidSocketHandle; bool receive = true; };
        [[nodiscard]] auto duplicate(Endpoint endpoint, std::uint64_t next, bool share)
            -> std::expected<Socket, std::error_code> {
            auto it = receivers_.find(make_endpoint_key(endpoint));
            if (it == receivers_.end()) return Socket{};
            for (auto const* slot : it->second | std::views::reverse) {
                auto const& binding = bindings_[slot->binding];
                if (binding.generation > next ||
                    (binding.generation == next && (!share || !binding.identity))) continue;
                auto dup = platform::duplicate_socket_handle(binding.handle);
                if (!dup) return std::unexpected(dup.error());
                return Socket{*dup, binding.generation < next};
            }
            return Socket{};
        }

        auto add(Endpoint endpoint, std::uint64_t generation, std::uintptr_t handle, void* owner, std::size_t index,
            UdpIdentityRoute const* identity,
            bool (*receive)(void*, std::size_t, std::span<std::uint8_t const>, UdpPeer, bool, std::optional<UdpRequestIdentity>),
            Registration& slot) -> void {
            bindings_.push_back({endpoint, generation, handle, owner, index, identity, receive, &slot});
            slot.binding = bindings_.size() - 1;
            route_index_dirty_ = true;
            if (slot.receiver.stop_possible()) receivers_[make_endpoint_key(endpoint)].push_back(&slot);
        }

        auto remove(std::span<Registration> sockets) noexcept -> void {
            for (auto& slot : sockets) {
                if (slot.binding == kEmpty) continue;
                auto& binding = bindings_[slot.binding];
                if (slot.receiver.stop_possible()) {
                    auto it = receivers_.find(make_endpoint_key(binding.endpoint));
                    if (it != receivers_.end()) {
                        std::erase(it->second, &slot);
                        if (it->second.empty()) receivers_.erase(it);
                    }
                }
                if (slot.binding != bindings_.size() - 1) {
                    binding = std::move(bindings_.back());
                    binding.registration->binding = slot.binding;
                }
                bindings_.pop_back();
                slot.binding = kEmpty;
                route_index_dirty_ = true;
            }
        }

        auto publish(std::uint64_t next) noexcept -> void {
            generation_ = next;
            generation_event_.set();
            for (auto const& [endpoint, slots] : receivers_) {
                if (!std::ranges::any_of(slots, [&](auto* slot) {
                        return bindings_[slot->binding].generation == next;
                    })) continue;
                for (auto* slot : slots)
                    if (bindings_[slot->binding].generation < next) slot->receiver.request_stop();
            }
        }

        auto route(EndpointKey const& endpoint, std::uint64_t receiving, std::span<std::uint8_t const> packet, UdpPeer source) -> void {
            // The newest receive task owns the kernel queue. Its policy
            // tries first; retired owners may only process known sessions.
            if (route_index_dirty_) rebuild_route_index();
            auto ep_it = route_index_.find(endpoint);
            if (ep_it == route_index_.end()) return;
            for (auto const& stage : ep_it->second.stages) {
                if (stage.generation > receiving) continue;
                if (!stage.directory) {
                    auto const& binding = bindings_[stage.plain_index];
                    if (binding.receive(binding.owner, binding.index, packet, source,
                        binding.generation == generation_, std::nullopt)) return;
                    continue;
                }
                auto const& directory = *stage.directory;
                nx_packet_route route{};
                auto status = directory.listener->packets->select(directory.configuration,
                    {packet.data(), packet.size()}, &route);
                if (status == NX_PACKET_RETRY) continue;
                if (status != NX_READY) return;
                auto hit = stage.by_token.find(route.token);
                if (hit == stage.by_token.end()) continue;
                auto const& binding = bindings_[hit->second];
                auto const& account = *binding.identity;
                if (account.dynamic_user && !account.dynamic_user->admits()) continue;
                UdpRequestIdentity identity{route, account.user};
                if (auto* principal = account.principal) {
                    identity.principal = principal;
                    identity.byte_budget = &principal->bytes();
                    identity.account = principal->id();
                    identity.acquire = [](void const* owner) noexcept -> std::shared_ptr<void> {
                        auto const& budget = *static_cast<relay::PrincipalBudget const*>(owner);
                        auto lease = budget.acquire(relay::PrincipalResource::connection);
                        if (!lease) return {};
                        try { return std::make_shared<relay::SessionQuota::Lease>(std::move(*lease)); }
                        catch (...) { return {}; }
                    };
                }
                // Selection is only a hint. Preserve the complete datagram for
                // authentication and for a possible retry by another generation.
                if (binding.receive(binding.owner, binding.index, packet, source,
                    binding.generation == generation_, identity)) return;
            }
        }
    };
}
