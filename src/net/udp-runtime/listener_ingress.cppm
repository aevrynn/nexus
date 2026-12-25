// Shared by native UDP generations on the command's serialized control thread.
export module ss_udp.listener_ingress;
import std;
import containers.flat_hash_map;
import utility;
import capy;
import corosio;
import crypto;
import relay;
import relay.principal_limits;
import relay.session_quota;
import shadowsocks.identity;
import shadowsocks.key;
import shadowsocks.udp_dispatch;
import platform.socket_fast_io;
import platform.udp_batch;

export namespace shadowsocks::detail {
    class UdpIdentitySecret {
        std::vector<std::uint8_t> key_;
    public:
        explicit UdpIdentitySecret(std::span<std::uint8_t const> key) : key_(key.begin(), key.end()) {}
        ~UdpIdentitySecret() { crypto::cleanse(key_); }
        UdpIdentitySecret(UdpIdentitySecret const&) = delete;
        auto operator=(UdpIdentitySecret const&) -> UdpIdentitySecret& = delete;
        [[nodiscard]] auto decode(std::span<std::uint8_t const> packet) const noexcept -> std::optional<UdpIdentity> {
            return open_udp_identity(key_, packet);
        }
    };

    struct UdpIdentityRoute {
        std::shared_ptr<UdpIdentitySecret const> secret;
        IdentityBlock hash;
        std::string user;
        relay::PrincipalBudget const* principal = nullptr;
        std::shared_ptr<relay::ShadowsocksDynamicUser> dynamic_user{};
        bool base_only = false;
    };

    class UdpListenerIngress {
        using Endpoint = corosio::endpoint;
        static constexpr std::size_t kEmpty = std::numeric_limits<std::size_t>::max();
        struct Key {
            std::vector<std::uint8_t> bytes;
            CipherMethod method = CipherMethod::aes;
            std::size_t hash = 0;
            std::shared_ptr<UdpServerSessions> sessions;
            ~Key() { crypto::cleanse(bytes); }
        };
        struct ReplayBucket {
            std::size_t index = kEmpty;
            std::size_t hash = 0;
        };
        struct Binding {
            Endpoint endpoint;
            std::uint64_t generation;
            std::uintptr_t handle;
            void* owner;
            std::size_t index;
            UdpIdentityRoute const* identity;
            bool (*receive)(void*, std::size_t, std::span<std::uint8_t const>, UdpPeer, bool, std::optional<UdpRequestIdentity>);
            void (*cancel)(void*, std::size_t) noexcept;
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
            UdpIdentitySecret const* secret = nullptr;
            std::size_t plain_index = kEmpty;
            containers::FlatHashMap<std::uint64_t, std::size_t> by_hash;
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
        std::vector<std::size_t> next_binding_;
        containers::FlatHashMap<EndpointKey, EndpointRouteIndex, EndpointKeyHash> route_index_;
        bool route_index_dirty_ = false;
        std::uint64_t generation_ = 0;
        capy::async_event generation_event_;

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
        [[nodiscard]] static auto siphash_identity(
            std::array<std::uint8_t, 16> const& hkey, IdentityBlock const& id) noexcept -> std::uint64_t {
            utility::SipHash24 h(hkey);
            h.mix_bytes(id);
            return h.finish();
        }
        auto rebuild_route_index() -> void {
            route_index_.clear();
            next_binding_.assign(bindings_.size(), kEmpty);
            for (std::size_t idx = bindings_.size(); idx-- > 0;) {
                auto const& b = bindings_[idx];
                if (b.identity && b.identity->base_only) continue;
                auto& ep_idx = route_index_[make_endpoint_key(b.endpoint)];
                if (!b.identity) {
                    RouteStage st{};
                    st.plain_index = idx;
                    ep_idx.stages.push_back(std::move(st));
                } else {
                    auto const* secret = b.identity->secret.get();
                    if (ep_idx.stages.empty() || ep_idx.stages.back().secret != secret) {
                        RouteStage st{};
                        st.secret = secret;
                        ep_idx.stages.push_back(std::move(st));
                    }
                    auto& st = ep_idx.stages.back();
                    auto const h = siphash_identity(replay_hash_key_, b.identity->hash);
                    if (auto it = st.by_hash.find(h); it == st.by_hash.end()) {
                        st.by_hash.emplace(h, idx);
                    } else {
                        auto cur = it->second;
                        while (next_binding_[cur] != kEmpty) cur = next_binding_[cur];
                        next_binding_[cur] = idx;
                    }
                }
            }
            route_index_dirty_ = false;
        }

        [[nodiscard]] static auto siphash_key(
            std::array<std::uint8_t, 16> const& hkey,
            std::span<std::uint8_t const> key, CipherMethod method) noexcept -> std::size_t {
            utility::SipHash24 h(hkey);
            h.mix(static_cast<std::uint64_t>(method));
            h.mix_bytes(key);
            return static_cast<std::size_t>(h.finish());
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

        auto sweep_dead(std::size_t budget) noexcept -> void {
            for (std::size_t i = 0; i < budget && !keys_.empty(); ++i) {
                sweep_cursor_ %= keys_.size();
                auto const& item = keys_[sweep_cursor_];
                if (item->sessions.use_count() == 1 && !item->sessions->has_history()) {
                    erase_key_at(sweep_cursor_);
                    if (keys_.empty()) sweep_cursor_ = 0;
                    else sweep_cursor_ %= keys_.size();
                } else {
                    sweep_cursor_ = (sweep_cursor_ + 1) % keys_.size();
                }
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
        explicit UdpListenerIngress(std::size_t max_replay_keys = 0) : max_replay_keys_(max_replay_keys) { init_replay_key(); }
        ~UdpListenerIngress() { crypto::cleanse(replay_hash_key_); }
        UdpListenerIngress(UdpListenerIngress const&) = delete;
        auto operator=(UdpListenerIngress const&) -> UdpListenerIngress& = delete;
        [[nodiscard]] auto generation() const noexcept -> std::uint64_t { return generation_; }
        [[nodiscard]] auto generation_event() noexcept -> capy::async_event& { return generation_event_; }

        struct Datagram { UdpPeer source; std::size_t size; };

        // Each executor wait only observes readiness. Taking the datagram on
        // the control thread after checking cancellation avoids an old
        // submitted receive consuming from the transferred queue.
        [[nodiscard]] static auto read(std::uintptr_t handle, std::span<std::uint8_t> buffer)
            -> std::expected<std::optional<Datagram>, std::error_code> {
            auto res = platform::try_recvfrom_nonblock(handle, std::as_writable_bytes(buffer));
            if (res.status == platform::FastIoStatus::would_block) return std::nullopt;
            if (res.status != platform::FastIoStatus::ok) return std::unexpected(res.error);
            if (res.truncated || (res.source.family != 4 && res.source.family != 6)) return std::nullopt;
            UdpPeer source{};
            source.family = res.source.family;
            source.address = res.source.address;
            source.port = res.source.port;
            return Datagram{source, res.bytes};
        }

        [[nodiscard]] static auto read_batch(int fd, std::span<platform::UdpRecvSlot> slots,
            std::span<std::optional<Datagram>> out) -> std::expected<std::size_t, std::error_code> {
            auto n = platform::recv_udp_batch(fd, slots);
            if (!n) return std::unexpected(n.error());
            for (std::size_t i = 0; i < *n; ++i) {
                out[i].reset();
                auto const& s = slots[i];
                if (s.truncated) continue;
                auto peer = platform::decode_sockaddr_peer(&s.peer, static_cast<std::size_t>(s.peer_len));
                if (!peer) continue;
                UdpPeer source{};
                source.family = peer->family;
                source.address = peer->address;
                source.port = peer->port;
                out[i] = Datagram{source, s.received};
            }
            return *n;
        }

        [[nodiscard]] auto replay(std::span<std::uint8_t const> key, std::size_t capacity, CipherMethod method = CipherMethod::aes)
            -> std::shared_ptr<UdpServerSessions> {
            sweep_dead(std::min<std::size_t>(keys_.size(), 16));
            auto h = siphash_key(replay_hash_key_, key, method);
            if (!key_buckets_.empty()) {
                auto mask = key_buckets_.size() - 1;
                for (auto pos = h & mask; key_buckets_[pos].index != kEmpty; pos = (pos + 1) & mask) {
                    auto idx = key_buckets_[pos].index;
                    auto const& item = keys_[idx];
                    if (item->hash == h && item->method == method && crypto::constant_time_equal(item->bytes, key)) {
                        if (item->sessions.use_count() == 1 && !item->sessions->has_history()) {
                            erase_key_at(idx);
                            break;
                        }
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
            auto state = std::make_unique<Key>();
            state->bytes.assign(key.begin(), key.end());
            state->method = method;
            state->hash = h;
            state->sessions = std::make_shared<UdpServerSessions>(capacity, method);
            auto sessions = state->sessions;
            keys_.push_back(std::move(state));
            insert_bucket(key_buckets_, keys_.size() - 1, h);
            return sessions;
        }

        struct Socket { std::uintptr_t handle = platform::kInvalidSocketHandle; bool receive = true; };
        [[nodiscard]] auto duplicate(Endpoint endpoint, std::uint64_t next, bool share)
            -> std::expected<Socket, std::error_code> {
            for (auto const& binding : bindings_ | std::views::reverse) {
                if (binding.generation > next || binding.endpoint != endpoint ||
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
            void (*cancel)(void*, std::size_t) noexcept) -> void {
            bindings_.push_back({endpoint, generation, handle, owner, index, identity, receive, cancel});
            route_index_dirty_ = true;
        }

        auto remove(void* owner) noexcept -> void {
            std::erase_if(bindings_, [owner](auto const& item) { return item.owner == owner; });
            route_index_dirty_ = true;
        }

        auto publish(std::uint64_t next) noexcept -> void {
            generation_ = next;
            generation_event_.set();
            for (auto const& active : bindings_) {
                if (active.generation != next) continue;
                for (auto const& previous : bindings_) {
                    if (previous.generation < next && previous.endpoint == active.endpoint)
                        previous.cancel(previous.owner, previous.index);
                }
            }
        }

        auto route(Endpoint endpoint, std::uint64_t receiving, std::span<std::uint8_t const> packet, UdpPeer source) -> void {
            // The newest receive task owns the kernel queue. Its policy
            // tries first; retired owners may only process known sessions.
            if (route_index_dirty_) rebuild_route_index();
            auto ep_it = route_index_.find(make_endpoint_key(endpoint));
            if (ep_it == route_index_.end()) return;
            UdpIdentitySecret const* last_secret = nullptr;
            std::optional<UdpIdentity> decoded;
            std::uint64_t decoded_hash = 0;
            for (auto const& stage : ep_it->second.stages) {
                if (!stage.secret) {
                    auto const& binding = bindings_[stage.plain_index];
                    if (binding.generation > receiving) continue;
                    if (binding.receive(binding.owner, binding.index, packet, source, binding.generation == generation_, std::nullopt))
                        return;
                    continue;
                }
                if (last_secret != stage.secret) {
                    last_secret = stage.secret;
                    decoded = last_secret->decode(packet);
                    if (decoded) decoded_hash = siphash_identity(replay_hash_key_, decoded->user_hash);
                }
                if (!decoded) continue;
                auto hit = stage.by_hash.find(decoded_hash);
                if (hit == stage.by_hash.end()) continue;
                auto const wire = packet.subspan(32);
                for (std::size_t idx = hit->second; idx != kEmpty; idx = next_binding_[idx]) {
                    auto const& binding = bindings_[idx];
                    if (binding.generation > receiving) continue;
                    auto const& route = *binding.identity;
                    if (route.dynamic_user && !route.dynamic_user->admits()) continue;
                    if (!crypto::constant_time_equal(decoded->user_hash, route.hash)) continue;
                    std::optional<UdpRequestIdentity> user = UdpRequestIdentity{decoded->header, route.user};
                    if (route.principal) {
                        user->principal = route.principal;
                        user->byte_budget = &route.principal->bytes();
                        user->acquire = [](void const* owner) -> std::shared_ptr<void> {
                            auto const& budget = *static_cast<relay::PrincipalBudget const*>(owner);
                            auto lease = budget.acquire(relay::PrincipalResource::connection);
                            if (!lease) return {};
                            return std::make_shared<relay::SessionQuota::Lease>(std::move(*lease));
                        };
                    }
                    if (binding.receive(binding.owner, binding.index, wire, source, binding.generation == generation_, user))
                        return;
                }
            }
        }
    };
}
