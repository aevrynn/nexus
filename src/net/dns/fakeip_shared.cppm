export module dns.fakeip_shared;
import std;
import functional;
import dns.fakeip;
import dns.fakeip_response;
import dns.fakeip_target;
export import dns.fakeip_registry;
export namespace dns {
    // Sealing publishes immutable range bounds. The mutex still serializes
    // registration, pool lifetimes, mapping changes and lease operations.
    // Handles retain the state; each individual handle still has one owner.
    class FakeIpShared {
        struct State {
            // Destroyed after the registry, including while handles retain State.
            std::shared_ptr<void> lifetime;
            functional::copyable_function<void()> on_flush;
            std::mutex mutex;
            FakeIpRegistry registry;
            std::optional<FakeIpIpv6Range> const ipv6;
            std::size_t ranges=0;
            std::atomic<bool> sealed{false};
            explicit State(std::size_t limit,std::shared_ptr<void> owner,std::optional<FakeIpIpv6Range> prefix)
                : lifetime(std::move(owner)),registry(limit),ipv6(prefix) {}
        };
        std::shared_ptr<State> state_;
        [[nodiscard]] auto lookup_ptr_locked(std::span<std::uint8_t const> address,std::uint64_t view,
            std::chrono::steady_clock::time_point now) const
            -> std::expected<FakeIpPtrLookup,FakeIpRegistryError> {
            if (!sealed()) return std::unexpected(FakeIpRegistryError::unsealed);
            if (address.size()!=4 && address.size()!=16) return std::unexpected(FakeIpRegistryError::invalid);
            if (address.size()==16 && state_->ipv6 && state_->ipv6->contains(address.first<16>())) {
                if (!std::ranges::equal(address.first(12),state_->ipv6->network))
                    return FakeIpPtrLookup{FakeIpPtrStatus::unmapped};
                auto key=fakeip_ipv4_key(address.last(4));
                if (!key) return FakeIpPtrLookup{FakeIpPtrStatus::unmapped};
                auto result=state_->registry.lookup_ptr(*key,view,now);
                if (!result) return std::unexpected(result.error());
                if (result->status==FakeIpPtrStatus::not_fakeip)
                    return FakeIpPtrLookup{FakeIpPtrStatus::unmapped};
                return *result;
            }
            auto key=fakeip_ipv4_key(address);
            if (!key) return FakeIpPtrLookup{FakeIpPtrStatus::not_fakeip};
            return state_->registry.lookup_ptr(*key,view,now);
        }
    public:
        class Response {
            std::shared_ptr<State> state_;
            std::unique_ptr<FakeIpResponse> response_;
            Response(std::shared_ptr<State> state,std::unique_ptr<FakeIpResponse> response)
                : state_(std::move(state)),response_(std::move(response)) {}
            friend class FakeIpShared;
        public:
            // Do not access the same handle concurrently. The bytes must stay
            // alive and unmodified until transport has completed.
            [[nodiscard]] auto wire() const noexcept -> std::span<std::uint8_t const> { return response_->wire(); }
            [[nodiscard]] auto finish(bool possibly_sent,std::chrono::steady_clock::time_point now)
                -> std::expected<void,FakeIpError> {
                std::lock_guard guard(state_->mutex);
                return response_->finish(possibly_sent,now);
            }
            [[nodiscard]] auto finish(bool possibly_sent) -> std::expected<void,FakeIpError> {
                std::lock_guard guard(state_->mutex);
                return response_->finish(possibly_sent,std::chrono::steady_clock::now());
            }
        };
        class Target {
            std::shared_ptr<State> state_;
            std::unique_ptr<FakeIpTarget> target_;
            Target(std::shared_ptr<State> state,std::unique_ptr<FakeIpTarget> target)
                : state_(std::move(state)),target_(std::move(target)) {}
            friend class FakeIpShared;
        public:
            [[nodiscard]] auto mapping() const noexcept -> FakeIpMapping const& { return target_->mapping(); }
            [[nodiscard]] auto release(std::chrono::steady_clock::time_point now)
                -> std::expected<void,FakeIpTargetError> {
                std::lock_guard guard(state_->mutex);
                return target_->release(now);
            }
            [[nodiscard]] auto release() -> std::expected<void,FakeIpTargetError> {
                std::lock_guard guard(state_->mutex);
                return target_->release(std::chrono::steady_clock::now());
            }
        };
        explicit FakeIpShared(std::size_t limit,std::shared_ptr<void> lifetime={},std::optional<FakeIpIpv6Range> ipv6={})
            : state_(std::make_shared<State>(limit,std::move(lifetime),ipv6)) {}
        FakeIpShared(FakeIpShared const&)=delete;
        auto operator=(FakeIpShared const&) -> FakeIpShared& = delete;
        // Reserve an entire historical or otherwise unusable range without
        // allocating a pool. It remains blocked for this state's lifetime.
        [[nodiscard]] auto reserve(std::uint32_t first,std::uint32_t last)
            -> std::expected<void,FakeIpRegistryError> {
            std::lock_guard guard(state_->mutex);
            if (sealed()) return std::unexpected(FakeIpRegistryError::sealed);
            auto result=state_->registry.add(first,last,nullptr);
            if (result) ++state_->ranges;
            return result;
        }
        [[nodiscard]] auto add_pool(std::uint32_t first,std::uint32_t last,std::unique_ptr<FakeIpPool> pool)
            -> std::expected<void,FakeIpRegistryError> {
            std::lock_guard guard(state_->mutex);
            if (sealed()) return std::unexpected(FakeIpRegistryError::sealed);
            auto result=state_->registry.add(first,last,std::move(pool));
            if (result) ++state_->ranges;
            return result;
        }
        [[nodiscard]] auto add(std::uint32_t first,std::uint32_t last,std::uint32_t alloc_first,
            std::uint32_t alloc_last,std::chrono::seconds ttl,std::chrono::seconds grace)
            -> std::expected<void,FakeIpRegistryError> {
            auto pool=FakeIpPool::create(alloc_first,alloc_last,ttl,grace);
            if (!pool) return std::unexpected(FakeIpRegistryError::invalid);
            return add_pool(first,last,std::move(*pool));
        }
        [[nodiscard]] auto add_quarantined(std::uint32_t first,std::uint32_t last,
            std::uint32_t alloc_first,std::uint32_t alloc_last,std::chrono::seconds ttl,std::chrono::seconds grace,
            std::chrono::steady_clock::time_point start,std::chrono::steady_clock::duration interval)
            -> std::expected<void,FakeIpRegistryError> {
            std::lock_guard guard(state_->mutex);
            if (sealed()) return std::unexpected(FakeIpRegistryError::sealed);
            auto result=state_->registry.add_quarantined(first,last,alloc_first,alloc_last,ttl,grace,start,interval);
            if (result) ++state_->ranges;
            return result;
        }
        [[nodiscard]] auto add_quarantined(std::uint32_t first,std::uint32_t last,
            std::uint32_t alloc_first,std::uint32_t alloc_last,std::chrono::seconds ttl,std::chrono::seconds grace,
            std::chrono::steady_clock::duration interval) -> std::expected<void,FakeIpRegistryError> {
            std::lock_guard guard(state_->mutex);
            if (sealed()) return std::unexpected(FakeIpRegistryError::sealed);
            auto result=state_->registry.add_quarantined(first,last,alloc_first,alloc_last,ttl,grace,
                                                         std::chrono::steady_clock::now(),interval);
            if (result) ++state_->ranges;
            return result;
        }
        // Irreversible for this state. Register all protected ranges first.
        [[nodiscard]] auto seal() -> std::expected<void,FakeIpRegistryError> {
            std::lock_guard guard(state_->mutex);
            if (!state_->ranges) return std::unexpected(FakeIpRegistryError::invalid);
            state_->sealed.store(true,std::memory_order_release);
            return {};
        }
        [[nodiscard]] auto sealed() const noexcept -> bool {
            return state_->sealed.load(std::memory_order_acquire);
        }
        auto set_flush_hook(functional::copyable_function<void()> flush_fn) -> void {
            std::lock_guard guard(state_->mutex);
            state_->on_flush = std::move(flush_fn);
        }
        auto flush_store() noexcept -> void {
            functional::copyable_function<void()> fn;
            { std::lock_guard guard(state_->mutex); fn = state_->on_flush; }
            if (fn) try { fn(); } catch (...) {}
        }
        [[nodiscard]] auto retire(std::uint32_t first) -> std::expected<void,FakeIpRegistryError> {
            std::lock_guard guard(state_->mutex); return state_->registry.retire(first);
        }
        auto flush_unpinned() noexcept -> std::size_t {
            std::lock_guard guard(state_->mutex);
            return state_->registry.flush_unpinned();
        }
        [[nodiscard]] auto contains(std::uint32_t address) const -> std::expected<bool,FakeIpRegistryError> {
            if (!sealed()) return std::unexpected(FakeIpRegistryError::unsealed);
            return state_->registry.contains(address);
        }
        [[nodiscard]] auto contains(std::span<std::uint8_t const> address) const -> std::expected<bool,FakeIpRegistryError> {
            if (!sealed()) return std::unexpected(FakeIpRegistryError::unsealed);
            if (address.size()!=4 && address.size()!=16) return std::unexpected(FakeIpRegistryError::invalid);
            if (address.size()==16 && state_->ipv6 && state_->ipv6->contains(address.first<16>())) return true;
            auto key=fakeip_ipv4_key(address);
            return key && state_->registry.contains(*key);
        }
        [[nodiscard]] auto respond(std::uint32_t first,std::span<std::uint8_t const> query,std::uint64_t view,
            std::chrono::steady_clock::time_point now)
            -> std::expected<std::unique_ptr<Response>,std::variant<FakeIpRegistryError,FakeIpDnsError>> {
            std::lock_guard guard(state_->mutex);
            if (!sealed()) return std::unexpected(std::variant<FakeIpRegistryError,FakeIpDnsError>{FakeIpRegistryError::unsealed});
            auto response=state_->registry.respond(first,query,view,now);
            if (!response) return std::unexpected(response.error());
            return std::unique_ptr<Response>(new Response(state_,std::move(*response)));
        }
        // Clock sampling under the lock avoids reversing samples between workers.
        [[nodiscard]] auto respond(std::uint32_t first,std::span<std::uint8_t const> query,std::uint64_t view,bool ipv6=false)
            -> std::expected<std::unique_ptr<Response>,std::variant<FakeIpRegistryError,FakeIpDnsError>> {
            std::lock_guard guard(state_->mutex);
            if (!sealed()) return std::unexpected(std::variant<FakeIpRegistryError,FakeIpDnsError>{FakeIpRegistryError::unsealed});
            if (ipv6 && !state_->ipv6) return std::unexpected(std::variant<FakeIpRegistryError,FakeIpDnsError>{FakeIpDnsError::unsupported});
            auto response=state_->registry.respond(first,query,view,std::chrono::steady_clock::now(),ipv6 ? state_->ipv6 : std::nullopt);
            if (!response) return std::unexpected(response.error());
            return std::unique_ptr<Response>(new Response(state_,std::move(*response)));
        }
    private:
        [[nodiscard]] auto acquire_key(std::uint32_t address,std::uint64_t view,bool alias,
            std::optional<std::chrono::steady_clock::time_point> now={})
            -> std::expected<std::unique_ptr<Target>,FakeIpRegistryError> {
            if (!state_->registry.contains(address)) {
                if (alias) return std::unexpected(FakeIpRegistryError::unknown);
                return std::unique_ptr<Target>{};
            }
            std::lock_guard guard(state_->mutex);
            auto target=state_->registry.acquire(address,view,now ? *now : std::chrono::steady_clock::now());
            if (!target) return std::unexpected(target.error());
            if (!*target) return std::unexpected(FakeIpRegistryError::unknown);
            return std::unique_ptr<Target>(new Target(state_,std::move(*target)));
        }
    public:
        [[nodiscard]] auto acquire(std::uint32_t address,std::uint64_t view,std::chrono::steady_clock::time_point now)
            -> std::expected<std::unique_ptr<Target>,FakeIpRegistryError> {
            if (!sealed()) return std::unexpected(FakeIpRegistryError::unsealed);
            return acquire_key(address,view,false,now);
        }
        [[nodiscard]] auto acquire(std::span<std::uint8_t const> address,std::uint64_t view)
            -> std::expected<std::unique_ptr<Target>,FakeIpRegistryError> {
            if (!sealed()) return std::unexpected(FakeIpRegistryError::unsealed);
            if (address.size()!=4 && address.size()!=16) return std::unexpected(FakeIpRegistryError::invalid);
            auto key=fakeip_ipv4_key(address);
            bool alias=address.size()==16 && state_->ipv6 && state_->ipv6->contains(address.first<16>());
            if (alias) {
                if (!std::ranges::equal(address.first(12),state_->ipv6->network))
                    return std::unexpected(FakeIpRegistryError::unknown);
                key=fakeip_ipv4_key(address.last(4));
            }
            if (!key) return std::unique_ptr<Target>{};
            return acquire_key(*key,view,alias);
        }
        [[nodiscard]] auto acquire(std::uint32_t address,std::uint64_t view)
            -> std::expected<std::unique_ptr<Target>,FakeIpRegistryError> {
            if (!sealed()) return std::unexpected(FakeIpRegistryError::unsealed);
            return acquire_key(address,view,false);
        }
        [[nodiscard]] auto lookup_ptr(std::span<std::uint8_t const> address,std::uint64_t view,
            std::chrono::steady_clock::time_point now) const
            -> std::expected<FakeIpPtrLookup,FakeIpRegistryError> {
            std::lock_guard guard(state_->mutex);
            return lookup_ptr_locked(address,view,now);
        }
        [[nodiscard]] auto lookup_ptr(std::span<std::uint8_t const> address,std::uint64_t view) const
            -> std::expected<FakeIpPtrLookup,FakeIpRegistryError> {
            std::lock_guard guard(state_->mutex);
            return lookup_ptr_locked(address,view,std::chrono::steady_clock::now());
        }
    };
}
