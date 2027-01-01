// Shared DNS provider. Test-only access remains gated by proxy features.
export module relay.dns_backend;
export import dns.cache;
export import dns.shared_cache;
export import dns.shared_coordinator;

import std;
import dns.response_cache;

export namespace relay {
    // One configuration generation is shared by its listeners and executors.
    // All borrowers must stop and release their readers before it is destroyed.
    class SharedDnsGeneration {
        std::unique_ptr<dns_shared::GroupSnapshot> cache_;
        dns_shared::Coordinator coordinator_;
#ifdef NEXUS_DNS_RESPONSE
        std::unique_ptr<dns::ResponseCache> response_cache_;
#endif
        dns_shared::ViewRegistry registry_;
        dns_shared::LocalViewRegistry local_registry_;
        std::size_t cache_capacity_=0;
        std::optional<std::size_t> cache_max_bytes_{};
    public:
        SharedDnsGeneration(std::size_t groups,std::size_t readers,std::uint32_t optimistic_seconds=0,
                            std::size_t cache_capacity=0,std::optional<std::size_t> cache_max_bytes=std::nullopt)
            : coordinator_(256,4096),registry_(0,1024*1024,4096),cache_capacity_(cache_capacity),cache_max_bytes_(cache_max_bytes) {
            std::vector<std::size_t> capacities(groups,1);
            auto memberships=cache_capacity ? std::clamp<std::size_t>(cache_capacity,groups,dns_shared::GroupSnapshot::entries_max)
                : std::min<std::size_t>(std::max<std::size_t>(groups*1024,16384),dns_shared::GroupSnapshot::entries_max);
            auto fixed_est=(readers+2)*(64+64+groups*sizeof(void*));
            auto scaled=memberships > (std::numeric_limits<std::size_t>::max()/1024u)
                ? std::numeric_limits<std::size_t>::max() : memberships*1024u;
            auto budget=cache_max_bytes_
                ? (*cache_max_bytes_==0 ? std::numeric_limits<std::size_t>::max()
                    : std::max<std::size_t>(*cache_max_bytes_, fixed_est*2))
                : std::max({std::size_t{128}*1024*1024, fixed_est*2, scaled});
            cache_=std::make_unique<dns_shared::GroupSnapshot>(capacities,
                dns_shared::GroupSnapshot::SharedCapacity{memberships},readers,std::uint64_t{optimistic_seconds}*1000,budget,1000);
        }
        SharedDnsGeneration(SharedDnsGeneration const&)=delete;
        auto operator=(SharedDnsGeneration const&) -> SharedDnsGeneration& = delete;
        [[nodiscard]] auto cache() noexcept -> dns_shared::GroupSnapshot& { return *cache_; }
        [[nodiscard]] auto coordinator() noexcept -> dns_shared::Coordinator& { return coordinator_; }
#ifdef NEXUS_DNS_RESPONSE
        [[nodiscard]] auto ensure_response_cache() noexcept -> dns::ResponseCache* {
            auto cap = cache_capacity_ ? cache_capacity_ : 16384;
            auto bytes = cache_max_bytes_
                ? (*cache_max_bytes_ == 0 ? std::numeric_limits<std::size_t>::max() : *cache_max_bytes_)
                : (cap > std::numeric_limits<std::size_t>::max() / 512u ? std::numeric_limits<std::size_t>::max()
                    : std::max<std::size_t>(cap * 512u, dns::ResponseCache::default_byte_capacity));
            try { if (!response_cache_) response_cache_=std::make_unique<dns::ResponseCache>(cap, bytes); }
            catch (std::bad_alloc const&) { return nullptr; }
            return response_cache_.get();
        }
#endif
        [[nodiscard]] auto registry() noexcept -> dns_shared::ViewRegistry& { return registry_; }
        [[nodiscard]] auto local_registry() noexcept -> dns_shared::LocalViewRegistry& { return local_registry_; }
        auto seal() noexcept -> void { registry_.seal(); }
        auto clear_caches() noexcept -> void {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            auto now_ms = ms < 0 ? std::uint64_t{0} : static_cast<std::uint64_t>(ms);
            if (cache_) (void)cache_->clear(now_ms);
#ifdef NEXUS_DNS_RESPONSE
            if (response_cache_) (void)response_cache_->clear();
#endif
        }
    };
}
