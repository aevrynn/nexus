export module net.udp_runtime.shared_coordinator;
import std;
import relay;
import dns.response_cache;
export import net.udp_runtime.shared_cache;
export import dns.shared_coordinator;

export namespace net::udp_flow::detail {
    // The coordinator owns each query and its flight registrations; this
    // adapter returns its task directly without adding a coroutine frame.
    class UdpCoordinatedLookup {
    public:
        using Cache=dns_shared::GroupBinding;
        using Reader=Cache::Reader;
        struct Extra {
            dns_shared::CoordinatorOwner* owner=nullptr;
            dns_shared::ViewBinding* views=nullptr;
            bool optimistic=false;
            dns_shared::LocalViewBinding* local_views=nullptr;
#ifdef NEXUS_DNS_RESPONSE
            dns_shared::ResponseCoordinatorOwner* response_owner=nullptr;
#endif
        };
    private:
        Cache& cache_;
        Reader* reader_;
        Extra extra_;
        std::optional<dns_shared::CoordinatorQuery> resolver_;
#ifdef NEXUS_DNS_RESPONSE
        std::optional<dns_shared::ResponseCoordinatorQuery> response_resolver_;
        std::shared_ptr<dns::detail::ProtectedQuery const> response_protection_;
        bool response_force_uncached_=false;
#endif
        std::unique_ptr<dns_shared::LocalCoordinatedResolver> local_resolver_;
        template<bool Full>
        static auto fail_local(dns::detail::ResolveError error)
            -> udp_capy::task<std::expected<dns::detail::AddressResult<Full>,dns::detail::ResolveError>> {
            co_return std::unexpected(error);
        }
        static auto strategy(dns::detail::AddressStrategy value) -> dns_shared::CoordinatedStrategy {
            using Source=dns::detail::AddressStrategy;
            using Target=dns_shared::CoordinatedStrategy;
            switch (value) {
            case Source::prefer_ipv4: return Target::prefer_ipv4;
            case Source::prefer_ipv6: return Target::prefer_ipv6;
            case Source::ipv4_only: return Target::ipv4_only;
            case Source::ipv6_only: return Target::ipv6_only;
            }
            std::terminate();
        }
    public:
        UdpCoordinatedLookup(Cache& cache,Reader* reader,Extra extra) : cache_(cache),reader_(reader),extra_(extra) {}
        // Forks share executor-local bindings and the synchronous reader;
        // resolver and cancellation state remain independent. Do not run the
        // executor recursively or access these forks from another thread.
        [[nodiscard]] auto fork() const -> UdpCoordinatedLookup {
            return UdpCoordinatedLookup(cache_,reader_,extra_);
        }
        auto cancel() noexcept -> void {
            if (resolver_) resolver_->cancel();
#ifdef NEXUS_DNS_RESPONSE
            if (response_resolver_) response_resolver_->cancel();
#endif
            if (local_resolver_) local_resolver_->cancel();
        }
        template<bool Full>
        auto resolve_local_impl(udp_io::io_context&,std::shared_ptr<dns::LocalSnapshot const> snapshot,
            dns::detail::AddressStrategy family,std::size_t rotation,bool disable_cache,std::string const& name,
            std::chrono::steady_clock::time_point deadline,
            std::optional<dns::detail::FamilyCachePolicy> cache_policy={},std::optional<dns::ClientSubnet> subnet={},
            std::uint32_t rule_scope=0)
            -> udp_capy::task<std::expected<dns::detail::AddressResult<Full>,dns::detail::ResolveError>> {
            if (!extra_.owner || !reader_ || !extra_.local_views)
                return fail_local<Full>(dns::detail::ResolveError::state);
            local_resolver_=std::make_unique<dns_shared::LocalCoordinatedResolver>(
                *extra_.owner,*reader_,*extra_.local_views,snapshot,family,rotation,disable_cache,cache_policy,subnet,rule_scope);
            if constexpr (Full) return local_resolver_->resolve_answer(name,deadline);
            else return local_resolver_->resolve(name,deadline);
        }
        auto resolve_local(udp_io::io_context& context,std::shared_ptr<dns::LocalSnapshot const> snapshot,
            dns::detail::AddressStrategy family,std::size_t rotation,bool disable_cache,std::string const& name,
            std::chrono::steady_clock::time_point deadline,
            std::optional<dns::detail::FamilyCachePolicy> cache_policy={},std::optional<dns::ClientSubnet> subnet={},
            std::uint32_t rule_scope=0)
            -> udp_capy::task<std::expected<std::vector<dns::Address>,dns::detail::ResolveError>> {
            return resolve_local_impl<false>(context,std::move(snapshot),family,rotation,disable_cache,name,deadline,cache_policy,subnet,rule_scope);
        }
        auto resolve_local_answer(udp_io::io_context& context,std::shared_ptr<dns::LocalSnapshot const> snapshot,
            dns::detail::AddressStrategy family,std::size_t rotation,bool disable_cache,std::string const& name,
            std::chrono::steady_clock::time_point deadline,
            std::optional<dns::detail::FamilyCachePolicy> cache_policy={},std::optional<dns::ClientSubnet> subnet={},
            std::uint32_t rule_scope=0)
            -> udp_capy::task<std::expected<dns::AddressAnswer,dns::detail::ResolveError>> {
            return resolve_local_impl<true>(context,std::move(snapshot),family,rotation,disable_cache,name,deadline,cache_policy,subnet,rule_scope);
        }
        auto finish_local() noexcept -> void { local_resolver_.reset(); }
        auto prepare(udp_io::io_context&,udp_io::endpoint upstream,std::uint64_t view,bool tcp,
                     dns::detail::AddressStrategy family,bool disable_cache,bool edns,
                     std::optional<dns::detail::FamilyCachePolicy> cache_policy={},std::optional<dns::ClientSubnet> subnet={},
                     std::uint32_t rule_scope=0)
            -> std::expected<std::uint64_t,dns::detail::ResolveError> {
            if (!extra_.owner || !extra_.views || !reader_ || !view)
                return std::unexpected(dns::detail::ResolveError::state);
            auto bound=extra_.views->view(static_cast<std::size_t>(view-1),upstream,subnet,rule_scope);
            std::uint64_t active_view=0;
            bool bypass_cache=disable_cache;
            auto effective_policy=cache_policy;
            if (bound) active_view=*bound;
            else if (bound.error()==dns_shared::ViewRegistry::Error::limit) {
                bypass_cache=true;
                effective_policy=dns::detail::FamilyCachePolicy{true,true};
            } else return std::unexpected(bound.error()==dns_shared::ViewRegistry::Error::allocation ?
                dns::detail::ResolveError::limit : dns::detail::ResolveError::state);
            resolver_.emplace(*extra_.owner,reader_,strategy(family),tcp,bypass_cache,edns,
                bypass_cache ? false : extra_.optimistic,effective_policy,subnet,
                extra_.views->protection(static_cast<std::size_t>(view-1)));
            return active_view;
        }
        auto run(udp_io::endpoint upstream,std::uint64_t view,std::string const& name,
                 std::chrono::steady_clock::time_point deadline) -> udp_capy::task<dns_shared::CoordinatedResult> {
            return resolver_->resolve(upstream,view,name,deadline);
        }
        auto run_answer(udp_io::endpoint upstream,std::uint64_t view,std::string const& name,
            std::chrono::steady_clock::time_point deadline)
            -> udp_capy::task<std::expected<dns::AddressAnswer,dns::detail::ResolveError>> {
            return resolver_->resolve_answer(upstream,view,name,deadline);
        }
        static auto map_answer(std::expected<dns::AddressAnswer,dns::detail::ResolveError> result)
            -> std::expected<dns::AddressAnswer,dns::detail::ResolveError> { return result; }
        auto finish() noexcept -> void { resolver_.reset(); }
#ifdef NEXUS_DNS_RESPONSE
        auto raw_prepare(udp_io::endpoint upstream,std::uint64_t view,std::optional<dns::ClientSubnet> subnet={},
            std::uint32_t rule_scope=0) -> std::expected<std::uint64_t,dns::detail::ResolveError> {
            if (!extra_.response_owner || !extra_.views || !view) return std::unexpected(dns::detail::ResolveError::state);
            auto bound=extra_.views->view(static_cast<std::size_t>(view-1),upstream,subnet,rule_scope);
            std::uint64_t active_view=0;
            response_force_uncached_=false;
            if (bound) active_view=*bound;
            else if (bound.error()==dns_shared::ViewRegistry::Error::limit) response_force_uncached_=true;
            else return std::unexpected(bound.error()==dns_shared::ViewRegistry::Error::allocation ?
                dns::detail::ResolveError::limit : dns::detail::ResolveError::state);
            response_resolver_.emplace(*extra_.response_owner);
            response_protection_=extra_.views->protection(static_cast<std::size_t>(view-1));
            return active_view;
        }
        auto raw_local_prepare(std::shared_ptr<dns::LocalSnapshot const> const& snapshot,udp_io::endpoint upstream,
            std::optional<dns::ClientSubnet> subnet={},std::uint32_t rule_scope=0)
            -> std::expected<std::uint64_t,dns::detail::ResolveError> {
            if (!extra_.response_owner || !extra_.local_views) return std::unexpected(dns::detail::ResolveError::state);
            auto bound=extra_.local_views->view(snapshot,upstream,subnet,rule_scope);
            std::uint64_t active_view=0;
            response_force_uncached_=false;
            if (bound) active_view=*bound;
            else if (bound.error()==dns::detail::ResolveError::limit) response_force_uncached_=true;
            else return std::unexpected(bound.error());
            response_resolver_.emplace(*extra_.response_owner);
            return active_view;
        }
        auto raw_run(udp_io::endpoint upstream,std::uint64_t view,std::string const& name,std::uint16_t type,
            std::chrono::steady_clock::time_point deadline,bool tcp,bool edns,bool disabled,std::optional<dns::ClientSubnet> subnet={})
            -> udp_capy::task<std::expected<dns::Response,dns::detail::ResolveError>> {
            return response_resolver_->resolve(upstream,view,{name,type},deadline,tcp,edns,disabled || response_force_uncached_,subnet,response_protection_);
        }
        auto raw_finish() noexcept -> void {response_resolver_.reset();response_protection_.reset();response_force_uncached_=false;}
#endif
        static auto map(dns_shared::CoordinatedResult result)
            -> std::expected<std::vector<dns::Address>,dns::detail::ResolveError> {
            if (result) return std::move(*result);
            if(result.error()==dns_shared::CoordinatedError::budget_exhausted)
                return std::unexpected(dns::detail::ResolveError::budget_exhausted);
            return std::unexpected(result.error()==dns_shared::CoordinatedError::transport ?
                dns::detail::ResolveError::transport : dns::detail::ResolveError::state);
        }
    };
}

export namespace relay::udp_runtime {
    class CoordinatorCacheSetup {
        GroupCacheSetup group_;
        dns_shared::Coordinator* coordinator_=nullptr;
        dns_shared::ViewRegistry* view_registry_=nullptr;
        dns_shared::LocalViewRegistry* local_registry_=nullptr;
        std::vector<dns_shared::ViewRegistry::Profile> profiles_;
        std::optional<dns_shared::ViewBinding> views_;
        std::optional<dns_shared::LocalViewBinding> local_views_;
        std::optional<dns_shared::CoordinatorOwner> owner_;
#ifdef NEXUS_DNS_RESPONSE
        dns::ResponseCache* response_cache_=nullptr;
        std::optional<dns_shared::ResponseCoordinatorOwner> response_owner_;
#endif
        bool optimistic_=false;
        std::chrono::milliseconds network_timeout_{std::chrono::seconds(5)};
    public:
        using Lookup=net::udp_flow::detail::UdpCoordinatedLookup;
        [[nodiscard]] auto active() const noexcept -> bool { return group_.active(); }
        [[nodiscard]] auto bind(dns_shared::GroupSnapshot& owner,std::size_t group,std::size_t reader) -> bool {
            return group_.bind(owner,group,reader);
        }
        [[nodiscard]] auto bind_coordinator(dns_shared::Coordinator& coordinator,
            dns_shared::ViewRegistry& registry,DnsRouting const& routing,bool optimistic=false,
            std::chrono::milliseconds network_timeout=std::chrono::seconds(5)) -> bool {
            if (active() || !group_.configured()) return false;
            try {
                std::vector<dns_shared::ViewRegistry::Profile> profiles;
                profiles.reserve(routing.servers.size());
                for (std::size_t index=0;index<routing.servers.size();++index) {
                    auto profile=registry.register_profile(routing,index); if (!profile) return false;
                    profiles.push_back(*profile);
                }
                coordinator_=&coordinator; view_registry_=&registry; profiles_=std::move(profiles); optimistic_=optimistic; network_timeout_=network_timeout;
                return true;
            } catch (std::bad_alloc const&) { return false; }
        }
        [[nodiscard]] auto bind_local(dns_shared::LocalViewRegistry& registry) -> bool {
            if (active()) return false;
            local_registry_=&registry; return true;
        }
#ifdef NEXUS_DNS_RESPONSE
        [[nodiscard]] auto bind_response_cache(dns::ResponseCache& cache) noexcept -> bool {
            if (active()) return false;response_cache_=&cache;return true;
        }
#endif
        [[nodiscard]] auto start(udp_io::io_context& context,DnsRouting const& routing) -> std::error_code {
            if (!coordinator_ || !view_registry_ || !view_registry_->sealed() || profiles_.size()!=routing.servers.size())
                return std::make_error_code(std::errc::invalid_argument);
            for (std::size_t index=0;index<profiles_.size();++index) {
                auto valid=view_registry_->matches(profiles_[index],routing,index);
                if (!valid || !*valid) return std::make_error_code(std::errc::invalid_argument);
            }
            if (auto error=group_.start(context,routing)) return error;
            views_.emplace(*view_registry_,profiles_);
            if (local_registry_) local_views_.emplace(*local_registry_);
            owner_.emplace(context,group_.cache(),*coordinator_,network_timeout_);
#ifdef NEXUS_DNS_RESPONSE
            if (response_cache_) response_owner_.emplace(context,*response_cache_,*coordinator_,network_timeout_);
#endif
            return {};
        }
        [[nodiscard]] auto cache() noexcept -> Lookup::Cache& { return group_.cache(); }
        [[nodiscard]] auto reader() noexcept -> Lookup::Reader* { return group_.reader(); }
        [[nodiscard]] auto extra() noexcept -> Lookup::Extra { return {&*owner_,&*views_,optimistic_,local_views_ ? &*local_views_ : nullptr
#ifdef NEXUS_DNS_RESPONSE
            ,response_owner_ ? &*response_owner_ : nullptr
#endif
        }; }
        auto stop_begin() noexcept -> void { if (owner_) owner_->stop();
#ifdef NEXUS_DNS_RESPONSE
            if (response_owner_) response_owner_->stop();
#endif
            group_.stop_begin(); }
        [[nodiscard]] auto drained() const noexcept -> bool {
            if (owner_ && !owner_->drained()) return false;
#ifdef NEXUS_DNS_RESPONSE
            if (response_owner_ && !response_owner_->drained()) return false;
#endif
            return group_.drained();
        }
        auto stop_end() noexcept -> void {
            if (owner_ && !owner_->drained()) std::terminate();
#ifdef NEXUS_DNS_RESPONSE
            if (response_owner_ && !response_owner_->drained()) std::terminate();
            response_owner_.reset();
#endif
            owner_.reset(); local_views_.reset(); views_.reset(); group_.stop_end();
        }
    };
    using CoordinatorUdpInbounds=BasicUdpInbounds<CoordinatorCacheSetup>;
}
