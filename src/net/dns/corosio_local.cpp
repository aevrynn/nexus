module dns.corosio_local;
import std;
import capy;
import corosio;

namespace dns::detail {
    template<bool Full>
    auto DirectLocalLookup::resolve_impl(dns_io::endpoint endpoint,bool tcp,AddressStrategy strategy,std::string name,
        std::chrono::steady_clock::time_point deadline,ProtectedQuery const* transport)
        -> dns_capy::task<std::expected<AddressResult<Full>,ResolveError>> {
        if (canceled_) co_return std::unexpected(ResolveError::canceled);
        if (!transport && binding_.configured()) bound_.emplace(make_bound_query(binding_,tcp));
        else bound_.reset();
        co_return co_await resolve_families<Full>(strategy,canceled_,[&](unsigned index,std::uint16_t type) {
            auto& slot=active_[index].emplace(context_,tcp,false,subnet_,bound_ ? &*bound_ : transport);
            return slot.resolve_random(endpoint,{name,type},deadline);
        });
    }
    auto DirectLocalLookup::resolve(dns_io::endpoint endpoint,bool tcp,AddressStrategy strategy,std::string const& name,
        std::chrono::steady_clock::time_point deadline,ProtectedQuery const* transport)
        -> dns_capy::task<std::expected<std::vector<Address>,ResolveError>> {
        return resolve_impl<false>(endpoint,tcp,strategy,name,deadline,transport);
    }
    auto DirectLocalLookup::resolve_answer(dns_io::endpoint endpoint,bool tcp,AddressStrategy strategy,std::string const& name,
        std::chrono::steady_clock::time_point deadline)
        -> dns_capy::task<std::expected<AddressAnswer,ResolveError>> {
        return resolve_impl<true>(endpoint,tcp,strategy,name,deadline,nullptr);
    }
    auto DirectLocalResolver::resolve(std::string input,std::chrono::steady_clock::time_point deadline)
        -> dns_capy::task<std::expected<std::vector<Address>,ResolveError>> {
        return resolver_.resolve(std::move(input),deadline);
    }
    auto DirectLocalResolver::resolve_answer(std::string input,std::chrono::steady_clock::time_point deadline)
        -> dns_capy::task<std::expected<AddressAnswer,ResolveError>> {
        return resolver_.resolve_answer(std::move(input),deadline);
    }
}
