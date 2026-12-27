export module dns.address_sequence;
import std;
export import dns.corosio_resolver;

export namespace dns::detail {
    enum class AddressStrategy { prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only };
    using FamilyCachePolicy=std::array<bool,2>; // disable-cache for A, AAAA
    inline auto address_types(AddressStrategy strategy) noexcept -> std::array<std::uint16_t,2> {
        return strategy==AddressStrategy::prefer_ipv6 || strategy==AddressStrategy::ipv6_only ?
            std::array<std::uint16_t,2>{28,1} : std::array<std::uint16_t,2>{1,28};
    }
    inline auto address_type_count(AddressStrategy strategy) noexcept -> unsigned {
        return strategy==AddressStrategy::ipv4_only || strategy==AddressStrategy::ipv6_only ? 1u : 2u;
    }
    template<bool Full> using AddressResult=std::conditional_t<Full,AddressAnswer,std::vector<Address>>;

    [[nodiscard]] inline auto temporary_family_error(ResolveError error) noexcept -> bool {
        return error==ResolveError::timeout || error==ResolveError::transport ||
               error==ResolveError::server_failure || error==ResolveError::refused;
    }

    // Every selected question belongs to one lookup and one absolute deadline.
    // Preserve the distinction between NODATA and contradictory NXDOMAIN, and
    // never combine address families with different terminal names.
    template<bool Full>
    class AddressAnswers {
        AddressAnswer answer_;
        std::optional<ResolveError> temporary_;
        bool no_data_=false;
    public:
        auto add(std::expected<AddressAnswer,ResolveError> result) -> std::expected<void,ResolveError> {
            if (!result) {
                if (temporary_family_error(result.error())) {
                    if (!temporary_) temporary_=result.error();
                    return {};
                }
                if (result.error()==ResolveError::no_data || result.error()==ResolveError::indeterminate) { no_data_=true; return {}; }
                if (result.error()==ResolveError::name_not_found && (!answer_.addresses.empty() || no_data_))
                    return std::unexpected(ResolveError::protocol);
                return std::unexpected(result.error());
            }
            if (!answer_.canonical_name.empty() && answer_.canonical_name!=result->canonical_name)
                return std::unexpected(ResolveError::protocol);
            if (answer_.canonical_name.empty()) {
                answer_.canonical_name=std::move(result->canonical_name);
                answer_.addresses=std::move(result->addresses);
                answer_.ttl=result->ttl;
                if constexpr (Full) answer_.chain=std::move(result->chain);
            } else {
                answer_.addresses.insert(answer_.addresses.end(),result->addresses.begin(),result->addresses.end());
                if (result->ttl) answer_.ttl=answer_.ttl ? std::min(*answer_.ttl,*result->ttl) : result->ttl;
            }
            return {};
        }
        auto finish() -> std::expected<AddressResult<Full>,ResolveError> {
            if (answer_.addresses.empty()) return std::unexpected(temporary_.value_or(ResolveError::no_data));
            if constexpr (Full) return std::move(answer_);
            else return std::move(answer_.addresses);
        }
    };

    // Both operations run on the caller's executor. Keep cancellation and
    // policy errors separate from a temporary failure on one address family.
    template<bool Full,class Lookup>
    auto resolve_families(AddressStrategy strategy,bool const& canceled,Lookup lookup)
        -> dns_capy::task<std::expected<AddressResult<Full>,ResolveError>> {
        using Result=std::expected<AddressAnswer,ResolveError>;
        if (canceled) co_return std::unexpected(ResolveError::canceled);
        auto types=address_types(strategy);
        AddressAnswers<Full> answers;
        if (address_type_count(strategy)==1) {
            auto result=co_await lookup(0,types[0]);
            if (canceled) co_return std::unexpected(ResolveError::canceled);
            if (auto added=answers.add(std::move(result));!added) co_return std::unexpected(added.error());
        } else {
            auto run=[&](unsigned i) -> dns_capy::task<dns_capy::results<Result>> {
                if (canceled) co_return dns_capy::results<Result>{std::error_code{},Result(std::unexpected(ResolveError::canceled))};
                auto result=co_await lookup(i,types[i]);
                co_return dns_capy::results<Result>{std::error_code{},std::move(result)};
            };
            auto [error,first,second]=co_await dns_capy::when_all(run(0),run(1));
            if (canceled || error) co_return std::unexpected(ResolveError::canceled);
            if (!first && first.error()==ResolveError::name_not_found && (second ||
                second.error()==ResolveError::no_data || second.error()==ResolveError::indeterminate))
                co_return std::unexpected(ResolveError::protocol);
            if (auto added=answers.add(std::move(first));!added) co_return std::unexpected(added.error());
            if (auto added=answers.add(std::move(second));!added) co_return std::unexpected(added.error());
        }
        co_return answers.finish();
    }
}
