export module dns.address_route;
import std;
import rules;
import dns.policy;
import dns.address_sequence;

export namespace dns::detail {
    [[nodiscard]] inline auto to_address_strategy(std::optional<rules::DnsRuleStrategy> value,
        AddressStrategy fallback) noexcept -> AddressStrategy {
        if (!value) return fallback;
        using S=rules::DnsRuleStrategy;
        switch (*value) {
        case S::prefer_ipv4: return AddressStrategy::prefer_ipv4;
        case S::prefer_ipv6: return AddressStrategy::prefer_ipv6;
        case S::ipv4_only: return AddressStrategy::ipv4_only;
        case S::ipv6_only: return AddressStrategy::ipv6_only;
        }
        return fallback;
    }

    struct AddressRoute {
        // Servers follow lookup order. A single lookup uses the same server in
        // both slots, whereas the cache policy is always indexed by A, AAAA.
        std::array<std::size_t,2> servers;
        FamilyCachePolicy disable_cache{};
    };

    [[nodiscard]] auto select_address_route(std::span<policy::DnsRule const> entries,std::string_view name,
        AddressStrategy family,std::size_t fallback,bool disable_cache,policy::DnsContext const& context,
        std::optional<bool> cache_override={}) noexcept
        -> std::expected<AddressRoute,ResolveError>;
}

module :private;

namespace dns::detail {
    auto select_address_route(std::span<policy::DnsRule const> entries,std::string_view name,
        AddressStrategy family,std::size_t fallback,bool disable_cache,policy::DnsContext const& context,
        std::optional<bool> cache_override) noexcept
        -> std::expected<AddressRoute,ResolveError> {
        using Action=policy::DnsAction;
        auto const types=address_types(family);
        bool const dual=address_type_count(family)==2;
        policy::DnsDecision first{Action::route,fallback,disable_cache};
        // Keep a single decision until a predicate can distinguish A from AAAA.
        std::size_t split=0;
        for (;split<entries.size() && !first.rule;++split) {
            auto const& rule=entries[split];
            if (dual && rule.uses_query_type()) break;
            if (policy::dns_rule_matches(rule,name,types[0],context)) first.apply(rule,split);
        }
        // Only a dual-stack lookup can reach the suffix with a pending decision.
        auto second=first;
        for (auto i=split;i<entries.size() && (!first.rule || !second.rule);++i) {
            auto const& rule=entries[i];
            bool const match=!first.rule && policy::dns_rule_matches(rule,name,types[0],context);
            if (!second.rule) {
                // Even after type-specific options, common predicates match once.
                bool const other=(first.rule || rule.uses_query_type()) ?
                    policy::dns_rule_matches(rule,name,types[1],context) : match;
                if (other) second.apply(rule,i);
            }
            if (match) first.apply(rule,i);
        }
        if (first.action==Action::reject || second.action==Action::reject)
            return std::unexpected(ResolveError::policy_rejected);
        if (first.action!=Action::route || second.action!=Action::route)
            return std::unexpected(ResolveError::state);

        AddressRoute result{{first.server,second.server}};
        result.disable_cache[types[0]==28]=cache_override.value_or(first.disable_cache);
        if (dual) result.disable_cache[types[1]==28]=cache_override.value_or(second.disable_cache);
        return result;
    }
}
