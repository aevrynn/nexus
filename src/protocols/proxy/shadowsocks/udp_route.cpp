module shadowsocks.udp_route;
import std;
import rules;

namespace shadowsocks {
    namespace {
        using Policy=std::variant<rules::Matcher,rules::RouteProgram>;
        auto endpoint(UdpPeer const& p) noexcept -> net::UdpEndpoint {
            return {p.family,p.address,p.port};
        }
        auto peer(net::UdpEndpoint const& p) noexcept -> UdpPeer {
            return {p.family,p.address,p.port};
        }
        auto check(rules::Matcher const& policy,rules::MatchInput input) -> std::expected<void,UdpRouteError> {
            auto match=policy.match_mapped(input);
            if (!match) return std::unexpected(UdpRouteError::policy_error);
            if (match->has_value()) return std::unexpected(UdpRouteError::blocked);
            return {};
        }
        auto match_input(net::UdpTarget target,UdpAccepted const& packet) -> rules::MatchInput {
            std::optional<std::string_view> domain;
            if (target.kind==net::UdpTargetKind::domain)
                domain.emplace(reinterpret_cast<char const*>(target.address.data()),target.address.size());
            return {.domain=domain,.port=target.port,.network=rules::Network::udp,
                .source_port=packet.source.port,
                .source_ip_bytes=std::span(packet.source.address).first(packet.source.family==4 ? 4 : 16),
                .auth_user=packet.auth_user,.domain_absent=!domain};
        }
        auto select_route(Policy const& policy,rules::RouteProgram const* override_policy,
            UdpAccepted const& packet,UdpPeer const& resolved,bool allow_tunnel)
            -> std::expected<net::UdpSelection,UdpRouteError> {
            auto target=udp_target(packet.packet.address);
            if (resolved.ingress && target.kind!=net::UdpTargetKind::domain)
                return std::unexpected(UdpRouteError::invalid_target);
            auto ordered=override_policy ? override_policy : std::get_if<rules::RouteProgram>(&policy);
            if (ordered) {
                auto source=endpoint(packet.source);
                auto result=net::udp_select(*ordered,target,endpoint(resolved),&source,packet.auth_user);
                if (result && result->outbound!=0 && !allow_tunnel)
                    return std::unexpected(UdpRouteError::unsupported);
                return result;
            }
            auto checked=net::udp_validate_candidate(target,endpoint(resolved));
            if (!checked) return std::unexpected(checked.error());
            auto const& matcher=std::get<rules::Matcher>(policy);
            auto input=match_input(target,packet);
            if (input.domain) {
                auto initial=check(matcher,input);
                if (!initial) return std::unexpected(initial.error());
            }
            // Preserve the mapped literal for dual-family matching even if
            // the caller supplied the corresponding IPv4 candidate.
            input.ip_bytes=target.kind==net::UdpTargetKind::ipv6 ? target.address :
                std::span(resolved.address).first(resolved.family==4 ? 4 : 16);
            auto rule=check(matcher,input);
            if (!rule) return std::unexpected(rule.error());
            return net::UdpSelection{*checked,0};
        }
    }
    auto UdpRoutedServer::preflight(UdpAccepted const& packet,rules::RouteProgram const* override_policy,bool allow_tunnel) const
        -> std::expected<void,UdpRouteError> {
        auto target=udp_target(packet.packet.address);
        if (target.kind==net::UdpTargetKind::invalid) return std::unexpected(UdpRouteError::invalid_target);
        if (target.kind!=net::UdpTargetKind::domain) return {};
        auto ordered=override_policy ? override_policy : std::get_if<rules::RouteProgram>(&policy_);
        if (!ordered) return check(std::get<rules::Matcher>(policy_),match_input(target,packet));
        auto source=endpoint(packet.source);
        if (!allow_tunnel) return net::udp_preflight(*ordered,target,&source,packet.auth_user);
        auto selected=net::udp_select_preflight(*ordered,target,&source,packet.auth_user);
        if (!selected) return std::unexpected(selected.error());
        return {};
    }
    auto UdpRoutedServer::validate_selected(UdpAccepted const& packet,UdpPeer resolved) const -> std::expected<UdpPeer,UdpRouteError> {
        auto target=udp_target(packet.packet.address);
        if (resolved.ingress && target.kind!=net::UdpTargetKind::domain)
            return std::unexpected(UdpRouteError::invalid_target);
        return net::udp_validate_candidate(target,endpoint(resolved)).transform(peer);
    }
    auto UdpRoutedServer::forward_selected(UdpAccepted const& packet,UdpPeer resolved) -> std::expected<void,UdpRoutedFailure> {
        auto target=validate_selected(packet,resolved);
        if (!target) return std::unexpected(UdpRoutedFailure{target.error()});
        auto sent=server_.forward(packet,*target);
        if (!sent) return std::unexpected(UdpRoutedFailure{sent.error()});
        return {};
    }
    auto UdpRoutedServer::select_outbound(UdpAccepted const& packet,UdpPeer resolved,rules::RouteProgram const* override_policy,bool allow_tunnel) const
        -> std::expected<std::size_t,UdpRouteError> {
        return select_route(policy_,override_policy,packet,resolved,allow_tunnel).transform(
            [](net::UdpSelection const& route) { return route.outbound; });
    }
    auto UdpRoutedServer::forward(UdpAccepted const& packet,UdpPeer resolved,rules::RouteProgram const* override_policy)
        -> std::expected<void,UdpRoutedFailure> {
        auto route=select_route(policy_,override_policy,packet,resolved,false);
        if (!route) return std::unexpected(UdpRoutedFailure{route.error()});
        auto sent=server_.forward(packet,peer(route->target));
        if (!sent) return std::unexpected(UdpRoutedFailure{sent.error()});
        return {};
    }
}
