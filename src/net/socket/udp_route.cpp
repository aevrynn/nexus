module net.udp_route;
import std;
import platform.ip_address;
import rules;

namespace net {
    namespace {
        auto mapped(std::span<std::uint8_t const> address) noexcept -> bool {
            return address.size()==16 && address[10]==255 && address[11]==255 &&
                std::ranges::all_of(address.first<10>(),[](auto value) { return value==0; });
        }
        auto valid(UdpEndpoint const& peer) -> bool {
            if (!peer.port || (peer.family!=4 && peer.family!=6)) return false;
            if (peer.family==4 && std::ranges::any_of(std::span(peer.address).subspan(4),[](auto byte) { return byte!=0; })) return false;
            return std::ranges::any_of(peer.address,[](auto byte) { return byte!=0; });
        }
        auto valid_target(UdpTarget target) -> bool {
            return target.port && ((target.kind==UdpTargetKind::ipv4 && target.address.size()==4) ||
                (target.kind==UdpTargetKind::ipv6 && target.address.size()==16) ||
                (target.kind==UdpTargetKind::domain && !target.address.empty() && target.address.size()<=255));
        }
        auto domain(UdpTarget target) -> std::string_view {
            return {reinterpret_cast<char const*>(target.address.data()),target.address.size()};
        }
        auto action(std::size_t selected) -> std::expected<void,UdpRouteError> {
            if (selected==0) return {};
            return std::unexpected(selected==1 ? UdpRouteError::blocked : UdpRouteError::unsupported);
        }
        auto add_source(rules::MatchInput& input,UdpEndpoint const* source) -> void {
            if (!source) return;
            input.source_port=source->port;
            input.source_ip_bytes=std::span(source->address).first(source->family==4 ? 4 : 16);
        }
    }
    auto udp_validate_candidate(UdpTarget target,UdpEndpoint candidate) -> std::expected<UdpEndpoint,UdpRouteError> {
        if (!valid_target(target) || candidate.port!=target.port)
            return std::unexpected(UdpRouteError::invalid_target);
        if (candidate.family==6 && mapped(candidate.address)) {
            std::ranges::copy(std::span(candidate.address).last<4>(),candidate.address.begin());
            std::ranges::fill(std::span(candidate.address).subspan(4),0);
            candidate.family=4;
        }
        if (!valid(candidate)) return std::unexpected(UdpRouteError::invalid_target);
        if (target.kind!=UdpTargetKind::domain) {
            auto literal=mapped(target.address) ? target.address.last(4) : target.address;
            auto resolved=std::span(candidate.address).first(candidate.family==4 ? 4 : 16);
            if (!std::ranges::equal(literal,resolved)) return std::unexpected(UdpRouteError::invalid_target);
        }
        return candidate;
    }
    auto udp_select_preflight(rules::RouteProgram const& policy,UdpTarget target,UdpEndpoint const* source,std::optional<std::string_view> auth_user,std::optional<std::string_view> source_interface,rules::IngressMetadata ingress)
        -> std::expected<std::optional<std::size_t>,UdpRouteError> {
        if (!valid_target(target)) return std::unexpected(UdpRouteError::invalid_target);
        if (source && !valid(*source)) return std::unexpected(UdpRouteError::invalid_target);
        if (target.kind!=UdpTargetKind::domain) return std::optional<std::size_t>{};
        rules::MatchInput input{.domain=domain(target),.port=target.port,.network=rules::Network::udp,.auth_user=auth_user,.source_interface=source_interface};
        add_source(input,source);
        auto selected=policy.preflight(ingress.apply(input));
        if (!selected) return std::unexpected(UdpRouteError::policy_error);
        if (*selected && **selected==1) return std::unexpected(UdpRouteError::blocked);
        return *selected;
    }
    auto udp_preflight(rules::RouteProgram const& policy,UdpTarget target,UdpEndpoint const* source,std::optional<std::string_view> auth_user) -> std::expected<void,UdpRouteError> {
        auto selected=udp_select_preflight(policy,target,source,auth_user);
        if (!selected) return std::unexpected(selected.error());
        return *selected ? action(**selected) : std::expected<void,UdpRouteError>{};
    }
    auto udp_select(rules::RouteProgram const& policy,UdpTarget target,UdpEndpoint candidate,UdpEndpoint const* source,std::optional<std::string_view> auth_user,std::optional<std::string_view> source_interface,rules::IngressMetadata ingress)
        -> std::expected<UdpSelection,UdpRouteError> {
        auto checked=udp_validate_candidate(target,candidate);
        if (!checked) return std::unexpected(checked.error());
        std::optional<std::string_view> name;
        if (target.kind==UdpTargetKind::domain) {
            auto preflight=udp_select_preflight(policy,target,source,auth_user,source_interface,ingress);
            if (!preflight) return std::unexpected(preflight.error());
            name=domain(target);
        } else {
            if (source && !valid(*source)) return std::unexpected(UdpRouteError::invalid_target);
            if (auto fast=policy.default_outbound_fast()) {
                if (*fast==1) return std::unexpected(UdpRouteError::blocked);
                return UdpSelection{*checked,*fast};
            }
        }
        // After candidate validation an IPv6 literal always names the same
        // host. Preserve its mapped representation for policy and distribution.
        auto address=target.kind==UdpTargetKind::ipv6 ? target.address :
            std::span(candidate.address).first(candidate.family==4 ? 4 : 16);
        std::string ip_text;
        rules::MatchInput input{.domain=name,.port=target.port,.network=rules::Network::udp,.auth_user=auth_user,.source_interface=source_interface,.domain_absent=(target.kind!=UdpTargetKind::domain)};
        if (!name && policy.has_distribution()) {
            ip_text=address.size()==4 ? platform::format_ipv4(address.first<4>()) : platform::format_ipv6(address.first<16>());
            input.ip = ip_text;
        } else {
            input.ip_bytes=address;
        }
        add_source(input,source);
        auto selected=policy.match_with_rule(ingress.apply(input));
        if (!selected) return std::unexpected(UdpRouteError::policy_error);
        if (selected->outbound==1) return std::unexpected(UdpRouteError::blocked);
        return UdpSelection{*checked,selected->outbound,selected->rule,selected->predicate};
    }
    auto udp_route(rules::RouteProgram const& policy,UdpTarget target,UdpEndpoint candidate,UdpEndpoint const* source,std::optional<std::string_view> auth_user)
        -> std::expected<UdpEndpoint,UdpRouteError> {
        auto selected=udp_select(policy,target,candidate,source,auth_user);
        if (!selected) return std::unexpected(selected.error());
        auto allowed=action(selected->outbound);
        if (!allowed) return std::unexpected(allowed.error());
        return selected->target;
    }
}
