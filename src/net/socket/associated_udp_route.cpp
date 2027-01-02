module net.associated_udp_route;
import std;
import rules;

namespace net::associated_udp {
    auto udp_select_preflight(rules::RouteProgram const& policy,UdpDatagram const& packet,UdpPeer const* source,std::optional<std::string_view> auth_user)
        -> std::expected<std::optional<std::size_t>,UdpRouteError> {
        return net::udp_select_preflight(policy,udp_target(packet),source,auth_user);
    }
    auto udp_preflight(rules::RouteProgram const& policy,UdpDatagram const& packet,UdpPeer const* source,std::optional<std::string_view> auth_user) -> std::expected<void,UdpRouteError> {
        return net::udp_preflight(policy,udp_target(packet),source,auth_user);
    }
    auto udp_select(rules::RouteProgram const& policy,UdpDatagram const& packet,UdpPeer candidate,UdpPeer const* source,std::optional<std::string_view> auth_user)
        -> std::expected<UdpSelection,UdpRouteError> {
        auto selected=net::udp_select(policy,udp_target(packet),candidate,source,auth_user);
        if (!selected) return std::unexpected(selected.error());
        return UdpSelection{selected->target,selected->outbound,selected->rule,selected->predicate};
    }
    auto udp_route(rules::RouteProgram const& policy,UdpDatagram const& packet,UdpPeer candidate,UdpPeer const* source,std::optional<std::string_view> auth_user)
        -> std::expected<UdpPeer,UdpRouteError> {
        auto selected=net::udp_route(policy,udp_target(packet),candidate,source,auth_user);
        if (!selected) return std::unexpected(selected.error());
        return *selected;
    }
    auto udp_prepare_send(UdpAssociation& association,rules::RouteProgram const& policy,
                          UdpDatagram const& packet,UdpPeer candidate,std::optional<std::string_view> auth_user) -> std::expected<UdpSend,UdpPrepareError> {
        auto source=association.client_peer();
        if (!source) return std::unexpected(UdpPrepareError{Status::unauthorized_source});
        auto target=udp_route(policy,packet,candidate,&*source,auth_user);
        if (!target) return std::unexpected(UdpPrepareError{target.error()});
        auto token=association.begin_send(*target);
        if (!token) return std::unexpected(UdpPrepareError{token.error()});
        return UdpSend{*target,*token};
    }
}
