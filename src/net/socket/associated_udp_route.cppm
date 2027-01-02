export module net.associated_udp_route;
export import net.udp_association;
export import net.udp_route;
import rules;
import std;

export namespace net::associated_udp {
    using UdpRouteError=net::UdpRouteError;
    [[nodiscard]] constexpr auto udp_target(UdpDatagram const& packet) noexcept -> net::UdpTarget {
        auto kind=packet.family==4 ? net::UdpTargetKind::ipv4 : packet.family==6 ? net::UdpTargetKind::ipv6 :
            packet.family==0 ? net::UdpTargetKind::domain : net::UdpTargetKind::invalid;
        return {kind,std::span{packet.address}.first(packet.address_length),packet.port};
    }
    struct UdpSelection {
        UdpPeer target;
        std::size_t outbound;
        std::optional<std::size_t> rule{},predicate{};
    };
    [[nodiscard]] auto udp_select_preflight(rules::RouteProgram const& policy,UdpDatagram const& packet,UdpPeer const* source=nullptr,std::optional<std::string_view> auth_user={})
        -> std::expected<std::optional<std::size_t>,UdpRouteError>;
    [[nodiscard]] auto udp_select(rules::RouteProgram const& policy,UdpDatagram const& packet,UdpPeer candidate,UdpPeer const* source=nullptr,std::optional<std::string_view> auth_user={})
        -> std::expected<UdpSelection,UdpRouteError>;
    [[nodiscard]] auto udp_preflight(rules::RouteProgram const& policy,UdpDatagram const& packet,UdpPeer const* source=nullptr,std::optional<std::string_view> auth_user={})
        -> std::expected<void,UdpRouteError>;
    [[nodiscard]] auto udp_route(rules::RouteProgram const& policy,UdpDatagram const& packet,UdpPeer candidate,UdpPeer const* source=nullptr,std::optional<std::string_view> auth_user={})
        -> std::expected<UdpPeer,UdpRouteError>;
    struct UdpSend { UdpPeer target; std::uint64_t token; };
    using UdpPrepareError=std::variant<UdpRouteError,Status>;
    [[nodiscard]] auto udp_prepare_send(UdpAssociation& association,rules::RouteProgram const& policy,
        UdpDatagram const& packet,UdpPeer candidate,std::optional<std::string_view> auth_user={}) -> std::expected<UdpSend,UdpPrepareError>;
}
