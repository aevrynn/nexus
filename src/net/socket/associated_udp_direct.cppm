export module net.associated_udp_direct;
export import net.associated_udp_route;
export import net.udp_socket;
import rules;
import std;
import capy;
import corosio;
import net.udp_dial;
import platform.socket_options;

export namespace net::associated_udp {
    using UdpDirectError = std::variant<UdpRouteError,Status,std::error_code>;
    struct UdpDirectReply { UdpPeer client; std::vector<std::uint8_t> wire; std::size_t payload_size; std::size_t outbound=0; };
    struct UdpDirectPacketView { UdpPeer client; std::span<std::uint8_t const> wire; std::size_t payload_size; };
    using UdpSocket = net::UdpDialSockets;
    // Linux nonblocking single-owner socket. Association and policy outlive it.
    // Caller serializes access, drives poll, and closes it with the control session.
    // If the association was closed first, the next send/poll also closes the socket.
    class UdpDirect {
        UdpAssociation& association_;
        rules::RouteProgram const& policy_;
        std::optional<std::string_view> auth_user_;
        UdpSocket socket_;
        bool closed_ = false;
    public:
        UdpDirect(UdpAssociation& association, rules::RouteProgram const& policy,std::optional<std::string_view> auth_user={},platform::SocketBinding const* binding=nullptr) noexcept
            : association_(association), policy_(policy), auth_user_(auth_user),socket_(binding) {}
        ~UdpDirect();
        UdpDirect(UdpDirect const&)=delete;
        auto operator=(UdpDirect const&) -> UdpDirect& = delete;
        [[nodiscard]] auto send(UdpDatagram const& packet,UdpPeer candidate,
            std::chrono::steady_clock::time_point deadline=std::chrono::steady_clock::time_point::max()) -> std::expected<void,UdpDirectError>;
        [[nodiscard]] auto needs_protection(UdpPeer const& target) const noexcept -> bool {
            return socket_.needs_protection(target);
        }
        // The ingress writer owns the authorization token until completion.
        [[nodiscard]] auto send_protected(corosio::io_context& ctx,UdpPeer peer,std::span<std::uint8_t const> data,
            platform::SocketDeadline deadline,net::UdpDialSockets::SendGuard current,void* owner) {
            return socket_.send_protected(ctx,peer,data,deadline,current,owner);
        }
        // Selected direct route: still validates the target and commits reply
        // authorization only after the datagram has been sent successfully.
        [[nodiscard]] auto send_selected(UdpDatagram const& packet,UdpPeer candidate,
            std::chrono::steady_clock::time_point deadline=std::chrono::steady_clock::time_point::max()) -> std::expected<void,UdpDirectError>;
        // One received datagram per call; unauthorized or oversized replies are discarded.
        // If supplied, consumed reports whether a datagram was removed from the socket.
        [[nodiscard]] auto poll(bool* consumed=nullptr) -> std::expected<std::optional<UdpDirectReply>,UdpDirectError>;
        // Single-recvfrom zero-allocation reply receive into a caller buffer of at least the codec headroom plus 65536 bytes.
        [[nodiscard]] auto poll_into(std::span<std::uint8_t> wire_buffer,bool* consumed=nullptr)
            -> std::expected<std::optional<UdpDirectPacketView>,UdpDirectError>;
        auto close() noexcept -> void;
        [[nodiscard]] auto native_handles() const noexcept -> std::array<int,2> { return socket_.native_handles(); }
    };
}
