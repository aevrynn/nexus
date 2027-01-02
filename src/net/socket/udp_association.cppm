module;
#include "../../../include/nexus/protocol_proxy_request.h"
export module net.udp_association;
import std;
export import net.udp_socket;

export namespace net::associated_udp {
    enum class Status {
        incomplete, invalid_reserved, unsupported_address, invalid_address, unsupported_fragment, too_large,
        unauthorized_source, association_closed, target_capacity, send_in_progress, stale_send, token_exhausted
    };

    using DatagramCodec = nx_proxy_request_v1;

    // The payload borrows the input datagram.
    struct UdpDatagram {
        std::uint8_t family = 255;
        std::array<std::uint8_t, 255> address{};
        std::uint8_t address_length = 0;
        std::uint16_t port = 0;
        std::span<std::uint8_t const> data;
    };
    [[nodiscard]] auto parse_udp_datagram(DatagramCodec const&, std::span<std::uint8_t const>)
        noexcept -> std::expected<UdpDatagram, Status>;
    [[nodiscard]] auto encode_udp_header(DatagramCodec const&, UdpDatagram const&, std::span<std::uint8_t>)
        noexcept -> std::expected<std::size_t, Status>;
    [[nodiscard]] auto encode_udp_datagram_into(DatagramCodec const&, std::vector<std::uint8_t>&,
        UdpDatagram const&, std::size_t max_wire = 65527) -> std::expected<void, Status>;
    [[nodiscard]] auto encode_udp_datagram(DatagramCodec const&, UdpDatagram const&, std::size_t max_wire = 65527)
        -> std::expected<std::vector<std::uint8_t>, Status>;

    using UdpPeer = net::UdpEndpoint;
    // One TCP control connection owns this state. Callers normalize mapped
    // addresses before creation and admission, and serialize all operations.
    class UdpAssociation {
        struct Target {
            UdpPeer peer{}, replacement{};
            std::uint64_t pending=0, last_send=0;
            bool confirmed=false, replacing=false;
        };
        DatagramCodec const& codec_;
        UdpPeer peer_;
        std::array<Target,64> targets_{};
        std::size_t target_count_ = 0;
        std::uint64_t next_token_ = 1;
        bool closed_ = false, client_seen_ = false;
        explicit UdpAssociation(UdpPeer peer, DatagramCodec const& codec) : codec_(codec), peer_(peer) {}
    public:
        UdpAssociation(UdpAssociation const&) = delete;
        auto operator=(UdpAssociation const&) -> UdpAssociation& = delete;
        UdpAssociation(UdpAssociation&& other) noexcept
            : codec_(other.codec_), peer_(other.peer_), targets_(other.targets_), target_count_(other.target_count_), next_token_(other.next_token_),
              closed_(std::exchange(other.closed_,true)), client_seen_(other.client_seen_) {}
        auto operator=(UdpAssociation&&) -> UdpAssociation& = delete;
        // Hint address may be unspecified; any specified address must match the TCP peer.
        [[nodiscard]] static auto create(UdpPeer tcp_peer, UdpPeer hint, DatagramCodec const& codec) noexcept -> std::expected<UdpAssociation,Status>;
        // An unknown port is learned only after a complete, unfragmented packet parses.
        [[nodiscard]] auto admit(UdpPeer source, std::span<std::uint8_t const> input) noexcept -> std::expected<UdpDatagram,Status>;
        // Do not move while operations borrow this object. Reserve before an
        // asynchronous send; finish exactly once after completion.
        // At most one send per target is pending and at most 64 targets are retained.
        // At capacity, a successful new send replaces the least recently sent
        // non-pending target; failure preserves its previous authorization.
        [[nodiscard]] auto begin_send(UdpPeer target) noexcept -> std::expected<std::uint64_t,Status>;
        [[nodiscard]] auto finish_send(std::uint64_t token, bool success) noexcept -> std::expected<void,Status>;
        [[nodiscard]] auto accepts_reply(UdpPeer source) const noexcept -> bool;
        // Available only after a client datagram has passed admission, even if
        // a port was supplied in the request. Closed associations have no peer.
        [[nodiscard]] auto client_peer() const noexcept -> std::optional<UdpPeer> {
            if (closed_ || !client_seen_) return {};
            return peer_;
        }
        [[nodiscard]] auto codec() const noexcept -> DatagramCodec const& { return codec_; }
        [[nodiscard]] auto closed() const noexcept -> bool { return closed_; }
        auto close() noexcept -> void { closed_=true; }
    };
}
