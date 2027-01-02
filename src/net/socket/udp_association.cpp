module;
#include "../../../include/nexus/protocol_proxy_request.h"
module net.udp_association;
import std;

namespace net::associated_udp {
    auto parse_udp_datagram(DatagramCodec const& codec, std::span<std::uint8_t const> input)
        noexcept -> std::expected<UdpDatagram, Status> {
        nx_destination target;
        std::size_t offset = 0;
        auto status = codec.datagram_receive(input.data(), input.size(), &target, &offset);
        switch (status) {
        case NX_READY: break;
        case NX_PROXY_DATAGRAM_INCOMPLETE: return std::unexpected(Status::incomplete);
        case NX_PROXY_DATAGRAM_INVALID_HEADER: return std::unexpected(Status::invalid_reserved);
        case NX_PROXY_DATAGRAM_UNSUPPORTED_FRAGMENT: return std::unexpected(Status::unsupported_fragment);
        case NX_PROXY_DATAGRAM_UNSUPPORTED_ADDRESS: return std::unexpected(Status::unsupported_address);
        default: return std::unexpected(Status::invalid_address);
        }
        if (offset > input.size() || target.network != NX_UDP) return std::unexpected(Status::invalid_address);
        UdpDatagram packet;
        if (!((target.family == 4 && target.length == 4) || (target.family == 6 && target.length == 16) ||
              (!target.family && target.length))) return std::unexpected(Status::invalid_address);
        packet.family = target.family;
        packet.address_length = target.length;
        packet.port = target.port;
        std::copy_n(target.host, target.length, packet.address.begin());
        packet.data = input.subspan(offset);
        return packet;
    }

    auto encode_udp_header(DatagramCodec const& codec, UdpDatagram const& packet, std::span<std::uint8_t> output)
        noexcept -> std::expected<std::size_t, Status> {
        nx_destination target;
        target.network = NX_UDP;
        if (packet.family != 0 && packet.family != 4 && packet.family != 6)
            return std::unexpected(Status::unsupported_address);
        target.family = packet.family;
        target.length = packet.address_length;
        target.port = packet.port;
        std::copy_n(packet.address.begin(), packet.address_length, target.host);
        auto const n = codec.datagram_header(&target, output.data(), output.size());
        if (!n || n > output.size()) return std::unexpected(Status::invalid_address);
        return n;
    }

    auto encode_udp_datagram_into(DatagramCodec const& codec, std::vector<std::uint8_t>& wire,
        UdpDatagram const& packet, std::size_t max_wire) -> std::expected<void, Status> {
        std::array<std::uint8_t, NX_PROXY_REQUEST_MAX> header;
        auto const size = encode_udp_header(codec, packet, std::span(header).first(codec.datagram_headroom));
        if (!size) return std::unexpected(size.error());
        if (*size > max_wire || packet.data.size() > max_wire - *size) return std::unexpected(Status::too_large);
        wire.clear();
        wire.reserve(*size + packet.data.size());
        wire.insert(wire.end(), header.begin(), header.begin() + static_cast<std::ptrdiff_t>(*size));
        wire.insert(wire.end(), packet.data.begin(), packet.data.end());
        return {};
    }

    auto encode_udp_datagram(DatagramCodec const& codec, UdpDatagram const& packet, std::size_t max_wire)
        -> std::expected<std::vector<std::uint8_t>, Status> {
        std::vector<std::uint8_t> wire;
        if (auto result = encode_udp_datagram_into(codec, wire, packet, max_wire); !result)
            return std::unexpected(result.error());
        return wire;
    }

    namespace {
        auto valid_peer(UdpPeer const& peer) noexcept -> bool {
            if (peer.family==6) return true;
            return peer.family==4 && std::ranges::all_of(std::span(peer.address).subspan(4), [](auto byte) { return byte==0; });
        }
        auto unspecified(UdpPeer const& peer) noexcept -> bool {
            return std::ranges::all_of(peer.address, [](auto byte) { return byte==0; });
        }
    }
    auto UdpAssociation::create(UdpPeer tcp_peer, UdpPeer hint, DatagramCodec const& codec) noexcept -> std::expected<UdpAssociation,Status> {
        if (!codec.datagram_headroom || !codec.datagram_receive || !codec.datagram_header || !valid_peer(tcp_peer) || !valid_peer(hint) || unspecified(tcp_peer)) return std::unexpected(Status::invalid_address);
        if (!unspecified(hint) && (hint.family!=tcp_peer.family || hint.address!=tcp_peer.address))
            return std::unexpected(Status::unauthorized_source);
        tcp_peer.port=hint.port;
        return UdpAssociation(tcp_peer, codec);
    }
    auto UdpAssociation::admit(UdpPeer source, std::span<std::uint8_t const> input) noexcept -> std::expected<UdpDatagram,Status> {
        if (closed_) return std::unexpected(Status::association_closed);
        if (!valid_peer(source) || !source.port || source.family!=peer_.family || source.address!=peer_.address ||
            (peer_.port && source.port!=peer_.port)) return std::unexpected(Status::unauthorized_source);
        auto packet=parse_udp_datagram(codec_, input);
        if (!packet) return std::unexpected(packet.error());
        if (!peer_.port) peer_.port=source.port;
        client_seen_=true;
        return packet;
    }
    auto UdpAssociation::begin_send(UdpPeer target) noexcept -> std::expected<std::uint64_t,Status> {
        if (closed_) return std::unexpected(Status::association_closed);
        if (!valid_peer(target) || unspecified(target) || !target.port) return std::unexpected(Status::invalid_address);
        auto end=targets_.begin()+target_count_;
        auto it=std::find_if(targets_.begin(),end,[&](auto const& item) { return item.peer==target; });
        if (it!=end && it->pending) return std::unexpected(Status::send_in_progress);
        if (it==end && std::find_if(targets_.begin(),end,[&](auto const& item) {
                return item.replacing && item.replacement==target;
            })!=end) return std::unexpected(Status::send_in_progress);
        if (!next_token_) return std::unexpected(Status::token_exhausted);
        if (it==end && target_count_==targets_.size()) {
            for (auto candidate=targets_.begin();candidate!=end;++candidate)
                if (candidate->confirmed && !candidate->pending && (it==end || candidate->last_send<it->last_send)) it=candidate;
            if (it==end) return std::unexpected(Status::target_capacity);
            it->replacement=target; it->replacing=true;
        } else if (it==end) { it=targets_.begin()+target_count_++; *it=Target{target}; }
        it->pending=next_token_++;
        return it->pending;
    }
    auto UdpAssociation::finish_send(std::uint64_t token, bool success) noexcept -> std::expected<void,Status> {
        if (closed_) return std::unexpected(Status::association_closed);
        auto end=targets_.begin()+target_count_;
        auto it=std::find_if(targets_.begin(),end,[&](auto const& item) { return token && item.pending==token; });
        if (it==end) return std::unexpected(Status::stale_send);
        it->pending=0;
        if (it->replacing) {
            if (success) { it->peer=it->replacement; it->last_send=token; }
            it->replacement={}; it->replacing=false;
        } else if (success) { it->confirmed=true; it->last_send=token; }
        else if (!it->confirmed) { *it=targets_[--target_count_]; targets_[target_count_]=Target{}; }
        return {};
    }
    auto UdpAssociation::accepts_reply(UdpPeer source) const noexcept -> bool {
        if (closed_) return false;
        auto end=targets_.begin()+target_count_;
        return std::find_if(targets_.begin(),end,[&](auto const& item) { return item.confirmed && item.peer==source; })!=end;
    }
}
