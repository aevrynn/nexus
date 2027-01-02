module;
#include <string.h>
#include "../../../include/nexus/protocol_proxy_request.h"
module net.associated_udp_direct;
import std;
import rules;

namespace net::associated_udp {
    UdpDirect::~UdpDirect() { close(); }
    auto UdpDirect::close() noexcept -> void { closed_=true; socket_.close(); }
    auto UdpDirect::send(UdpDatagram const& packet,UdpPeer candidate,std::chrono::steady_clock::time_point deadline) -> std::expected<void,UdpDirectError> {
        if (closed_ || association_.closed()) {
            close(); return std::unexpected(UdpDirectError{Status::association_closed});
        }
        if(deadline!=std::chrono::steady_clock::time_point::max() && std::chrono::steady_clock::now()>=deadline)
            return std::unexpected(UdpDirectError{std::make_error_code(std::errc::timed_out)});
        auto prepared=udp_prepare_send(association_,policy_,packet,candidate,auth_user_);
        if (!prepared) return std::unexpected(std::visit([](auto value) -> UdpDirectError { return value; },prepared.error()));
        auto rollback=[&] { (void)association_.finish_send(prepared->token,false); };
        if(deadline!=std::chrono::steady_clock::time_point::max() && std::chrono::steady_clock::now()>=deadline) {
            rollback();return std::unexpected(UdpDirectError{std::make_error_code(std::errc::timed_out)});
        }
        auto sent=socket_.send(prepared->target,packet.data,deadline);
        if (!sent) { rollback(); return std::unexpected(UdpDirectError{sent.error()}); }
        auto committed=association_.finish_send(prepared->token,true);
        if (!committed) return std::unexpected(UdpDirectError{committed.error()});
        return {};
    }
    auto UdpDirect::send_selected(UdpDatagram const& packet,UdpPeer candidate,std::chrono::steady_clock::time_point deadline) -> std::expected<void,UdpDirectError> {
        if(closed_ || association_.closed()) {close();return std::unexpected(UdpDirectError{Status::association_closed});}
        if(deadline!=std::chrono::steady_clock::time_point::max() && std::chrono::steady_clock::now()>=deadline)
            return std::unexpected(UdpDirectError{std::make_error_code(std::errc::timed_out)});
        if(!association_.client_peer())return std::unexpected(UdpDirectError{Status::unauthorized_source});
        auto target=net::udp_validate_candidate(udp_target(packet),candidate);
        if(!target)return std::unexpected(UdpDirectError{target.error()});
        auto peer=*target;
        auto token=association_.begin_send(peer);
        if(!token)return std::unexpected(UdpDirectError{token.error()});
        auto sent=socket_.send(peer,packet.data,deadline);
        if(!sent) {(void)association_.finish_send(*token,false);return std::unexpected(UdpDirectError{sent.error()});}
        auto committed=association_.finish_send(*token,true);
        if(!committed)return std::unexpected(UdpDirectError{committed.error()});
        return {};
    }
    auto UdpDirect::poll(bool* consumed_packet) -> std::expected<std::optional<UdpDirectReply>,UdpDirectError> {
        if (consumed_packet) *consumed_packet=false;
        if (closed_ || association_.closed()) {
            close(); return std::unexpected(UdpDirectError{Status::association_closed});
        }
        std::array<std::uint8_t,65536> bytes;
        auto received=socket_.receive(bytes);
        if (!received) return std::unexpected(UdpDirectError{received.error()});
        if (!*received) return std::optional<UdpDirectReply>{};
        if (consumed_packet) *consumed_packet=true;
        auto const& pkt=**received;
        auto client=association_.client_peer();
        if (!pkt.valid || !client || !association_.accepts_reply(pkt.source))
            return std::optional<UdpDirectReply>{};
        auto const& source=pkt.source;
        UdpDatagram packet; packet.family=source.family;
        packet.address_length=source.family==4 ? 4 : 16; packet.port=source.port;
        std::copy_n(source.address.begin(),packet.address_length,packet.address.begin());
        packet.data=std::span(bytes).first(pkt.size);
        auto client_limit=client->family==4 ? std::size_t{65507} : std::size_t{65527};
        auto wire = encode_udp_datagram(association_.codec(), packet, client_limit);
        if (!wire) return std::optional<UdpDirectReply>{};
        return std::optional{UdpDirectReply{*client,std::move(*wire),packet.data.size()}};
    }
    auto UdpDirect::poll_into(std::span<std::uint8_t> wire_buffer,bool* consumed_packet)
        -> std::expected<std::optional<UdpDirectPacketView>,UdpDirectError> {
        if (consumed_packet) *consumed_packet=false;
        if (closed_ || association_.closed()) {
            close(); return std::unexpected(UdpDirectError{Status::association_closed});
        }
        auto const headroom = association_.codec().datagram_headroom;
        if (wire_buffer.size()<headroom + 65536)
            return std::unexpected(UdpDirectError{std::make_error_code(std::errc::invalid_argument)});
        auto received=socket_.receive(wire_buffer.subspan(headroom, 65536));
        if (!received) return std::unexpected(received.error());
        if (!*received) return std::optional<UdpDirectPacketView>{};
        if (consumed_packet) *consumed_packet=true;
        auto const& pkt=**received;
        auto client=association_.client_peer();
        if (!pkt.valid || !client || !association_.accepts_reply(pkt.source))
            return std::optional<UdpDirectPacketView>{};
        auto const& source = pkt.source;
        UdpDatagram packet;
        packet.family = source.family;
        packet.address_length = source.family == 4 ? 4 : 16;
        packet.port = source.port;
        std::copy_n(source.address.begin(), packet.address_length, packet.address.begin());
        auto size = encode_udp_header(association_.codec(), packet, wire_buffer.first(headroom));
        auto const client_limit = client->family == 4 ? std::size_t{65507} : std::size_t{65527};
        if (!size || pkt.size + *size > client_limit) return std::optional<UdpDirectPacketView>{};
        auto const start = headroom - *size;
        if (start) std::memmove(wire_buffer.data() + start, wire_buffer.data(), *size);
        return UdpDirectPacketView{*client, wire_buffer.subspan(start, *size + pkt.size), pkt.size};
    }
}
