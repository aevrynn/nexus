#pragma once
#include "../../include/nexus/protocol_packet_stream.h"

namespace xudp_fixture {
    using Address = net::ProxyAddress;
    using Family = net::ProxyAddressFamily;
    using nexus::vless::xudp::Packet;
    using nexus::vless::xudp::Kind;
    using Wire = std::vector<std::uint8_t>;

    // Association framing is independent of the VLESS handshake.
    inline constexpr auto codec = nexus::vless::xudp::Association::table(
        [](void const*, void const*) -> std::uint32_t { return NX_ASSOC_SHARED; });
    inline auto transport() -> net::PacketTransport {
        return net::PacketTransport::plugin(codec, nullptr);
    }

    struct Frame {
        std::uint16_t session;
        Kind kind;
        bool has_data = false, error = false;
        std::optional<Address> address{};
        std::uint64_t handover{};
        net::PacketInput payload{};
    };
    inline auto encode_into(Wire& output, Frame const& frame) -> bool {
        auto const& address = frame.address;
        if ((frame.kind == Kind::open && !address) ||
            (frame.handover && (!frame.has_data || frame.kind != Kind::open)) ||
            (address && !net::valid_proxy_address(*address))) return false;
        Packet packet{frame.session, frame.kind, frame.has_data, frame.error, {}, frame.handover};
        if (address) {
            auto family = address->family == Family::ipv4 ? nexus::vless::Family::ipv4 :
                address->family == Family::ipv6 ? nexus::vless::Family::ipv6 : nexus::vless::Family::domain;
            packet.target = nexus::vless::Address{family, address->port, std::span(address->bytes).first(address->length)};
        }
        output.resize(codec.headroom + frame.payload.size());
        std::ranges::copy(frame.payload, output.begin() + codec.headroom);
        nx_buffer wire{output.data(), output.size(), codec.headroom, frame.payload.size()};
        if (!packet.prepend(wire)) return false;
        output.erase(output.begin(), output.begin() + wire.offset);
        return true;
    }
    inline auto encode(Frame const& frame) -> std::optional<Wire> {
        Wire output;
        if (!encode_into(output, frame)) return {};
        return output;
    }
    struct Decoded {
        Packet packet;
        net::PacketInput payload;
        std::size_t consumed;
        auto address() const -> std::optional<Address> {
            if (!packet.target) return {};
            nx_destination peer{};
            nexus::vless::assign(peer, *packet.target);
            return net::packet_address(peer);
        }
    };
    inline auto parse(net::PacketInput bytes) -> std::expected<Decoded, nexus::vless::Error> {
        std::size_t required{};
        auto packet = Packet::parse(bytes, required);
        if (!packet) return std::unexpected(packet.error());
        return Decoded{*packet, bytes.subspan(packet->offset, packet->size), required};
    }
    inline auto feed(net::PacketCodec& state, Frame const& frame) -> std::optional<net::PacketEvent> {
        auto wire = encode(frame);
        if (!wire) return {};
        net::PacketInput bytes(*wire);
        auto event = state.receive(bytes);
        if (!event || !*event || !bytes.empty()) return {};
        // Only event metadata survives the temporary fixture's lifetime.
        (**event).payload = {};
        return *event;
    }
}
