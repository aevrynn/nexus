module packet.mux;
import std;

namespace packet {
    namespace {
        // Only point-to-point flows can be delivered by the TUN transport.
        auto group_v4(std::uint8_t const* ip) noexcept -> bool {
            return (ip[0]&0xf0)==0xe0 ||
                (ip[0]==255 && ip[1]==255 && ip[2]==255 && ip[3]==255);
        }
        auto group_v6(std::uint8_t const* ip) noexcept -> bool {
            return ip[0]==0xff || (ip[10]==0xff && ip[11]==0xff &&
                std::all_of(ip,ip+10,[](auto byte){return byte==0;}) && group_v4(ip+12));
        }
    }

    auto MemorySwitch::step() -> std::expected<SwitchStep, DeviceError> {
        SwitchStep result;
        if (!input_) {
            auto received = external_.receive(Side::second);
            if (!received) return std::unexpected(received.error());
            if (*received) {
                result.input = true;
                auto& bytes = **received;
                bool const v4 = bytes.size() >= 20 && (bytes[0] >> 4) == 4 &&
                    !group_v4(bytes.data()+16) && !group_v4(bytes.data()+12);
                bool tcp = v4 && bytes[9] == 6;
                bool udp4 = v4 && bytes[9] == 17;
                bool icmp4 = pass_icmp_ && v4 && bytes.size() >= 28 && bytes[9] == 1;
                bool tcp6 = false, udp6 = false, icmp6 = false;
                if (bytes.size() >= 40 && (bytes[0] >> 4) == 6 &&
                    !group_v6(bytes.data()+24) && !group_v6(bytes.data()+8)) {
                    auto next = bytes[6]; std::size_t offset = 40;
                    // Only locate the upper-layer protocol; its parser validates the chain.
                    for (int count=0; count<2 && (next==0 || next==60); ++count) {
                        if (bytes.size()-offset<2) break;
                        auto length=(static_cast<std::size_t>(bytes[offset+1])+1)*8;
                        if (length>bytes.size()-offset) break;
                        next=bytes[offset]; offset+=length;
                    }
                    tcp6 = tcp6_ && next==6;
                    udp6 = next==17 || next==0 || next==60 ||
                        (udp_fragments_ && next==44 && parse_udp6_fragment(bytes));
                    icmp6 = pass_icmp_ && next==58;
                }
                if (!tcp && !tcp6 && !udp4 && !udp6 && !icmp4 && !icmp6) result.rejected = SwitchReject::unsupported_packet;
                else { input_route_ = tcp ? 0 : tcp6 ? 2 : 1; input_ = std::move(bytes); }
            }
        }
        if (input_) {
            try {
                auto sent = (input_route_ == 0 ? tcp_ : input_route_ == 1 ? udp_ : *tcp6_).send_owned(Side::first, std::move(*input_));
                if (sent) { input_.reset(); result.input_delivered = true; }
                else if (sent.error() == DeviceError::queue_full) result.input_backpressured = true;
                else { result.input_error = sent.error(); input_.reset(); }
            } catch (std::bad_alloc const&) { result.input_backpressured = true; }
        }
        if (!output_) {
            auto take = [&](MemoryLink& link) -> std::expected<bool, DeviceError> {
                auto received = link.receive_packet(Side::first);
                if (!received) return std::unexpected(received.error());
                if (!*received) return false;
                output_ = std::move(**received); return true;
            };
            auto count = tcp6_ ? 3u : 2u;
            for (std::size_t i = 0; i < count; ++i) {
                auto route = (next_output_ + i) % count;
                auto received = take(route == 0 ? tcp_ : route == 1 ? udp_ : *tcp6_);
                if (!received) return std::unexpected(received.error());
                if (*received) { next_output_ = (route + 1) % count; break; }
            }
        }
        if (output_) {
            try {
                auto sent = external_.send_owned(Side::second, std::move(output_->bytes), output_->kind, output_->flow_id, output_->generation);
                if (sent) { output_.reset(); result.output_delivered = true; }
                else if (sent.error() == DeviceError::queue_full) result.output_backpressured = true;
                else { result.output_error = sent.error(); if (sent.error() == DeviceError::packet_too_large) output_.reset(); }
            } catch (std::bad_alloc const&) { result.output_backpressured = true; }
        }
        return result;
    }
}
