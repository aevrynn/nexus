module;
#include "../../../include/nexus/protocol_packet_stream.h"
module net.datagram_frame;
import std;

namespace net {
    auto PacketPreface::write(PacketPrefaceTable const& api, ProxyAddress const& address, bool connected) noexcept
        -> std::span<std::uint8_t const> {
        if (!valid_proxy_address(address)) return {};
        nx_destination destination{.network = NX_UDP,
            .family = static_cast<std::uint8_t>(address.family == ProxyAddressFamily::ipv4 ? 4 :
                                               address.family == ProxyAddressFamily::ipv6 ? 6 : 0),
            .length = address.length, .port = address.port};
        std::memcpy(destination.host, address.bytes.data(), address.length);
        auto count = api.write(&destination, connected, bytes.data(), bytes.size());
        if (count > bytes.size()) return {};
        return std::span<std::uint8_t const>(bytes).first(count);
    }

    auto PacketPreface::read(PacketPrefaceTable const& api, std::span<std::uint8_t const>& input) noexcept -> DatagramStatus {
        auto prefix = input.first(std::min(bytes.size() - size, input.size()));
        auto available = prefix;
        if (size) {
            std::ranges::copy(prefix, bytes.begin() + size);
            available = std::span(bytes).first(size + prefix.size());
        }
        std::size_t consumed = 0;
        nx_destination target{};
        std::uint32_t mode = 0;
        auto status = api.read(available.data(), available.size(), &consumed, &target, &mode);
        if (status == NX_READ_PREFIX && available.size() < bytes.size()) {
            if (!size) std::ranges::copy(prefix, bytes.begin());
            size = available.size();
            input = {};
            return DatagramStatus::incomplete;
        }
        if (status != NX_READY || consumed <= size || consumed > available.size() || mode > 1 || target.network != NX_UDP)
            return DatagramStatus::invalid_frame;
        switch (target.family) {
            case 0: address.family = ProxyAddressFamily::domain; break;
            case 4: address.family = ProxyAddressFamily::ipv4; break;
            case 6: address.family = ProxyAddressFamily::ipv6; break;
            default: return DatagramStatus::invalid_address;
        }
        address.length = target.length;
        address.port = target.port;
        if (!valid_proxy_address(address)) return DatagramStatus::invalid_address;
        std::memcpy(address.bytes.data(), target.host, target.length);
        input = input.subspan(consumed - size);
        connected = mode != 0;
        return DatagramStatus::accepted;
    }

    auto valid_proxy_address(ProxyAddress const& address) noexcept -> bool {
        switch (address.family) {
        case ProxyAddressFamily::ipv4: return address.length==4;
        case ProxyAddressFamily::ipv6: return address.length==16;
        case ProxyAddressFamily::domain: return address.length!=0;
        }
        return false;
    }
    auto address_tags(AddressWire wire) noexcept -> std::array<std::uint8_t,3> {
        if (wire==AddressWire::socks) return {1,4,3};
        if (wire==AddressWire::packetaddr) return {1,2,0xff};
        return {0,1,2};
    }
    auto write_proxy_address(std::uint8_t* output,ProxyAddress const& address,AddressWire wire) noexcept -> std::size_t {
        auto tags=address_tags(wire);
        std::size_t pos=0;
        output[pos++]=address.family==ProxyAddressFamily::ipv4 ? tags[0] : address.family==ProxyAddressFamily::ipv6 ? tags[1] : tags[2];
        if (address.family==ProxyAddressFamily::domain) output[pos++]=address.length;
        std::memcpy(output+pos,address.bytes.data(),address.length);
        pos+=address.length;
        output[pos++]=static_cast<std::uint8_t>(address.port>>8);
        output[pos++]=static_cast<std::uint8_t>(address.port);
        return pos;
    }
    auto append_proxy_address(std::vector<std::uint8_t>& output,ProxyAddress const& address,AddressWire wire) -> bool {
        if (!valid_proxy_address(address) || (wire==AddressWire::packetaddr && address.family==ProxyAddressFamily::domain))
            return false;
        std::array<std::uint8_t,260> tmp;
        auto n=write_proxy_address(tmp.data(),address,wire);
        output.insert(output.end(),tmp.data(),tmp.data()+n);
        return true;
    }
    auto parse_proxy_address(std::span<std::uint8_t const> input,AddressWire wire) noexcept -> AddressResult {
        if (input.empty()) return {};
        auto tags=address_tags(wire);
        ProxyAddress address;
        std::size_t offset=1;
        if (input[0]==tags[0]) { address.family=ProxyAddressFamily::ipv4; address.length=4; }
        else if (input[0]==tags[1]) { address.family=ProxyAddressFamily::ipv6; address.length=16; }
        else if (wire!=AddressWire::packetaddr && input[0]==tags[2]) {
            address.family=ProxyAddressFamily::domain;
            if (input.size()<2) return {};
            address.length=input[1]; offset=2;
            if (!address.length) return {DatagramStatus::invalid_address};
        } else return {DatagramStatus::invalid_address};
        auto size=offset+address.length+2;
        if (input.size()<size) return {};
        std::copy_n(input.begin()+offset,address.length,address.bytes.begin());
        address.port=static_cast<std::uint16_t>((std::uint16_t(input[size-2])<<8)|input[size-1]);
        return {DatagramStatus::accepted,size,address};
    }
    namespace {
        auto write_frame(std::uint8_t* out, DatagramFraming framing, ProxyAddress const& address,
                         std::span<std::uint8_t const> payload) noexcept -> void {
            std::size_t pos=0;
            if (!framing.connected) pos+=write_proxy_address(out,address,framing.address);
            out[pos++]=static_cast<std::uint8_t>(payload.size()>>8); out[pos++]=static_cast<std::uint8_t>(payload.size());
            if (framing.crlf) { out[pos++]='\r'; out[pos++]='\n'; }
            if (!payload.empty()) std::memcpy(out+pos,payload.data(),payload.size());
        }
    }

    auto encode_datagram_into(std::vector<std::uint8_t>& output,DatagramFraming framing,ProxyAddress const& address,
        std::span<std::uint8_t const> payload) -> std::expected<void,DatagramStatus> {
        if (framing.address==AddressWire::packetaddr) {
            if (!valid_proxy_address(address) || address.family==ProxyAddressFamily::domain || !address.port)
                return std::unexpected(DatagramStatus::invalid_address);
            auto header_size=std::size_t{3}+address.length;
            if (payload.size()>65535-header_size) return std::unexpected(DatagramStatus::too_large);
            auto size=header_size+payload.size();
            output.resize(2+size);
            auto* out=output.data();
            out[0]=static_cast<std::uint8_t>(size>>8); out[1]=static_cast<std::uint8_t>(size);
            auto pos=std::size_t{2}+write_proxy_address(out+2,address,framing.address);
            if (!payload.empty()) std::memcpy(out+pos,payload.data(),payload.size());
            return {};
        }
        if ((!framing.connected && !valid_proxy_address(address))) return std::unexpected(DatagramStatus::invalid_address);
        if (payload.size()>65535) return std::unexpected(DatagramStatus::too_large);
        auto addr_size=framing.connected ? std::size_t{0} : (address.family==ProxyAddressFamily::domain ? std::size_t{4} : std::size_t{3})+address.length;
        auto total=addr_size+2+(framing.crlf ? 2 : 0)+payload.size();
        output.resize(total);
        auto* out=output.data();
        write_frame(out, framing, address, payload);
        return {};
    }
    auto encode_datagram(DatagramFraming framing,ProxyAddress const& address,std::span<std::uint8_t const> payload)
        -> std::expected<std::vector<std::uint8_t>,DatagramStatus> {
        std::vector<std::uint8_t> output;
        if (auto r=encode_datagram_into(output,framing,address,payload); !r) return std::unexpected(r.error());
        return output;
    }
    auto parse_datagram(DatagramFraming framing,ProxyAddress const& destination,std::span<std::uint8_t const> input) noexcept -> DatagramResult {
        std::size_t offset=0;
        auto target=destination;
        if (framing.address==AddressWire::packetaddr) {
            if (input.size()<2) return {};
            auto size=(std::size_t(input[0])<<8)|input[1];
            if (input.size()-2<size) return {};
            auto datagram=input.subspan(2,size);
            auto address=parse_proxy_address(datagram,framing.address);
            if (address.status!=DatagramStatus::accepted || !address.address.port)
                return {DatagramStatus::invalid_address};
            return {DatagramStatus::accepted,size+2,address.address,datagram.subspan(address.consumed)};
        }
        if (!framing.connected) {
            auto address=parse_proxy_address(input,framing.address);
            if (address.status!=DatagramStatus::accepted) return {address.status};
            target=address.address; offset=address.consumed;
        }
        if (input.size()-offset<(framing.crlf ? 4u : 2u)) return {};
        auto size=(std::size_t(input[offset])<<8)|input[offset+1]; offset+=2;
        if (framing.crlf) {
            if (input[offset]!='\r' || input[offset+1]!='\n') return {DatagramStatus::invalid_frame};
            offset+=2;
        }
        if (input.size()-offset<size) return {};
        return {DatagramStatus::accepted,offset+size,target,input.subspan(offset,size)};
    }
    auto DatagramDecoder::append_input(std::uint8_t const* src,std::size_t count) -> void {
        if (!count) return;
        auto needed=input_size_+count;
        if (needed>input_cap_) {
            auto next_cap=std::max(needed,input_cap_ ? input_cap_*2 : std::size_t{256});
            auto next=std::make_unique_for_overwrite<std::uint8_t[]>(next_cap);
            if (input_size_) std::memcpy(next.get(),input_.get(),input_size_);
            input_=std::move(next); input_cap_=next_cap;
        }
        std::memcpy(input_.get()+input_size_,src,count);
        input_size_+=count;
    }
    auto DatagramDecoder::next(std::span<std::uint8_t const> bytes) -> DatagramResult {
        if (at_boundary()) {
            auto parsed=parse_datagram(framing_,destination_,bytes);
            if (parsed.status==DatagramStatus::accepted && parsed.payload.size()<=max_payload_) return parsed;
        }
        return decode(bytes,false);
    }
    auto DatagramDecoder::feed(std::span<std::uint8_t const> bytes) -> DatagramFeed {
        auto result=decode(bytes,true);
        return {result.status,result.consumed};
    }
    // Shared reassembly maintains identical sticky errors, payload limits and
    // consumed lengths for both API modes. Only feed() keeps a ready packet.
    auto DatagramDecoder::decode(std::span<std::uint8_t const> bytes,bool retain) -> DatagramResult {
        if (closed_) return {DatagramStatus::closed,0};
        if (failure_!=DatagramStatus::incomplete) return {failure_,0};
        if (ready_ && retain) return {DatagramStatus::accepted,0};
        std::size_t consumed=0;
        auto packetaddr=framing_.address==AddressWire::packetaddr;
        auto trailer=framing_.crlf && !packetaddr ? 4u : 2u;
        while (!header_size_) {
            if (framing_.connected || packetaddr) header_size_=trailer;
            else if (input_size_) {
                auto tags=address_tags(framing_.address);
                if (input_[0]==tags[0]) header_size_=7+trailer;
                else if (input_[0]==tags[1]) header_size_=19+trailer;
                else if (input_[0]==tags[2] && input_size_>=2) {
                    if (!input_[1]) { failure_=DatagramStatus::invalid_address; return {failure_,consumed}; }
                    header_size_=2+input_[1]+2+trailer;
                } else if (input_[0]!=tags[2]) { failure_=DatagramStatus::invalid_address; return {failure_,consumed}; }
            }
            if (header_size_) break;
            if (consumed==bytes.size()) return {DatagramStatus::incomplete,consumed};
            append_input(bytes.data()+consumed,1); ++consumed;
        }
        auto copy=[&](std::size_t amount) {
            auto size=std::min(amount,bytes.size()-consumed);
            append_input(bytes.data()+consumed,size); consumed+=size;
        };
        if (input_size_<header_size_) copy(header_size_-input_size_);
        if (input_size_<header_size_) return {DatagramStatus::incomplete,consumed};
        if (!frame_size_) {
            if (trailer==4 && (input_[header_size_-2]!='\r' || input_[header_size_-1]!='\n')) {
                failure_=DatagramStatus::invalid_frame; return {failure_,consumed};
            }
            auto offset=header_size_-trailer;
            auto size=(std::size_t(input_[offset])<<8)|input_[offset+1];
            if (!packetaddr && size>max_payload_) { failure_=DatagramStatus::too_large; return {failure_,consumed}; }
            frame_size_=header_size_+size;
        }
        if (input_size_<frame_size_) copy(frame_size_-input_size_);
        if (input_size_<frame_size_) return {DatagramStatus::incomplete,consumed};
        auto parsed=parse_datagram(framing_,destination_,input_view());
        if (parsed.status!=DatagramStatus::accepted || parsed.consumed!=input_size_) {
            failure_=parsed.status==DatagramStatus::incomplete ? DatagramStatus::invalid_frame : parsed.status;
            return {failure_,consumed};
        }
        if (packetaddr && parsed.payload.size()>max_payload_) {
            failure_=DatagramStatus::too_large; return {failure_,consumed};
        }
        parsed.consumed=consumed;
        ready_=retain;
        if (!retain) input_size_=header_size_=frame_size_=0;
        return parsed;
    }
    auto DatagramDecoder::packet() const noexcept -> std::optional<DatagramResult> {
        if (!ready_ || closed_) return {};
        return parse_datagram(framing_,destination_,input_view());
    }
    auto DatagramDecoder::consume() noexcept -> bool {
        if (!ready_ || closed_) return false;
        input_size_=0; header_size_=frame_size_=0; ready_=false; return true;
    }
    auto DatagramDecoder::close() noexcept -> void { closed_=true; ready_=false; input_.reset(); input_size_=input_cap_=0; }
}
