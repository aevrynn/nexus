export module plugin.tailscale.peer_relay;
import std;
import plugin.tailscale.framing;
import plugin.tailscale.services;

export namespace tailscale::peer_relay {
    inline constexpr std::uint8_t bind_request=0x04, bind_challenge=0x05, bind_answer=0x06, invitation=0x07;
    inline constexpr std::uint8_t allocate=0x08, allocated=0x09;
    inline constexpr std::size_t header_size=8, bind_size=74;
    inline constexpr std::size_t offer_size=124, address_size=18, max_addresses=8;
    inline constexpr std::uint8_t disco_packet=0x11, wireguard_packet=0x12;
    inline constexpr std::uint32_t max_vni=0xffffff;
    using Clock=std::chrono::steady_clock;

    template<std::unsigned_integral T>
    auto read(std::uint8_t const* data) noexcept -> T {
        T value{};
        for (std::size_t i=0;i<sizeof(T);++i) value=static_cast<T>((value<<8)|data[i]);
        return value;
    }
    template<std::unsigned_integral T>
    auto write(std::uint8_t* data,T value) noexcept -> void {
        for (std::size_t i=sizeof(T);i>0;--i) {
            data[i-1]=static_cast<std::uint8_t>(value);
            value>>=8;
        }
    }
    struct Header {
        std::uint32_t vni;
        std::uint8_t protocol;
        bool control;
    };
    struct Target {
        SocketAddress address;
        std::uint32_t vni;
    };
    inline auto decode_header(Bytes bytes) noexcept -> std::optional<Header> {
        if (bytes.size()<=header_size || bytes[0] || (bytes[1]&0x7f) || bytes[2]!=0x7a || bytes[7] ||
            (bytes[3]!=disco_packet && bytes[3]!=wireguard_packet) ||
            (bytes[1] && bytes[3]!=disco_packet)) return {};
        return Header{read<std::uint32_t>(bytes.data()+4)>>8,bytes[3],bytes[1]!=0};
    }
    inline auto encode_header(std::uint8_t* out,Header value) noexcept -> void {
        out[0]=0;
        out[1]=value.control ? 0x80 : 0;
        out[2]=0x7a;
        out[3]=value.protocol;
        write(out+4,value.vni<<8);
    }

    struct Offer {
        Key server;
        std::uint64_t order;
        std::uint32_t vni;
        std::chrono::nanoseconds bind_timeout, idle_timeout;
        inplace_vector<SocketAddress,max_addresses> addresses;
    };
    // CallMeMaybeVia and the successful allocation reply share this body.
    inline auto decode_offer(Bytes body,Key const& local,Key const& peer) noexcept -> std::optional<Offer> {
        if (body.size()<offer_size+address_size || (body.size()-offer_size)%address_size ||
            (body.size()-offer_size)/address_size>max_addresses) return {};
        auto a=body.subspan(32,32);
        auto b=body.subspan(64,32);
        if ((!std::ranges::equal(a,local) || !std::ranges::equal(b,peer)) &&
            (!std::ranges::equal(a,peer) || !std::ranges::equal(b,local))) return {};
        Offer out{};
        std::ranges::copy(body.first(32),out.server.begin());
        if (out.server==local || out.server==peer || out.server==Key{}) return {};
        out.order=read<std::uint64_t>(body.data()+96);
        out.vni=read<std::uint32_t>(body.data()+104);
        auto bind=read<std::uint64_t>(body.data()+108);
        auto idle=read<std::uint64_t>(body.data()+116);
        if (out.vni>max_vni || !bind || !idle ||
            bind>std::uint64_t(std::numeric_limits<std::int64_t>::max()) ||
            idle>std::uint64_t(std::numeric_limits<std::int64_t>::max())) return {};
        out.bind_timeout=std::min(std::chrono::nanoseconds(bind),std::chrono::nanoseconds(std::chrono::seconds(30)));
        out.idle_timeout=std::min(std::chrono::nanoseconds(idle),std::chrono::nanoseconds(std::chrono::minutes(5)));
        for (auto pos=offer_size;pos<body.size();pos+=address_size) {
            SocketAddress address{};
            if (wire::disco_address(body.data()+pos,address_size,&address.family,address.address.data(),&address.port) &&
                !std::ranges::contains(out.addresses,address)) out.addresses.push_back(address);
        }
        if (out.addresses.empty()) return {};
        return out;
    }
    using Invitation=std::array<std::uint8_t,2+offer_size+max_addresses*address_size>;
    inline auto encode_invitation(Invitation& out,Offer const& offer,Key const& local,Key const& remote) noexcept -> Bytes {
        out[0]=invitation;
        out[1]=0;
        auto* body=out.data()+2;
        std::ranges::copy(offer.server,body);
        std::ranges::copy(local,body+32);
        std::ranges::copy(remote,body+64);
        write(body+96,offer.order);
        write(body+104,offer.vni);
        write(body+108,static_cast<std::uint64_t>(offer.bind_timeout.count()));
        write(body+116,static_cast<std::uint64_t>(offer.idle_timeout.count()));
        auto* end=body+offer_size;
        for (auto const& ep:offer.addresses) {
            if (!wire::disco_write_address(end,address_size,ep.family,ep.address.data(),ep.port)) return {};
            end+=address_size;
        }
        return {out.data(),end};
    }
    using Bind=std::array<std::uint8_t,bind_size>;
    inline auto encode_bind(Offer const& offer,Key const& remote,std::uint32_t generation) noexcept -> Bind {
        Bind out{bind_request,0};
        write(out.data()+2,offer.vni);
        write(out.data()+6,generation);
        std::ranges::copy(remote,out.begin()+10);
        return out;
    }
}
