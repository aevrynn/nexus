// Differential replay, wire compatibility and ownership checks for native SS UDP.
import std;
import net.principal_bytes;
import shadowsocks.identity;
import shadowsocks.key;
import shadowsocks.udp_cipher;
import shadowsocks.udp_client;
import shadowsocks.udp_dispatch;
import shadowsocks.udp_replay;

namespace {
    namespace ss=shadowsocks;
    using namespace std::chrono_literals;
    using Bytes=std::vector<std::uint8_t>;
    using Id=std::array<std::uint8_t,8>;
    using Clock=std::chrono::steady_clock;
    using ss::UdpDirection;
    using ss::CipherMethod;

    auto require(bool ok,std::string_view label) -> void {
        if (!ok) {
            std::cerr << "SS UDP failure: " << label << "\n";
            std::exit(1);
        }
    }

    auto replay_window() -> void {
        using enum ss::UdpReplayResult;
        constexpr std::size_t width=8192;
        static_assert(ss::UdpReplayWindow::width==width);
        // The original distance-indexed bitset serves as the reference model.
        ss::UdpReplayWindow window;
        std::bitset<width> reference;
        std::optional<std::uint64_t> high;
        auto feed=[&](std::uint64_t id) {
            auto expected=fresh;
            if (high && id<=*high) {
                auto age=*high-id;
                if (age>=width) expected=too_old;
                else if (reference[age]) expected=duplicate;
            }
            require(window.check(id)==expected && window.check(id)==expected,"speculative replay check");
            require(window.commit(id)==expected,"replay commit differs from reference");
            if (expected==fresh) {
                if (high && id>*high) reference<<=std::min<std::uint64_t>(width,id-*high);
                if (!high || id>*high) high=id;
                reference.set(*high-id);
                require(window.check(id)==duplicate,"fresh ID remains committed");
            }
        };
        for (std::uint64_t i=0;i<3*width;++i) feed(i);
        for (std::uint64_t gap : {1u,2u,63u,64u,65u,127u,8190u,8191u,8192u,8193u}) {
            feed(*high+gap);
            for (std::size_t age=0;age<=width;++age) feed(*high-age);
        }
        std::mt19937_64 rng(20221201);
        for (unsigned i=0;i<50000;++i) {
            auto r=rng();
            if (r%8==0) feed(*high+1+(r>>8)%10000);
            else if (r%3==0) feed(*high+1);
            else feed(*high-((r>>8)%(width+128)));
        }
        auto const last=std::numeric_limits<std::uint64_t>::max();
        feed(last-width); feed(last-65); feed(last); feed(last);
        feed(last-1); feed(last-width); feed(last-width+1); feed(0);
    }

    auto table_growth() -> void {
        ss::udp_detail::IntrusiveU64Table<ss::UdpReplayWindow> table;
        std::array<ss::UdpReplayWindow*,257> entries{};
        for (std::size_t i=0;i<entries.size();++i) {
            auto idx=table.emplace_front(i);
            entries[i]=&table.at(idx);
            require(entries[i]->commit(i)==ss::UdpReplayResult::fresh,"new replay slab");
        }
        for (std::size_t i=0;i<entries.size();i+=2) table.erase(*table.find(i));
        for (std::size_t i=0;i<entries.size();i+=2) {
            auto idx=table.emplace_back(i);
            require(table.at(idx).check(i)==ss::UdpReplayResult::fresh,"reused slot resets state");
        }
        for (std::size_t i=1;i<entries.size();i+=2) {
            auto idx=table.find(i);
            require(idx && &table.at(*idx)==entries[i] && entries[i]->check(i)==ss::UdpReplayResult::duplicate,
                "live replay state stable across slab growth and erase");
        }
    }

    auto wire_cases(CipherMethod method,std::size_t key_size) -> void {
        Bytes key(key_size,0x51);
        ss::UdpPskState state;
        require(state.reset(key,method).has_value(),"initialize UDP state");
        std::array<std::array<std::uint8_t,32>,1> identities{};
        identities.front().fill(0x36);
        for (auto direction : {UdpDirection::client,UdpDirection::server}) {
            bool const server=direction==UdpDirection::server;
            std::optional<Id> client=server ? std::optional{Id{9}} : std::nullopt;
            Bytes address{3,255};
            address.resize(257,'x');
            address.insert(address.end(),{0x01,0xbb});
            auto overhead=ss::udp_cipher_overhead(method)+(server ? 19 : 11)+address.size();
            auto maximum=65535-overhead;
            std::uint64_t packet_id=0;
            for (auto length : std::array<std::size_t,7>{0,1,63,1472,2049,12000,maximum}) {
                Bytes payload(length);
                for (std::size_t i=0;i<length;++i) payload[i]=static_cast<std::uint8_t>(i*37);
                Bytes padding(length==12000 ? 3500 : 0,0x2f);
                ss::UdpPacketView packet{{1},packet_id++,1000,client,address,payload};
                auto wire=ss::encode_udp_packet_view(state,direction,packet,padding);
                auto wire_size=overhead+padding.size()+length;
                require(wire && wire->size()==wire_size,"scatter encoded size");
                if (method==CipherMethod::aes) {
                    auto reference=ss::encode_udp_packet_view(key,direction,packet,padding,method);
                    require(reference && *reference==*wire,"AES wire differs from contiguous encoder");
                }
                Bytes tight(wire_size-ss::udp_cipher_overhead(method)),roomy(tight.size()+16);
                auto compact=ss::open_udp_into(state,*wire,tight);
                auto direct=ss::open_udp_into(state,*wire,roomy);
                require(compact && direct && compact->separate_header==direct->separate_header &&
                    compact->body.data()==tight.data() && direct->body.data()==roomy.data()+(method==CipherMethod::aes ? 0 : 16) &&
                    std::ranges::equal(compact->body,direct->body),"body-sized and header-sized scratch agree");
                auto opened=ss::decode_udp_packet(state,direction,*wire,1000,client);
                require(opened && opened->payload==payload && opened->address==address &&
                    opened->session_id==packet.session_id && opened->packet_id==packet.packet_id,"wire round trip");
                auto short_output=Bytes(wire_size-1,0xa5);
                auto short_result=ss::encode_udp_packet_into(state,direction,packet,padding,short_output);
                require(!short_result && short_result.error()==ss::UdpPacketError::invalid_length &&
                    std::ranges::all_of(short_output,[](auto b){return b==0xa5;}),"short output stays untouched");
                Bytes aliased(wire_size+1,0x81);
                std::ranges::copy(payload,aliased.begin()+3);
                packet.payload=std::span(aliased).subspan(3,length);
                auto written=ss::encode_udp_packet_into(state,direction,packet,padding,aliased);
                require(written && *written==wire_size && aliased.back()==0x81,"overlapping output bounds");
                auto roundtrip=ss::decode_udp_packet(state,direction,std::span(aliased).first(*written),1000,client);
                require(roundtrip && roundtrip->payload==payload && roundtrip->address==address,"overlapping input survives");
                wire->back()^=0x40;
                auto damaged=ss::decode_udp_packet(state,direction,*wire,1000,client);
                require(!damaged && damaged.error()==ss::UdpPacketError::authentication,"modified packet rejected");
            }
            Bytes too_big(maximum+1);
            ss::UdpPacketView oversized{{1},packet_id,1000,client,address,too_big};
            auto rejected=ss::encode_udp_packet_view(state,direction,oversized,{});
            require(!rejected && rejected.error()==ss::UdpPacketError::invalid_length,"oversized packet rejected");
        }
        if (method!=CipherMethod::aes) return;
        Bytes address{1,127,0,0,1,0,53},payload(4096,0x5a);
        ss::UdpServerSessions sessions(4);
        for (std::uint64_t i=0;i<2;++i) {
            ss::UdpPacketView packet{{7},i,1000,{},address,payload};
            auto wire=ss::encode_udp_packet_view(state,UdpDirection::client,packet,{},nullptr,identities);
            auto reference=ss::encode_udp_packet_view(key,UdpDirection::client,packet,{},method,identities);
            require(wire && reference && *reference==*wire,"identity framing agrees with contiguous encoder");
            auto identity=ss::open_udp_identity(std::span(identities.front()).first(key_size),*wire);
            require(identity && identity->user_hash==ss::identity_hash(key),"identity block");
            auto accepted=sessions.receive(key,std::span(*wire).subspan(32),{4,{127,0,0,1},3333},{},1000,
                {.identity=ss::UdpRequestIdentity{identity->header,"user"}});
            require(accepted && accepted->new_session==(i==0) && accepted->packet.payload==payload,"identity session lookup");
        }
    }

    auto reply_cases(CipherMethod method,std::size_t key_size,std::uint8_t family) -> void {
        Bytes key(key_size,0x74),address{1,127,0,0,1,1,187},payload(1400,0x31);
        ss::UdpServerSessions sessions(0,method);
        auto const now=Clock::time_point{};
        ss::UdpPeer peer{family,{127,0,0,1},12000,3};
        ss::UdpPeer source{4,{127,0,0,1},443};
        if (family==6) {
            peer.address={};
            peer.address.back()=1;
            source={6,peer.address,443};
        }
        ss::UdpClientSession client(key,Id{1},4,method);
        auto request=client.request(address,payload,{},now,1000);
        require(request.has_value(),"client encode");
        auto accepted=sessions.receive(key,*request,peer,now,1000,{.listener_generation=5});
        require(accepted && accepted->new_session,"new session");
        ss::UdpSessionHandle handle{Id{1},accepted->generation,&sessions};
        require(!sessions.reserve_bytes(handle,6,true,payload.size(),now) &&
            sessions.reserve_bytes(handle,5,true,payload.size(),now).has_value(),"listener quota ownership");
        require(!sessions.retire(handle,now,6) && sessions.current(handle,5),"stale retire leaves session active");
        auto replay=sessions.receive(key,*request,peer,now,1000,{.listener_generation=5});
        require(!replay && replay.error()==ss::UdpSessionError::duplicate,"cached replay rejected");
        ss::UdpResponse output;
        auto send=[&](std::span<std::uint8_t const> data) {
            return sessions.response_from(output,key,handle.id,source,data,now,1000,5);
        };
        auto stale=sessions.response_from(output,key,handle.id,source,payload,now,1000,6);
        require(!stale && stale.error()==ss::UdpSessionError::missing,"old listener cannot encode new generation");
        auto valid_port=std::exchange(source.port,0);
        auto invalid=send(payload);
        require(!invalid && invalid.error()==ss::UdpSessionError::invalid_peer,"invalid source rejected");
        source.port=valid_port;
        auto ready=send(payload);
        require(ready && *ready && output.peer==peer && output.payload_size==payload.size(),"first reply");
        auto initial=client.receive(output.wire,now,1000);
        require(initial && initial->payload==payload && initial->packet_id==0,"first client receive");
        auto ptr=output.wire.data();
        payload.resize(24);
        ready=send(payload);
        require(ready && *ready && output.wire.data()==ptr,"steady-state send reuses wire allocation");
        auto queued=std::move(output);
        auto held=queued.wire;
        payload.assign(8192,0x72);
        ready=send(payload);
        require(ready && *ready && queued.wire==held && queued.wire.data()!=output.wire.data(),"queued send owns its bytes");
        auto later=client.receive(output.wire,now,1000);
        auto earlier=client.receive(queued.wire,now,1000);
        require(later && later->payload==payload && earlier && earlier->payload==Bytes(24,0x31),
            "out-of-order delivery preserves both payloads");
        auto const limit=family==4 ? 65507u : 65527u;
        auto const max_payload=limit-ss::udp_cipher_overhead(method)-19-(family==4 ? 7 : 19);
        payload.resize(max_payload+1);
        ready=send(payload);
        require(ready && !*ready,"reply one byte over IP limit dropped");
        payload.pop_back();
        ready=send(payload);
        require(ready && *ready && output.wire.size()==limit,"largest legal IP reply accepted");
        auto maximum=client.receive(output.wire,now,1000);
        require(maximum && maximum->payload==payload && maximum->packet_id==3,"drop consumes no response ID");
        auto previous=output.wire;
        ready=send(std::span(output.wire).first(128));
        auto recycled=client.receive(output.wire,now,1000);
        require(ready && *ready && recycled && std::ranges::equal(recycled->payload,std::span(previous).first(128)),
            "a forwarded slice survives reuse of the output buffer");
        require(sessions.retire(handle,now,5) && !sessions.current(handle),"retire current handle");
        require(!sessions.reserve_bytes(handle,5,false,1,now),"retired session cannot reserve bytes");
        auto removed=sessions.expire(now+62s,1062,5);
        require(removed && *removed==std::vector<Id>{handle.id} && sessions.size()==0,"expire retired session");
    }

    auto client_cases(CipherMethod method,std::size_t size) -> void {
        using enum ss::UdpClientError;
        auto now=Clock::time_point{};
        Id client_id{0x7f,0x7f};
        Bytes key(size,0x47),address{3,1,'a',1,187},payload(1200,0x55);
        ss::UdpClientSession client(key,client_id,17,method);
        auto wire=client.request(address,payload,{},now,1000);
        require(wire.has_value(),"initial client request");
        auto storage=wire->data();
        payload.resize(123);
        wire=client.request(address,payload,{},now,1000,{},std::move(*wire));
        require(wire && wire->data()==storage,"recycle completed request storage");
        auto opened=ss::decode_udp_packet(key,UdpDirection::client,*wire,1000,{},method);
        require(opened && opened->packet_id==1 && opened->address==address && opened->payload==payload,
            "reused request has new packet ID and size");
        auto response=[&](std::uint64_t server,std::uint64_t id) {
            auto sid=ss::udp_detail::u64_to_id(server);
            ss::UdpPacketView view{sid,id,1000,client_id,address,payload};
            auto encoded=ss::encode_udp_packet_view(key,UdpDirection::server,view,{},method);
            require(encoded.has_value(),"encode rotated server response");
            return std::move(*encoded);
        };
        ss::UdpPacketBuffer scratch;
        ss::UdpPacketView collision{client_id,2,1000,client_id,address,payload};
        require(ss::encode_udp_packet_view(key,UdpDirection::server,collision,{},method)==
            std::unexpected(ss::UdpPacketError::invalid_session),"reject matching server and client IDs");
        ss::UdpClientSession disabled(key,client_id,0,method);
        require(disabled.receive_view(scratch,response(0,2),now,1000)==std::unexpected(full),"zero server limit");
        auto damaged=response(99,2);
        damaged.back()^=1;
        require(client.receive_view(scratch,damaged,now,1000)==std::unexpected(packet),"invalid response takes no slot");
        ss::UdpPacket saved;
        for (std::uint64_t server=0;server<17;++server) {
            payload.assign(server==1 ? 32768 : server==2 ? 64000 : 128,static_cast<std::uint8_t>(server));
            auto received=client.receive_view(scratch,response(server,2),now,1000);
            require(received && received->packet_id==2 && std::ranges::equal(received->payload,payload) &&
                std::ranges::equal(received->address,address),"server rotation and scratch growth");
            if (server==1) saved=received->own();
        }
        require(saved.payload==Bytes(32768,1) && saved.address==address,"owned response survives scratch reuse");
        require(client.receive_view(scratch,response(17,2),now,1000)==std::unexpected(full),"rotated server limit");
        for (auto server : {0u,16u,1u,8u}) {
            auto late=response(server,1);
            require(client.receive_view(scratch,late,now,1000).has_value(),"late response after rotation");
            require(client.receive(late,now,1000)==std::unexpected(duplicate),"independent replay windows");
        }
    }

    auto mixed_expiry() -> void {
        ss::UdpServerSessions sessions(0);
        auto const now=Clock::time_point{};
        Bytes key(16,0x17),address{1,127,0,0,1,0,80};
        std::vector<ss::UdpSessionHandle> handles;
        for (std::uint64_t i=0;i<129;++i) {
            auto id=ss::udp_detail::u64_to_id(i);
            ss::UdpPacketView packet{id,0,1000,{},address,{}};
            auto wire=ss::encode_udp_packet_view(key,UdpDirection::client,packet,{});
            require(wire.has_value(),"mixed expiry request");
            auto accepted=sessions.receive(key,*wire,{4,{127,0,0,1},2345},now,1000,{.listener_generation=i%2});
            require(accepted.has_value(),"mixed listener admission");
            handles.push_back({id,accepted->generation,&sessions});
        }
        require(sessions.retire(handles[1],now,1),"retire other listener");
        auto odd=sessions.expire(now+61s,1061,1);
        require(odd && odd->empty() && sessions.size()==129,"sessions retained before expiry");
        auto even=sessions.expire(now+62s,1062,0);
        require(even && even->size()==65 && sessions.size()==63,"expire only owned and retired entries");
        for (auto id:*even) require(ss::udp_detail::id_to_u64(id)%2==0,"expiry returns owned IDs only");
        odd=sessions.expire(now+62s,1062,1);
        require(odd && odd->size()==63 && sessions.size()==0,"remaining listener expiry");
    }
}

int main() {
    ss::UdpPacketBuffer scratch;
    auto first=scratch.prepare(2065).data();
    require(scratch.prepare(4096).data()==first,"reuse rounded scratch capacity");
    auto large=scratch.prepare(32769).data();
    require(scratch.prepare(65535).data()==large && scratch.prepare(65536).size()==65536,
            "reuse large datagram without truncation");
    replay_window();
    table_growth();
    mixed_expiry();
    for (auto method : {CipherMethod::aes,CipherMethod::chacha20}) {
        for (auto size : {16u,32u}) {
            if (method==CipherMethod::chacha20 && size!=32) continue;
            wire_cases(method,size);
            client_cases(method,size);
            reply_cases(method,size,4);
            reply_cases(method,size,6);
        }
    }
    std::println("SS-2022 UDP replay, encoding, storage and generation checks passed");
}
