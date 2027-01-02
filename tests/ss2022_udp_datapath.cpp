// Differential replay, wire compatibility and ownership checks for native SS UDP.
import std;
import net.principal_bytes;
import relay.plugin_keys;
import net.udp_flow_sessions;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.directory;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.client;
import plugin.shadowsocks.listener;
import plugin.shadowsocks.packets;
import plugin.shadowsocks.replay;
#include "support/shadowsocks_packets.hpp"

namespace {
    namespace ss = ss2022;
    namespace flow = net::udp_flow;
    using namespace std::chrono_literals;
    using namespace ss_test;
    using Clock=std::chrono::steady_clock;
    using Method=std::string_view;

    auto require(bool ok,std::string_view label) -> void {
        if (!ok) {
            std::cerr << "SS UDP failure: " << label << "\n";
            std::exit(1);
        }
    }

    auto replay_window() -> void {
        using enum ss::Error;
        ss::Result<void> const fresh{};
        constexpr std::size_t width=8192;
        // The original distance-indexed bitset serves as the reference model.
        ss::Window window;
        std::bitset<width> reference;
        std::optional<std::uint64_t> high;
        auto feed=[&](std::uint64_t id) {
            auto expected=fresh;
            if (high && id<=*high) {
                auto age=*high-id;
                if (age>=width) expected=std::unexpected(too_old);
                else if (reference[age]) expected=std::unexpected(duplicate);
            }
            require([&]{ auto preview = window; return preview.commit(id) == expected; }(),"speculative replay check");
            require(window.commit(id)==expected,"replay commit differs from reference");
            if (expected==fresh) {
                if (high && id>*high) reference<<=std::min<std::uint64_t>(width,id-*high);
                if (!high || id>*high) high=id;
                reference.set(*high-id);
                require(window.commit(id)==std::unexpected(duplicate),"fresh ID remains committed");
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
        flow::udp_detail::IntrusiveU64Table<ss::Window> table;
        std::array<ss::Window*,257> entries{};
        for (std::size_t i=0;i<entries.size();++i) {
            auto idx=table.emplace_front(i);
            entries[i]=&table.at(idx);
            require(entries[i]->commit(i).has_value(),"new replay slab");
        }
        for (std::size_t i=0;i<entries.size();i+=2) table.erase(*table.find(i));
        for (std::size_t i=0;i<entries.size();i+=2) {
            auto idx=table.emplace_back(i);
            require(table.at(idx).commit(i).has_value(),"reused slot resets state");
        }
        for (std::size_t i=1;i<entries.size();i+=2) {
            auto idx=table.find(i);
            require(idx && &table.at(*idx)==entries[i] && entries[i]->commit(i)==std::unexpected(Error::duplicate),
                "live replay state stable across slab growth and erase");
        }
    }

    // Assemble one contiguous plaintext, including optional padding, and
    // use seal_to independently of the production scatter encoder.
    auto reference(PacketCodec const& codec, ss::Packet packet, std::optional<std::uint64_t> client,
                   View padding, View nonce, View identity = {}) -> Bytes {
        auto crypto = codec.config->crypto;
        std::size_t fixed = ss::header_size + (client ? 8 : 0) + padding.size() + packet.address.size();
        Bytes plain(16 + fixed + packet.payload.size());
        auto header = std::span{plain}.first<16>();
        require(ss::write_packet(header, std::span{plain}.subspan(16, fixed), packet.session, packet.number,
            packet.time, client, packet.address, padding).has_value(), "reference header");
        std::ranges::copy(packet.payload, plain.begin() + 16 + fixed);
        Bytes wire(plain.size() - 16 + codec.keys.overhead());
        auto output = std::span{wire};
        ss::Aead cipher;
        auto* key = codec.keys.chacha.get();
        View input = plain;
        if (key) {
            std::ranges::copy(nonce, wire.begin());
            output = output.subspan(24);
        } else {
            auto secret = codec.config->key.get();
            auto block = crypto.block_key(identity.empty() ? secret : identity, true);
            cipher = crypto.session(secret, header.first<8>());
            require(block && cipher && crypto.transform(block, header, output.first<16>()).has_value(),
                    "reference AES header");
            output = output.subspan(16);
            if (!identity.empty()) {
                auto digest = crypto.identity(secret).value();
                for (unsigned i = 0; i < 16; ++i) digest[i] ^= header[i];
                require(crypto.transform(block, digest, output.first<16>()).has_value(), "reference identity");
                output = output.subspan(16);
            }
            key = cipher.get();
            nonce = header.subspan<4>();
            input = input.subspan(16);
        }
        require(crypto.api.seal_to(key, ss::view(nonce), ss::view(input), {}, output.data(), output.size()) == 0,
                "reference encryption");
        return wire;
    }

    auto wire_cases(Method method, std::size_t size) -> void {
        Bytes key(size, 0x51);
        PacketCodec codec(key, method);
        for (bool server : {false, true}) {
            std::optional<std::uint64_t> client = server ? std::optional{9u} : std::nullopt;
            Bytes address{3,255};
            address.resize(257, 'x');
            address.insert(address.end(), {0x01, 0xbb});
            auto overhead = codec.keys.overhead() + (server ? 19 : 11) + address.size();
            auto maximum = 65535 - overhead;
            std::uint64_t number = 0;
            for (auto length : std::array<std::size_t,7>{0, 1, 63, 1472, 2049, 12000, maximum}) {
                Bytes payload(length);
                for (std::size_t i=0; i<length; ++i) payload[i] = static_cast<std::uint8_t>(i * 37);
                ss::Packet packet{server ? 2u : 1u, number++, 1000, address, payload};
                auto encoded = codec.encode(packet, client);
                require(encoded && encoded->size() == overhead + length, "scatter encoded size");
                auto nonce = method == chacha ? View{*encoded}.first<24>() : View{};
                require(*encoded == reference(codec, packet, client, {}, nonce), "scatter and contiguous wire");
                Bytes tight(encoded->size() - codec.keys.overhead() + (method == chacha ? 16 : 0));
                Bytes roomy(tight.size() + 16);
                auto compact = codec.open(*encoded, tight);
                auto direct = codec.open(*encoded, roomy);
                require(compact && direct && compact->header == direct->header &&
                    compact->body.data() == tight.data() + (method == chacha ? 16 : 0) &&
                    std::ranges::equal(compact->body, direct->body), "exact and larger scratch agree");
                auto opened = codec.read(*encoded, tight, 1000, client);
                require(opened && std::ranges::equal(opened->payload, payload) &&
                    std::ranges::equal(opened->address, address) && opened->session == packet.session &&
                    opened->number == packet.number, "wire round trip");
                if (length == 12000) {
                    Bytes padding(3500, 0x2f);
                    std::array<std::uint8_t, 24> chacha_nonce{};
                    chacha_nonce.back() = server ? 2 : 1;
                    packet.number = number++;
                    auto padded = reference(codec, packet, client, padding, chacha_nonce);
                    roomy.resize(padded.size());
                    auto decoded = codec.read(padded, roomy, 1000, client);
                    require(decoded && std::ranges::equal(decoded->payload, payload) &&
                        std::ranges::equal(decoded->address, address), "padded packet");
                }
                Bytes short_output(encoded->size() - 1, 0xa5);
                auto short_result = codec.encode_into(packet, client, short_output);
                require(!short_result && short_result.error() == Error::length &&
                    std::ranges::all_of(short_output, [](auto b){return b == 0xa5;}), "short output stays untouched");
                packet.number = number++;
                Bytes bounded(encoded->size() + 1, 0x81);
                auto written = codec.encode_into(packet, client, bounded);
                require(written && *written == encoded->size() && bounded.back() == 0x81, "output bounds");
                encoded->back() ^= 0x40;
                auto damaged = codec.read(*encoded, tight, 1000, client);
                require(!damaged && damaged.error() == Error::authentication, "modified packet rejected");
            }
            Bytes too_big(maximum + 1);
            auto rejected = codec.encode({1, number, 1000, address, too_big}, client);
            require(!rejected && rejected.error() == Error::oversize, "oversized packet rejected");
        }
        if (method == chacha) return;
        Bytes identity(size, 0x36), address{1,127,0,0,1,0,53}, payload(4096,0x5a);
        auto directory = profile(identity, method, NX_INBOUND);
        nx_listener_user user{"user", 4, ss::view(key), 71};
        require(ss::install_users(directory.get(), &user, 1, 0) == NX_READY, "publish user");
        PacketCodec chain(key, method, identity);
        auto owner = sessions(key, 4, method);
        for (std::uint64_t i=0; i<2; ++i) {
            ss::Packet packet{7, i, 1000, address, payload};
            auto wire = chain.encode(packet);
            require(wire && *wire == reference(chain, packet, {}, {}, {}, identity), "identity header");
            nx_packet_route route{};
            require(ss::packet_listener.select(directory.get(), ss::view(*wire), &route) == NX_READY &&
                route.token == 71, "identity selection");
            if (!i) {
                auto damaged = *wire;
                damaged.back() ^= 1;
                auto rejected = owner->receive(damaged, {4,{127,0,0,1},3333}, {}, 1000,
                    {.identity=flow::UdpRequestIdentity{route, "user"}});
                require(!rejected && !owner->size(), "a route hint alone cannot admit a user");
            }
            auto accepted = owner->receive(*wire, {4,{127,0,0,1},3333}, {}, 1000,
                {.identity=flow::UdpRequestIdentity{route, "user"}});
            require(accepted && accepted->new_session == (i == 0) && accepted->packet.payload == payload &&
                accepted->auth_user == "user", "identity session lookup");
        }
    }

    auto reply_cases(Method method,std::size_t key_size,std::uint8_t family) -> void {
        Bytes key(key_size,0x74),address{1,127,0,0,1,1,187},payload(1400,0x31);
        auto owner=ss_test::sessions(key,0,method);
        auto& sessions=*owner;
        PacketCodec codec(key, method);
        auto const now=Clock::time_point{};
        flow::UdpPeer peer{family,{127,0,0,1},12000,3};
        flow::UdpPeer source{4,{127,0,0,1},443};
        if (family==6) {
            peer.address={};
            peer.address.back()=1;
            source={6,peer.address,443};
        }
        UdpClient client(key,Id{1},method);
        auto request=client.request(address,payload,now,1000);
        require(request.has_value(),"client encode");
        auto accepted=sessions.receive(*request,peer,now,1000,{.listener_generation=5});
        require(accepted && accepted->new_session,"new session");
        flow::UdpSessionHandle handle{accepted->packet.session_id,accepted->generation,&sessions};
        require(!sessions.reserve_bytes(handle,6,true,payload.size(),now) &&
            sessions.reserve_bytes(handle,5,true,payload.size(),now).has_value(),"listener quota ownership");
        require(!sessions.retire(handle,now,6) && sessions.current(handle,5),"stale retire leaves session active");
        auto replay=sessions.receive(*request,peer,now,1000,{.listener_generation=5});
        require(!replay && replay.error()==flow::UdpSessionError::duplicate,"cached replay rejected");
        flow::UdpResponse output;
        auto send=[&](std::span<std::uint8_t const> data) {
            return sessions.response_from(output,handle.id,source,data,now,1000,5);
        };
        auto stale=sessions.response_from(output,handle.id,source,payload,now,1000,6);
        require(!stale && stale.error()==flow::UdpSessionError::missing,"old listener cannot encode new generation");
        auto valid_port=std::exchange(source.port,0);
        auto invalid=send(payload);
        require(!invalid && invalid.error()==flow::UdpSessionError::invalid_peer,"invalid source rejected");
        source.port=valid_port;
        auto ready=send(payload);
        require(ready && *ready && output.peer==peer && output.payload_size==payload.size(),"first reply");
        auto client_id = flow::udp_detail::id_to_u64(handle.id);
        auto ids = [&] {
            Bytes scratch(output.wire.size());
            auto reply = codec.read(output.wire, scratch, 1000, client_id);
            require(reply.has_value(), "read response identifiers");
            return std::pair{reply->session,reply->number};
        };
        Bytes expected{static_cast<std::uint8_t>(family == 4 ? 1 : 4)};
        expected.insert(expected.end(), source.address.begin(), source.address.begin() + (family == 4 ? 4 : 16));
        expected.insert(expected.end(), {1,187});
        auto initial=client.receive(output.wire,now,1000);
        auto [server_id,first_number] = ids();
        require(initial && initial->address == expected && initial->payload == payload && first_number == 0 &&
            server_id != client_id, "first client receive with numeric source");
        auto conflict = codec.encode({server_id, 40, 1000, address, payload});
        require(conflict.has_value(), "encode conflicting client identifier");
        auto check_conflict = [&] {
            auto denied = sessions.receive(*conflict, peer, now, 1000, {.listener_generation=5});
            require(!denied && denied.error() == flow::UdpSessionError::session_id_conflict &&
                sessions.size() == 1, "server identifier cannot be admitted as a client");
        };
        check_conflict();
        auto next = client.request(address, payload, now, 1000);
        require(next.has_value(), "existing session request after conflict");
        auto repeated = sessions.receive(*next, peer, now, 1000, {.listener_generation=5});
        require(repeated && !repeated->new_session && repeated->generation == handle.generation,
            "collision does not invalidate the existing flow");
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
        auto const max_payload=limit-codec.keys.overhead()-19-(family==4 ? 7 : 19);
        payload.resize(max_payload+1);
        ready=send(payload);
        require(ready && !*ready,"reply one byte over IP limit dropped");
        payload.pop_back();
        ready=send(payload);
        require(ready && *ready && output.wire.size()==limit,"largest legal IP reply accepted");
        auto maximum=client.receive(output.wire,now,1000);
        require(maximum && maximum->address == expected && maximum->payload == payload &&
            ids() == std::pair{server_id, std::uint64_t{3}}, "drop consumes no response ID");
        auto previous=output.wire;
        ready=send(std::span(output.wire).first(128));
        auto recycled=client.receive(output.wire,now,1000);
        require(ready && *ready && recycled && std::ranges::equal(recycled->payload,std::span(previous).first(128)),
            "a forwarded slice survives reuse of the output buffer");
        ready = send({});
        require(ready && *ready, "empty server reply");
        auto empty = client.receive(output.wire, now, 1000);
        require(empty && empty->address == expected && empty->payload.empty(), "empty reply preserves source");
        require(sessions.retire(handle,now,5) && !sessions.current(handle),"retire current handle");
        check_conflict();
        require(!sessions.reserve_bytes(handle,5,false,1,now),"retired session cannot reserve bytes");
        auto removed=sessions.expire(now+62s,1062,5);
        require(removed && *removed==std::vector<Id>{handle.id} && sessions.size()==0,"expire retired session");
        auto fresh = codec.encode({server_id, 41, 1062, address, payload});
        require(fresh.has_value(), "encode request after identifier expiry");
        auto reused = sessions.receive(*fresh, peer, now+62s, 1062, {.listener_generation=6});
        require(reused && reused->new_session && reused->generation != handle.generation,
            "expired server identifier can be admitted as a new client");
    }

    auto receiver_cache(Method method, std::size_t size) -> void {
        // Count derivations only on this client. The independent peer uses
        // the original service table, even when creating a rotated response.
        static thread_local unsigned derived;
        static thread_local std::uint64_t next_client;
        next_client = 101;
        auto services = *relay::plugin::key_services();
        services.blake3 = [](char const* label, std::size_t length, nx_key_view key, nx_key_view salt,
                             std::uint8_t* out, std::size_t n) {
            ++derived;
            return relay::plugin::key_services()->blake3(label, length, key, salt, out, n);
        };
        services.wall_seconds = [] { return std::int64_t{1000}; };
        services.monotonic_ns = [] { return std::int64_t{0}; };
        services.unique_id = [](std::uint64_t* id) { *id = next_client++; return 0; };
        Bytes key(size,0x35), address{1,127,0,0,1,1,187}, payload{1,2,3};
        std::array views{ss::view(key)};
        auto crypto = ss::Crypto::resolve(services, method).value();
        auto cfg = ss::Profile::create(crypto, NX_OUTBOUND, NX_PACKET_NATIVE, views);
        require(cfg.has_value(), "cache test profile");
        std::unique_ptr<void, decltype(&ss::destroy_packets)> client(ss::packets.open(cfg->get()), ss::destroy_packets);
        auto start = [&](Bytes const& input) {
            auto target = packet_destination(input);
            require(target.has_value(), "valid packet target");
            Bytes storage(target->length + ss::packets.overhead);
            nx_buffer buffer{storage.data(),storage.size(),0,0};
            require(client && ss::packets.encode(client.get(), &*target, nullptr, 0, &buffer) == NX_READY,
                "start packet association");
        };
        Bytes v6(19);
        v6.front() = 4;
        v6[16] = 1;
        v6[18] = 53;
        start(address);
        start(v6);
        derived = 0;
        PacketCodec peer(key, method);
        auto response = [&](std::uint64_t server, std::uint64_t number, bool ipv6 = false) {
            auto wire = peer.encode({server,number,1000,ipv6 ? v6 : address,payload}, ipv6 ? 102 : 101);
            require(wire.has_value(), "rotation response");
            return std::move(*wire);
        };
        auto receive = [&](Bytes wire) {
            nx_buffer packet{wire.data(),wire.size(),0,wire.size()};
            nx_destination source{};
            return ss::packets.decode(client.get(), &packet, &source);
        };
        auto a = response(1,0);
        require(receive(a) == NX_READY && receive(response(2,0)) == NX_READY && derived == 2,
            "two server sessions each derive once");
        auto bad = response(3,0);
        bad.back() ^= 1;
        require(receive(std::move(bad)) == NX_PACKET_DROP && derived == 3, "unauthenticated third key");
        require(receive(response(1,1)) == NX_READY && receive(response(2,1)) == NX_READY &&
            receive(a) == NX_PACKET_DROP && derived == 3, "interleaving and replay reuse both authenticated keys");
        require(receive(response(3,1)) == NX_READY && derived == 4, "failed authentication did not cache a key");
        require(receive(a) == NX_PACKET_DROP && derived == 5, "eviction preserves the independent replay window");
        require(receive(response(2,2)) == NX_READY && receive(response(3,2)) == NX_READY && derived == 5,
            "replay cannot evict an authenticated key");
        require(receive(response(4,0,true)) == NX_READY && receive(response(5,0,true)) == NX_READY &&
            derived == 7, "start two independent IPv6 response sessions");
        require(receive(response(2,3)) == NX_READY && receive(response(4,1,true)) == NX_READY &&
            receive(response(3,3)) == NX_READY && receive(response(5,1,true)) == NX_READY && derived == 7,
            "each address family keeps both receive keys on one association");
    }

    auto client_cases(Method method, std::size_t size) -> void {
        auto now = Clock::time_point{};
        Id id{0x7f, 0x7f};
        auto client_id = ss::read_be<std::uint64_t>(id.data());
        Bytes key(size, 0x47), address{3,1,'a',1,187}, payload(1200,0x55);
        UdpClient client(key, id, method);
        PacketCodec codec(key, method);
        auto wire = client.request(address, payload, now, 1000);
        require(wire.has_value(), "initial client request");
        auto storage = wire->data();
        payload.resize(123);
        wire = client.request(address, payload, now, 1000, std::move(*wire));
        require(wire && wire->data() == storage, "recycle completed request storage");
        Bytes scratch(wire->size());
        auto opened = codec.read(*wire, scratch, 1000);
        require(opened && opened->number == 1 && std::ranges::equal(opened->address,address) &&
            std::ranges::equal(opened->payload,payload), "reused request has new packet ID and size");
        auto response = [&](std::uint64_t server, std::uint64_t number) {
            return codec.encode({server, number, 1000, address, payload}, client_id).value();
        };
        auto collision = codec.encode({client_id,2,1000,address,payload},client_id);
        require(!collision && collision.error() == Error::conflict, "reject matching server and client IDs");
        UdpClient idle(key, id, method);
        require(!idle.receive(response(0,0), now, 1000), "session rejects replies before first request");
        auto damaged = response(99,2);
        damaged.back() ^= 1;
        auto rejected = client.receive(damaged, now, 1000);
        require(!rejected && rejected.error() == Error::rejected, "invalid response takes no slot");
        Datagram saved;
        for (std::uint64_t server=0; server<8; ++server) {
            payload.assign(server==1 ? 32768 : server==2 ? 64000 : 128, static_cast<std::uint8_t>(server));
            auto received = client.receive(response(server,2), now, 1000);
            require(received && received->payload == payload && received->address == address,
                "server rotation and scratch growth");
            if (server == 1) saved = std::move(*received);
        }
        require(saved.payload == Bytes(32768,1) && saved.address == address, "owned response survives scratch reuse");
        for (auto server : {0u,7u,1u,4u}) {
            auto late = response(server,1);
            require(client.receive(late, now, 1000).has_value(), "late response after rotation");
            auto duplicate = client.receive(late, now, 1000);
            require(!duplicate && duplicate.error() == Error::rejected, "independent replay windows");
        }
        auto full = client.receive(response(8,2), now, 1000);
        require(!full && full.error() == Error::state, "rotated server limit");
    }

    auto mixed_expiry() -> void {
        auto const now=Clock::time_point{};
        Bytes key(16,0x17),address{1,127,0,0,1,0,80};
        auto owner = ss_test::sessions(key, 0);
        auto& sessions = *owner;
        PacketCodec codec(key);
        std::vector<flow::UdpSessionHandle> handles;
        for (std::uint64_t i=0;i<129;++i) {
            auto id=flow::udp_detail::u64_to_id(i);
            auto wire=codec.encode({i,0,1000,address,{}});
            require(wire.has_value(),"mixed expiry request");
            auto accepted=sessions.receive(*wire,{4,{127,0,0,1},2345},now,1000,{.listener_generation=i%2});
            require(accepted.has_value(),"mixed listener admission");
            handles.push_back({id,accepted->generation,&sessions});
        }
        require(sessions.retire(handles[1],now,1),"retire other listener");
        auto odd=sessions.expire(now+61s,1061,1);
        require(odd && odd->empty() && sessions.size()==129,"sessions retained before expiry");
        auto even=sessions.expire(now+62s,1062,0);
        require(even && even->size()==65 && sessions.size()==63,"expire only owned and retired entries");
        for (auto id:*even) require(flow::udp_detail::id_to_u64(id)%2==0,"expiry returns owned IDs only");
        odd=sessions.expire(now+62s,1062,1);
        require(odd && odd->size()==63 && sessions.size()==0,"remaining listener expiry");
        require(sessions.expire(now+62s,1062).has_value(), "idle owner reclaims slabs");
        auto wire = codec.encode({0,0,1062,address,{}}).value();
        auto active = sessions.receive(wire, {4,{127,0,0,1},2345}, now+62s, 1062, {});
        require(active && active->generation > handles.back().generation &&
            !sessions.current(handles[0]), "old handle cannot address a reused slot");
    }
}

int main() {
    replay_window();
    table_growth();
    mixed_expiry();
    for (auto method : {aes128, aes256, chacha}) {
        auto size = method == aes128 ? 16u : 32u;
        wire_cases(method, size);
        client_cases(method, size);
        if (method != chacha) receiver_cache(method, size);
        reply_cases(method, size, 4);
        reply_cases(method, size, 6);
    }
    std::println("SS-2022 UDP replay, encoding, storage and generation checks passed");
}
