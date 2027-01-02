import std;
import net.datagram_frame;
import net.packet_channel;
import plugin.vless.wire;
import plugin.vless.datagram;
import plugin.vless.association;
import net.packet_stream_socket;
import net.unified_datagram;
import plugin.sdk.uot_preface;
import capy;
import corosio;
#include "protocol/xudp_fixture.hpp"
namespace io = ::corosio;namespace x=xudp_fixture;
using namespace std::chrono_literals;
using Clock=std::chrono::steady_clock;
struct Stream {
    std::vector<std::uint8_t> input,output;
    std::size_t offset=0,chunk=3;
    capy::async_event changed,writable;
    bool canceled=false,hold=false,writing=false;
    auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
        writing=true;
        if(hold) {auto [error]=co_await writable.wait();if(error){writing=false;co_return false;}}
        writing=false;if(canceled)co_return false;
        output.insert(output.end(),bytes.begin(),bytes.end());co_return true;
    }
    auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t,std::string>> {
        while(offset==input.size() && !canceled) {changed.clear();auto [error]=co_await changed.wait();if(error)co_return std::unexpected("canceled");}
        if(canceled)co_return std::unexpected("closed");
        auto n=std::min({bytes.size(),chunk,input.size()-offset});std::copy_n(input.begin()+offset,n,bytes.begin());offset+=n;co_return n;
    }
    auto push(std::span<std::uint8_t const> bytes) -> void {input.insert(input.end(),bytes.begin(),bytes.end());changed.set();}
    auto cancel() noexcept -> void {canceled=true;changed.set();writable.set();}
};
using Socket=net::PacketStreamSocket<Stream>;
auto peer_address(io::endpoint peer) -> net::ProxyAddress {
    net::ProxyAddress result;result.port=peer.port();
    if(peer.is_v6()){result.family=net::ProxyAddressFamily::ipv6;result.length=16;auto bytes=peer.address().to_v6().to_bytes();std::ranges::copy(bytes,result.bytes.begin());}
    else{result.family=net::ProxyAddressFamily::ipv4;result.length=4;auto bytes=peer.address().to_v4().to_bytes();std::ranges::copy(bytes,result.bytes.begin());}
    return result;
}
auto exercise(io::io_context& context,bool ipv6,unsigned mode,bool& ok) -> capy::task<> {
    Stream stream;Socket socket(context);
    io::endpoint peer=ipv6 ? io::endpoint(io::ipv6_address::loopback(),443) : io::endpoint(io::ipv4_address::loopback(),443);
    auto target=peer_address(peer);
    net::DatagramFraming framing{net::AddressWire::uot,mode==1,mode==2};
    auto transport = mode == 3 ? x::transport() :
        net::PacketTransport{net::PacketTransportKind::framed, framing, mode == 0 ? &nexus::uot::preface : nullptr};
    if(!socket.attach(stream,transport,peer) || !co_await socket.prepare(Clock::now()+1s))co_return;
    if(mode==0) {
        net::PacketPreface decoder;
        auto bytes=std::span<std::uint8_t const>(stream.output);
        auto request=decoder.read(nexus::uot::preface, bytes);
        if(request!=net::DatagramStatus::accepted || decoder.connected || decoder.address!=target || !bytes.empty())co_return;
        stream.output.clear();
    }
    std::array<std::uint8_t,4> payload{0,1,2,255};
    auto [error,sent]=co_await socket.send_to(capy::const_buffer(payload.data(),payload.size()),peer);
    if(error || sent!=payload.size())co_return;
    std::array<std::uint8_t,5> oversized{1,2,3,4,5};
    if(mode==3) {
        auto skipped=x::encode(x::Frame{1,x::Kind::data,true,false,{}, {},oversized});
        if(!skipped)co_return;
        auto opened=x::parse(stream.output);if(!opened || opened->packet.kind!=x::Kind::open || opened->packet.id!=1 || opened->payload.size()!=payload.size())co_return;
        auto reply=x::encode(x::Frame{1,x::Kind::data,true,false,{}, {},payload});if(!reply)co_return;
        auto empty=x::encode(x::Frame{1,x::Kind::data,true,false,{}, {},{}});if(!empty)co_return;
        stream.push(*skipped);stream.push(*reply);stream.push(*empty);stream.push(*reply);stream.push(*empty);
    } else {
        auto wire=net::parse_datagram(framing,target,stream.output);if(wire.status!=net::DatagramStatus::accepted || wire.payload.size()!=payload.size())co_return;
        auto wrong=target;wrong.port++;
        if(!framing.connected){auto unauthorized=net::encode_datagram(framing,wrong,payload);if(!unauthorized)co_return;stream.push(*unauthorized);}
        auto skipped=net::encode_datagram(framing,target,oversized);
        if(!skipped)co_return;
        auto reply=net::encode_datagram(framing,target,payload),empty=net::encode_datagram(framing,target,{});
        if(!reply || !empty)co_return;stream.push(*skipped);stream.push(*reply);stream.push(*empty);stream.push(*reply);stream.push(*empty);
    }
    std::array<std::uint8_t,20> output{};io::endpoint source;
    auto [short_error,partial]=co_await socket.recv_from(capy::mutable_buffer(output.data(),payload.size()),source);
    if(short_error!=std::errc::message_size || partial || stream.canceled || output[0]!=0)co_return;
    auto [first,n]=co_await socket.recv_from(capy::mutable_buffer(output.data(),output.size()),source);
    if(first || n!=payload.size() || source!=peer || !std::ranges::equal(std::span(output).first(n),payload))co_return;
    auto [second,empty]=co_await socket.recv_from(capy::mutable_buffer(output.data(),output.size()),source);
    if(second || empty || source!=peer)co_return;
    std::vector<std::uint8_t> owned{9,9,9,9,9};
    source={};
    auto [third,received]=co_await socket.recv_owned(owned,source);
    if(third || received!=payload.size() || source!=peer || !std::ranges::equal(owned,payload))co_return;
    auto [fourth,zero]=co_await socket.recv_owned(owned,source);
    if(fourth || zero || !owned.empty() || source!=peer)co_return;
    auto [wrong,written]=co_await socket.send_to(capy::const_buffer(payload.data(),payload.size()),io::endpoint(io::ipv4_address::loopback(),999));
    if(!wrong || written)co_return;
    bool pending=false,closed=false;
    auto reader=[&]() -> capy::task<capy::results<>> {pending=true;auto [failure,size]=co_await socket.recv_from(capy::mutable_buffer(output.data(),output.size()),source);(void)size;closed=bool(failure);co_return capy::results<>{};};
    auto cancel=[&]() -> capy::task<capy::results<>> {while(!pending){auto [e]=co_await io::delay(1ms);if(e)co_return capy::results<>{e};}socket.close();co_return capy::results<>{};};
    auto [join,a,b]=co_await capy::when_all(reader(),cancel());(void)a;(void)b;
    ok=!join && closed && stream.canceled;
}

auto roaming(io::io_context& context,bool multiplexed,bool& ok) -> capy::task<> {
    Stream stream;
    net::PacketStreamSocket<Stream,true> socket(context);
    io::endpoint first(io::ipv4_address::loopback(),51820),second(io::ipv6_address::loopback(),51821);
    auto transport = multiplexed ? x::transport() : net::PacketTransport{net::PacketTransportKind::framed};
    if(!socket.attach(stream,transport,first,false) || !co_await socket.prepare(Clock::now()+1s))co_return;
    std::array<std::uint8_t,3> payload{4,5,6},reply{};
    for(auto peer:{first,second,first}) {
        stream.output.clear();
        auto [err,size]=co_await socket.send_to(capy::const_buffer(payload.data(),payload.size()),peer);
        if(err || size!=payload.size())co_return;
        if(multiplexed) {
            auto parsed=x::parse(stream.output);
            if(!parsed || !std::ranges::equal(parsed->payload,payload))co_return;
            if(!parsed->address() || parsed->address()->port!=peer.port())co_return;
            if(peer==second && (!parsed->address() || parsed->address()->family!=x::Family::ipv6 ||
                parsed->address()->port!=peer.port()))co_return;
            auto packet=x::encode(x::Frame{1,x::Kind::data,true,false,parsed->address(),{},payload});
            if(!packet)co_return;
            stream.push(*packet);
        } else {
            auto parsed=net::parse_datagram(transport.framing,peer_address(first),stream.output);
            if(parsed.status!=net::DatagramStatus::accepted || parsed.destination!=peer_address(peer))co_return;
            stream.push(stream.output);
        }
        io::endpoint source;
        auto [error,n]=co_await socket.recv_from(capy::mutable_buffer(reply.data(),reply.size()),source);
        if(error || n!=payload.size() || reply!=payload || source!=peer)co_return;
    }
    Stream pinned;
    net::PacketStreamSocket<Stream,true> connected(context);
    transport.framing.connected=true;
    if(!connected.attach(pinned,transport,first,multiplexed) || !co_await connected.prepare(Clock::now()+1s))co_return;
    auto [wrong,sent]=co_await connected.send_to(capy::const_buffer(payload.data(),payload.size()),second);
    ok=wrong==std::errc::invalid_argument && !sent && pinned.output.empty();
}

auto layered(io::io_context& context,bool multiplexed,bool& ok) -> capy::task<> {
    Stream stream;
    net::UnifiedDatagramSocket socket(context);
    io::endpoint peer(io::ipv4_address::loopback(),443),source;
    auto transport = multiplexed ? x::transport() : net::PacketTransport{net::PacketTransportKind::framed};
    if(socket.is_layered() || socket.attach_detour(stream,transport,{}) || socket.is_layered() || stream.canceled)co_return;
    if(!socket.attach_detour(stream,transport,peer) || !socket.is_layered() || socket.native_handle()!=-1 ||
        !co_await socket.prepare_detour(Clock::now()+1s))co_return;
    std::array<std::uint8_t,3> bytes{5,6,7},reply{};
    auto [ec,n]=co_await socket.send_to(capy::const_buffer(bytes.data(),bytes.size()),peer);
    if(ec || n!=bytes.size())co_return;
    if(multiplexed) {
        auto packet=x::encode(x::Frame{1,x::Kind::data,true,false,{}, {},bytes});
        if(!packet)co_return;
        stream.push(*packet);
    } else stream.push(stream.output);
    auto [err,count]=co_await socket.recv_from(capy::mutable_buffer(reply.data(),reply.size()),source);
    if(err || count!=reply.size() || source!=peer || bytes!=reply)co_return;
    socket.close();
    socket.close();
    ok=stream.canceled;
}

auto concurrent(io::io_context& context,bool& ok) -> capy::task<> {
    Stream stream;stream.hold=true;Socket socket(context);io::endpoint peer(io::ipv4_address::loopback(),443);
    if(!socket.attach(stream,x::transport(),peer) || !co_await socket.prepare(Clock::now()+1s))co_return;
    std::array<std::uint8_t,4> payload{8,7,6,5},output{};io::endpoint source;
    auto reply=x::encode(x::Frame{1,x::Kind::data,true,false,{}, {},payload});if(!reply)co_return;stream.push(*reply);
    bool sent=false,received=false,blocked=false;
    auto writer=[&]() -> capy::task<capy::results<>> {auto [error,n]=co_await socket.send_to(capy::const_buffer(payload.data(),payload.size()),peer);sent=!error && n==payload.size();co_return capy::results<>{};};
    auto reader=[&]() -> capy::task<capy::results<>> {auto [error,n]=co_await socket.recv_from(capy::mutable_buffer(output.data(),output.size()),source);received=!error && n==payload.size() && output==payload && source==peer;co_return capy::results<>{};};
    auto release=[&]() -> capy::task<capy::results<>> {
        while(!stream.writing){auto [error]=co_await io::delay(1ms);if(error)co_return capy::results<>{error};}
        auto [error]=co_await io::delay(5ms);if(error)co_return capy::results<>{error};
        blocked=!sent && !received;stream.hold=false;stream.writable.set();co_return capy::results<>{};
    };
    auto [error,a,b,c]=co_await capy::when_all(writer(),reader(),release());(void)a;(void)b;(void)c;
    ok=!error && blocked && sent && received;
}

auto deadline(io::io_context& context,bool& ok) -> capy::task<> {
    Stream stream;stream.hold=true;Socket socket(context);io::endpoint peer(io::ipv4_address::loopback(),443);
    if(!socket.attach(stream,{net::PacketTransportKind::framed,{},&nexus::uot::preface},peer))co_return;
    auto started=Clock::now();auto result=co_await socket.prepare(started+60ms);auto elapsed=Clock::now()-started;
    ok=!result && stream.canceled && elapsed>=45ms && elapsed<500ms;
}
auto cancel_backpressure(io::io_context& context,bool xudp,bool& ok) -> capy::task<> {
    Stream stream;stream.hold=true;Socket socket(context);io::endpoint peer(io::ipv4_address::loopback(),443);
    auto transport = xudp ? x::transport() : net::PacketTransport{net::PacketTransportKind::framed};
    if(!socket.attach(stream,transport,peer) || !co_await socket.prepare(Clock::now()+1s))co_return;
    std::array<std::uint8_t,4> payload{1,2,3,4},output{};io::endpoint source;
    bool writer_failed=false,reader_failed=false,blocked=false;
    auto writer=[&]() -> capy::task<capy::results<>> {
        auto [error,size]=co_await socket.send_to(capy::const_buffer(payload.data(),payload.size()),peer);
        writer_failed=bool(error) && !size;co_return capy::results<>{};
    };
    auto reader=[&]() -> capy::task<capy::results<>> {
        auto [error,size]=co_await socket.recv_from(capy::mutable_buffer(output.data(),output.size()),source);
        reader_failed=bool(error) && !size;co_return capy::results<>{};
    };
    auto cancel=[&]() -> capy::task<capy::results<>> {
        while(!stream.writing){auto [error]=co_await io::delay(1ms);if(error)co_return capy::results<>{error};}
        auto [error]=co_await io::delay(5ms);if(error)co_return capy::results<>{error};
        blocked=!writer_failed && !reader_failed;socket.close();co_return capy::results<>{};
    };
    auto [error,a,b,c]=co_await capy::when_all(writer(),reader(),cancel());(void)a;(void)b;(void)c;
    ok=!error && blocked && writer_failed && reader_failed && stream.canceled;
}
auto domain_channel() -> capy::task<bool> {
    Stream stream;
    net::PacketChannel<Stream> channel(stream, x::transport());
    x::Address name{x::Family::domain,{'a','.','t','e','s','t'},6,443};
    std::array<std::uint8_t,1> bytes{42};
    if (!co_await channel.send(name,bytes)) co_return false;
    auto request=x::parse(stream.output);
    if (!request || request->address()!=name) co_return false;
    // A matching port is insufficient evidence for a numeric reply to a name.
    auto foreign=x::encode({1,x::Kind::data,true,false,x::Address{x::Family::ipv4,{192,0,2,1},4,443},{},bytes});
    auto named=x::encode({1,x::Kind::data,true,false,name,{},bytes});
    bytes[0]=43;
    auto implicit=x::encode({1,x::Kind::data,true,false,{}, {},bytes});
    if (!foreign || !named || !implicit) co_return false;
    stream.push(*foreign); stream.push(*implicit); stream.push(*named);
    auto first=co_await channel.read();
    if (!first || first->address!=name || first->payload.size()!=1 || first->payload.front()!=43) co_return false;
    auto second=co_await channel.read();
    if (!second || second->address!=name || second->payload.size()!=1 || second->payload.front()!=42) co_return false;
    channel.cancel();
    co_return stream.canceled && !co_await channel.read();
}

auto main() -> int {
    {
        auto context=io::make_io_context(false);
        bool ok=false;
        capy::run_async(context.get_executor(),[&](bool passed){ok=passed;},[](std::exception_ptr) noexcept {})(domain_channel());
        context.poll();
        if (!ok) return 7;
    }
    for(bool uring:{false,true})for(bool ipv6:{false,true})for(unsigned mode=0;mode<4;++mode) {
        io::io_context context=io::make_io_context(uring);bool ok=false,done=false;
        capy::run_async(context.get_executor(),[&]() noexcept {done=true;},[&](std::exception_ptr) noexcept {done=true;})(exercise(context,ipv6,mode,ok));
        context.run_for(2s);
        if(!done || !ok){std::println("packet socket failed backend={} v6={} mode={} done={} ok={}",uring,ipv6,mode,done,ok);return 1;}
    }
    for(bool uring:{false,true}) {
        io::io_context context=io::make_io_context(uring);bool done=false,ok=false;
        capy::run_async(context.get_executor(),[&]() noexcept {done=true;},[&](std::exception_ptr) noexcept {done=true;})(deadline(context,ok));
        context.run_for(1s);if(!done || !ok){std::println("packet socket deadline backend={} failed",uring);return 2;}
        context.restart();done=ok=false;
        capy::run_async(context.get_executor(),[&]() noexcept {done=true;},[&](std::exception_ptr) noexcept {done=true;})(concurrent(context,ok));
        context.run_for(1s);if(!done || !ok){std::println("packet socket concurrent backend={} failed",uring);return 3;}
        for(bool xudp:{false,true}) {
            context.restart();done=ok=false;
            capy::run_async(context.get_executor(),[&]() noexcept {done=true;},[&](std::exception_ptr) noexcept {done=true;})(layered(context,xudp,ok));
            context.run_for(1s);if(!done || !ok){std::println("layered packet socket backend={} xudp={} failed",uring,xudp);return 6;}
            context.restart();done=ok=false;
            capy::run_async(context.get_executor(),[&]() noexcept {done=true;},[&](std::exception_ptr) noexcept {done=true;})(roaming(context,xudp,ok));
            context.run_for(1s);if(!done || !ok){std::println("packet socket roaming backend={} xudp={} failed",uring,xudp);return 5;}
            context.restart();done=ok=false;
            capy::run_async(context.get_executor(),[&]() noexcept {done=true;},[&](std::exception_ptr) noexcept {done=true;})(cancel_backpressure(context,xudp,ok));
            context.run_for(1s);if(!done || !ok){std::println("packet socket backpressure cancellation backend={} xudp={} failed",uring,xudp);return 4;}
        }
    }
    std::println("packet socket: framed, connected, CRLF and XUDP; dual backend/family, fragmented input, unauthorized source, empty packet, pending and backpressure cancellation, concurrent XUDP and UoT deadline passed");
}
