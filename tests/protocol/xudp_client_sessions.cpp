import std;
import xudp;
import xudp.client_sessions;
namespace x=xudp;
auto check_headers() -> bool {
    x::Address address;
    address.family=x::Family::domain; address.length=255; address.port=65535;
    address.bytes.fill('a');
    std::vector<std::uint8_t> payload(65535,0x5a);
    x::Frame frame{65535,x::Kind::open,true,false,address,std::array<std::uint8_t,8>{},payload};
    std::array<std::uint8_t,x::max_header_size+1> prefix{};
    prefix[0]=0xaa;
    auto size=x::prepend_header(frame,prefix);
    auto wire=x::encode(frame);
    if (!size || *size!=x::max_header_size || prefix[0]!=0xaa || !wire ||
        wire->size()!=*size+payload.size() || !std::ranges::equal(std::span(prefix).subspan(1),std::span(*wire).first(*size))) return false;
    x::Decoder decoder;
    auto borrowed=decoder.feed_or_borrow(*wire);
    if (!decoder.at_boundary() || borrowed.status!=x::Status::ready || borrowed.frame.payload.data()!=wire->data()+*size) return false;
    auto partial=decoder.feed_or_borrow(std::span(*wire).first(3));
    if (partial.status!=x::Status::incomplete || decoder.at_boundary()) return false;
    auto parsed=decoder.feed_or_borrow(std::span(*wire).subspan(3));
    if (parsed.status!=x::Status::ready || parsed.frame.address!=address ||
        parsed.frame.global_id!=frame.global_id || !std::ranges::equal(parsed.frame.payload,payload)) return false;
    if (!decoder.consume() || !decoder.at_boundary()) return false;
    auto short_header=x::prepend_header(frame,std::span(prefix).first(*size-1));
    if (short_header || short_header.error()!=x::Status::too_large || prefix[0]!=0xaa) return false;
    payload.push_back(0); frame.payload=payload;
    return !x::valid_frame(frame) && !x::prepend_header(frame,prefix);
}
int main() {
    if (!check_headers()) return 24;
    x::Address a; a.length=4; a.port=53; a.bytes[0]=127; a.bytes[3]=1;
    auto b=a; b.port=54; std::array<std::uint8_t,2> bytes{1,2};
    x::ClientSessions sessions(2);
    auto first=sessions.open(a,bytes,x::GlobalId{1}); if (!first || first->frame.global_id!=x::GlobalId{1} || first->frame.session!=1 || sessions.size()!=0 || sessions.open(a,bytes).error()!=x::SessionError::busy) return 1;
    if (sessions.finish(first->token+1,true).error()!=x::SessionError::stale || !sessions.finish(first->token,true) || sessions.size()!=1) return 2;
    auto second=sessions.open(b,bytes); if (!second || !sessions.finish(second->token,true) || sessions.open(a,bytes).error()!=x::SessionError::limit) return 3;
    if (sessions.receive(x::Frame{1,x::Kind::data,true,false,b,{},bytes}).action!=x::Incoming::unauthorized) return 15;
    auto pending=sessions.send(1,b,bytes); if (!pending || sessions.receive(x::Frame{1,x::Kind::data,true,false,{}, {},bytes}).action!=x::Incoming::invalid || !sessions.finish(pending->token,true)) return 4;
    auto response=sessions.receive(x::Frame{1,x::Kind::data,true,false,{}, {},bytes});
    if (response.action!=x::Incoming::datagram || response.address!=a || !std::ranges::equal(response.payload,bytes)) return 5;
    response=sessions.receive(x::Frame{1,x::Kind::data,true,false,b,{},bytes}); if (response.action!=x::Incoming::datagram || response.address!=b) return 6;
    if (sessions.receive(x::Frame{2,x::Kind::data,true,false,a,{},bytes}).action!=x::Incoming::unauthorized) return 16;
    auto ending=sessions.end(1); if (!ending || !sessions.finish(ending->token,true) || sessions.receive(x::Frame{1,x::Kind::data,true}).action!=x::Incoming::unknown) return 7;
    auto next=sessions.open(a,bytes); if (!next || next->frame.session!=3 || !sessions.finish(next->token,true)) return 8;
    if (sessions.receive(x::Frame{2,x::Kind::end,true,true}).action!=x::Incoming::ended || sessions.size()!=1) return 9;
    auto failing=sessions.send(3,{},bytes); if (!failing || !sessions.finish(failing->token,false) || !sessions.is_closed() || sessions.size() || sessions.open(a,bytes).error()!=x::SessionError::closed) return 10;
    x::ClientSessions bounded(1); auto initial=bounded.open(a,bytes); if (!initial || !bounded.finish(initial->token,true)) return 17;
    if (bounded.receive(x::Frame{1,x::Kind::data,true,false,b,{},bytes}).action!=x::Incoming::unauthorized) return 24;
    for (auto target:{std::optional<x::Address>{},std::optional<x::Address>{a}}) {
        auto same=bounded.send(1,target,bytes);
        if (!same || !bounded.finish(same->token,true)) return 25;
        if (bounded.receive(x::Frame{1,x::Kind::data,true,false,{}, {},bytes}).action!=x::Incoming::datagram) return 26;
    }
    for (std::uint16_t port=100;port<164;++port) {
        auto target=a; target.port=port; auto sent=bounded.send(1,target,bytes);
        if (!sent || !bounded.finish(sent->token,true)) return 18;
        if (port==100 && bounded.receive(x::Frame{1,x::Kind::data,true,false,a,{},bytes}).action!=x::Incoming::datagram) return 27;
    }
    if (bounded.receive(x::Frame{1,x::Kind::data,true,false,a,{},bytes}).action!=x::Incoming::unauthorized) return 19;
    auto newest=a; newest.port=163;
    if (bounded.receive(x::Frame{1,x::Kind::data,true,false,newest,{},bytes}).action!=x::Incoming::datagram) return 20;
    auto last=bounded.end(1); if (!last || !bounded.finish(last->token,true)) return 21;
    auto replacement=bounded.open(a,bytes); if (!replacement || !bounded.finish(replacement->token,true)) return 22;
    if (bounded.receive(x::Frame{replacement->frame.session,x::Kind::data,true,false,newest,{},bytes}).action!=x::Incoming::unauthorized) return 23;
    x::ClientSessions limited(1); auto invalid=a; invalid.port=0;
    if (limited.open(invalid,bytes).error()!=x::SessionError::invalid_frame || limited.size()) return 11;
    for (std::uint32_t i=1;i<=65535;++i) {
        auto item=limited.open(a,{}); if (!item || item->frame.session!=i || !limited.finish(item->token,true)) return 12;
        auto end=limited.end(i); if (!end || !limited.finish(end->token,true)) return 13;
    }
    if (limited.open(a,{}).error()!=x::SessionError::exhausted) return 14;
    std::cout << "XUDP bounded client sessions, transactional writes and ID exhaustion passed\n";
}
