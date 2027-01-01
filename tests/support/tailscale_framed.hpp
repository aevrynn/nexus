#pragma once

namespace t=tailscale::control;
namespace h=tailscale::control_http;
namespace io=::corosio;
using namespace std::chrono_literals;
using Deadline=net::StreamDeadline;

struct Memory {
    std::vector<std::uint8_t> input,output;
    std::size_t position=0,chunk=4096,reads=0,writes=0,cancels=0;
    std::optional<Deadline> observed;
    std::chrono::milliseconds delay{0};
    bool mismatch=false,read_error=false,read_throw=false,write_error=false,write_throw=false;

    auto cancel(this Memory& self) noexcept -> void { ++self.cancels; }
    auto record(this Memory& self,Deadline deadline) -> void {
        if (!self.observed) self.observed=deadline;
        else if (*self.observed!=deadline) self.mismatch=true;
    }
    auto read(this Memory& self,tailscale::Output bytes,Deadline deadline)
        -> capy::task<std::expected<std::size_t,int>> {
        self.record(deadline);
        ++self.reads;
        auto [error]=co_await io::delay(1ns);
        if (error) co_return std::unexpected(1);
        if (self.delay.count()) {
            auto [expired]=co_await io::delay(self.delay);
            if (expired) co_return std::unexpected(1);
        }
        if (self.read_throw) throw std::bad_alloc();
        if (self.read_error) co_return std::unexpected(1);
        auto n=std::min({bytes.size(),self.chunk,self.input.size()-self.position});
        std::copy_n(self.input.begin()+self.position,n,bytes.begin());
        self.position+=n;
        co_return n;
    }
    auto send(this Memory& self,tailscale::Bytes bytes,Deadline deadline) -> capy::task<bool> {
        self.record(deadline);
        ++self.writes;
        if (self.write_throw) throw std::bad_alloc();
        if (self.delay.count()) {
            auto [error]=co_await io::delay(self.delay);
            if (error) co_return false;
        }
        if (self.write_error) bytes=bytes.first(std::min<std::size_t>(2,bytes.size()));
        self.output.append_range(bytes);
        co_return !self.write_error;
    }
    auto close_output(this Memory& self,Deadline deadline) -> capy::task<bool> {
        self.record(deadline);
        co_return !self.write_error;
    }
};
using Frame=net::FramedByteStream<Memory,mesh_fixture::RecordStream>;

template<class Key> auto key(unsigned seed) -> Key {
    t::KeyBytes bytes{};
    for (unsigned i=0;i<bytes.size();++i) bytes[i]=static_cast<std::uint8_t>(i+seed);
    auto result=Key::from_bytes(mesh_fixture::keys(),bytes);
    tailscale::crypto::cleanse(bytes);
    if (!result) throw std::runtime_error("key");
    return std::move(*result);
}
struct Keys { t::TransportKeys client,server; };
auto keys() -> Keys {
    auto client=key<t::MachinePrivate>(3);
    auto server=key<t::ControlPrivate>(71);
    auto now=t::Clock::now();
    auto& port=mesh_fixture::port();
    t::ClientHandshake initiator(port,client,*server.public_key(),148,now,now+5s);
    t::ServerHandshake responder(port,server,now,now+5s);
    auto first=initiator.start(key<t::EphemeralPrivate>(141),now);
    if (!first) throw std::runtime_error("start");
    auto reply=responder.respond(*first,key<t::EphemeralPrivate>(211),now);
    if (!reply || !initiator.finish(*reply,now)) throw std::runtime_error("finish");
    auto c=initiator.take_transport(),s=responder.take_transport();
    if (!c || !s) throw std::runtime_error("keys");
    return {std::move(*c),std::move(*s)};
}
auto install(Frame& frame,mesh_fixture::RecordStream& peer) -> void {
    auto pair=keys();
    if (!frame.codec().install(std::move(pair.client)) || !peer.install(std::move(pair.server)))
        throw std::runtime_error("install");
}
auto append(std::vector<std::uint8_t>& out,mesh_fixture::RecordStream& peer,tailscale::Bytes input) -> void {
    std::array<std::uint8_t,t::max_record_wire> bytes{};
    do {
        auto size=std::min(input.size(),t::max_record_plaintext);
        auto result=peer.seal(bytes,input.first(size));
        if (!result || !peer.sent()) throw std::runtime_error("seal");
        out.append_range(std::span(bytes).first(*result));
        input=input.subspan(size);
    } while (!input.empty());
}
auto payload(std::size_t size) -> std::vector<std::uint8_t> {
    std::vector<std::uint8_t> out(size);
    for (std::size_t i=0;i<size;++i) out[i]=static_cast<std::uint8_t>(i*17+size);
    return out;
}
auto read_all(Frame& frame,tailscale::Output out,Deadline deadline,std::size_t chunk=1) -> capy::task<bool> {
    while (!out.empty()) {
        auto result=co_await frame.read(out.first(std::min(out.size(),chunk)),deadline);
        if (!result || !*result || *result>out.size()) co_return false;
        out=out.subspan(*result);
    }
    co_return true;
}
struct Result { bool done=false,passed=false,exception=false; };
