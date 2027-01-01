#include "../include/nexus/protocol_wireguard.h"
#include "../include/nexus/protocol_mesh.h"

import relay.plugin_keys;
import relay.module_loader;
import plugin.tailscale.services;
import plugin.tailscale.control;
import std;
import net.buffered_input;
import net.framed_stream;
import net.socket_stream;
import plugin.tailscale.control_http;
import capy;
import corosio;

#include "support/tailscale_fixture.hpp"
#include "support/tailscale_records.hpp"

#include "support/tailscale_framed.hpp"

struct EarlyReader {
    using Result=std::expected<void,h::Error>;
    h::EarlyPrefaceDecoder& decoder;
    std::optional<h::Error> error;
    auto feed(tailscale::Bytes data) noexcept -> net::InputStep {
        auto step=decoder.feed(data,t::Clock::now());
        error=step.error;
        return {step.consumed,0,error ? net::InputAction::fail :
            step.ready ? net::InputAction::complete : net::InputAction::more};
    }
    auto abort() noexcept -> void {decoder.close();}
    auto finish(net::InputStatus status,auto failure) noexcept -> Result {
        if (error) return std::unexpected(*error);
        if (failure || status!=net::InputStatus::ready) return std::unexpected(h::Error::truncated);
        return {};
    }
};
constexpr std::array<std::uint8_t,9> h2header{0,0,0,4,0,0,0,0,0};
auto early_wire(std::span<std::uint8_t const> body) -> std::vector<std::uint8_t> {
    std::vector<std::uint8_t> wire{0xff,0xff,0xff,'T','S',0,0,0,0};
    for (unsigned i=0;i<4;++i) wire[8-i]=static_cast<std::uint8_t>(body.size()>>(i*8));wire.insert(wire.end(),body.begin(),body.end());return wire;
}
auto exercise(Frame& frame,Memory& memory,std::span<std::uint8_t> storage,std::span<std::uint8_t const> body,
    int mode,bool after_partial,Result& result) -> capy::task<> {
    auto now=t::Clock::now(),deadline=now+1s;
    if (after_partial) {std::array<std::uint8_t,1> prefix{};auto first=co_await frame.read(prefix,deadline);if (!first || *first!=1 || prefix[0]!=42) co_return;}
    h::EarlyPrefaceDecoder decoder(storage,now,deadline);
    auto early=co_await frame.drive_plain([&] {return EarlyReader{decoder};},deadline);
    if (mode>=3) {
        result.passed=!early && frame.failure().has_value() && !frame.codec().send_alive() && !frame.codec().receive_alive() && memory.cancels;
        if (mode==3 || mode==8) result.passed=result.passed && early.error()==h::Error::size;
        if (mode==4 || mode==7) result.passed=result.passed && early.error()==h::Error::capacity;
        if (mode==5 || mode==6) result.passed=result.passed && early.error()==h::Error::truncated;
        if (mode==9 || mode==10)
            result.passed=result.passed && frame.failure()->codec==(mode==9 ? t::Error::authentication : t::Error::framing);
        result.done=true;co_return;
    }
    if (!early || bool(decoder.payload())!=(mode==1)) co_return;
    if (mode==1) {if (!decoder.prefix().empty() || !std::ranges::equal(*decoder.payload(),body)) co_return;}
    else {auto expected=h2header;if (mode==2) expected[0]=0xfe;if (!std::ranges::equal(decoder.prefix(),expected)) co_return;}
    auto expected=payload(5000);if (mode==1) expected.insert(expected.begin(),h2header.begin(),h2header.end());
    std::vector<std::uint8_t> actual(expected.size());if (!co_await read_all(frame,actual,deadline,7) || actual!=expected || memory.mismatch) co_return;
    result.done=result.passed=true;
}
auto memory(bool uring) -> bool {
    for (int mode:{0,1,2,3,4,5,6,7,8,9,10}) for (std::size_t chunk:{1,3,4096}) for (bool after_partial:{false,true}) {
        auto context=io::make_io_context(uring);Memory memory;memory.chunk=chunk;Frame frame(memory);mesh_fixture::RecordStream peer;install(frame,peer);
        std::vector<std::uint8_t> body(mode==3 ? h::max_early_payload+1 : mode==4 ? 33 : mode==7 ? 1 : 101,'x');
        std::vector<std::uint8_t> plain;
        if (mode==1 || mode==3 || mode==4 || mode==5 || mode==7 || mode==8) plain=early_wire(body);
        else {plain.assign(h2header.begin(),h2header.end());if (mode==2) plain[0]=0xfe;}
        if (mode==8) {plain[5]=0xff;plain[6]=0xff;plain[7]=0xff;plain[8]=0xff;}
        if (mode==5) plain.resize(15);else if (mode==6) plain.resize(8);else {if (mode==1) plain.insert(plain.end(),h2header.begin(),h2header.end());auto tail=payload(5000);plain.insert(plain.end(),tail.begin(),tail.end());}
        if (after_partial && mode!=9 && mode!=10) plain.insert(plain.begin(),42);
        append(memory.input,peer,{});
        if (after_partial && (mode==9 || mode==10)) {std::array<std::uint8_t,1> first{42};append(memory.input,peer,first);}
        auto bad_record=memory.input.size();append(memory.input,peer,plain);
        if (mode==9) memory.input[bad_record+4095]^=1;
        if (mode==10) memory.input[bad_record]=1;
        std::vector<std::uint8_t> storage(mode==4 ? 32 : mode==7 ? 0 : h::max_early_payload);
        Result result;capy::run_async(context.get_executor())(exercise(frame,memory,storage,body,mode,after_partial,result));context.run_for(2s);
        if (!result.done || !result.passed) {std::cerr<<"early mode="<<mode<<" chunk="<<chunk<<" partial="<<after_partial<<" backend="<<uring<<'\n';return false;}
    }
    // Exactly the local 64KiB payload boundary across many records.
    {auto context=io::make_io_context(uring);Memory memory;Frame frame(memory);mesh_fixture::RecordStream peer;install(frame,peer);
        std::vector<std::uint8_t> body(h::max_early_payload,'x'),storage(body.size());auto plain=early_wire(body);plain.insert(plain.end(),h2header.begin(),h2header.end());auto tail=payload(5000);plain.insert(plain.end(),tail.begin(),tail.end());append(memory.input,peer,plain);
        Result result;capy::run_async(context.get_executor())(exercise(frame,memory,storage,body,1,false,result));context.run_for(2s);if (!result.done || !result.passed) return false;
    }return true;
}
struct Life {bool entered=false,done=false,destroyed=false,passed=false;std::size_t cancels=0;};
struct Tracked {
    net::SocketByteStream<io::local_stream_socket> lower;Life& state;
    auto read(std::span<std::uint8_t> out,Deadline deadline) {return lower.read(out,deadline);}
    auto send(std::span<std::uint8_t const> in,Deadline deadline) {return lower.send(in,deadline);}
    auto close_output(Deadline deadline) {return lower.close_output(deadline);}
    auto cancel() noexcept -> void {++state.cancels;lower.cancel();}
};
auto pending(io::io_context& context,Life& state,bool abandon) -> capy::task<> {
    io::local_stream_socket socket(context),peer(context);if (io::connect_pair(socket,peer)) co_return;
    Tracked lower{net::SocketByteStream(socket),state};net::FramedByteStream<Tracked,mesh_fixture::RecordStream> frame(lower);auto pair=keys();if (!frame.codec().install(std::move(pair.client))) co_return;
    struct Mark {Life& state;~Mark() {state.destroyed=true;}} mark{state};std::array<std::uint8_t,1> storage{};
    auto now=t::Clock::now(),deadline=now+(abandon ? 5s : 10ms);state.entered=true;
    h::EarlyPrefaceDecoder decoder(storage,now,deadline);
    auto ready=co_await frame.drive_plain([&] {return EarlyReader{decoder};},deadline);
    state.passed=!ready && !frame.codec().send_alive() && !frame.codec().receive_alive();state.done=true;
}
auto lifecycle(bool uring) -> bool {
    for (bool abandon:{false,true}) {Life state;{auto context=io::make_io_context(uring);capy::run_async(context.get_executor())(pending(context,state,abandon));context.run_for(abandon ? 5ms : 100ms);
        if (!state.entered || (abandon && (state.done || state.destroyed)) || (!abandon && (!state.done || !state.passed || !context.stopped()))) return false;
    }if (!state.destroyed || !state.cancels || (abandon && state.done)) return false;}
    return true;
}
auto main() -> int {
    for (bool uring:{false,true}) {if (uring && !io::has_uring) continue;if (!memory(uring)) return 1;if (!lifecycle(uring)) return 2;}
    std::println("plain consumer early absent/present/bad magic/bounds/truncation/same-record tail/partial read/deadline/abandon passed on both backends");
    std::println("sizeof preface={} consumer={} frame={}",sizeof(h::EarlyPrefaceDecoder),sizeof(EarlyReader),sizeof(Frame));
}
