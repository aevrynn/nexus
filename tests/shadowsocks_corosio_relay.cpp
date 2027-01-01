import std;
import net.stream_relay;
import net.socket_stream;
import net.datagram_frame;
import relay.plugin;
import relay.module_loader;
import capy;
import corosio;
#include "support/shadowsocks_stream.hpp"

namespace {
namespace io = ::corosio;
using namespace std::chrono_literals;
using namespace ss_test;
struct Result { bool done=false,ok=false; std::vector<std::uint8_t> bytes; };
struct FramedTransport {
    Socket& socket; bool fail_close=false; unsigned closes=0,cancels=0;
    auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t,int>> {
        auto [error,n]=co_await socket.read_some(capy::mutable_buffer(bytes.data(),std::min(bytes.size(),std::size_t{64})));
        if (capy::is_eof(error)) co_return 0;
        if (error) co_return std::unexpected(1);
        co_return n;
    }
    auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
        while (!bytes.empty()) {
            auto [error,n]=co_await socket.write_some(capy::const_buffer(bytes.data(),std::min(bytes.size(),std::size_t{11})));
            if (error || !n || n>bytes.size()) co_return false;
            bytes=bytes.subspan(n);
        }
        co_return true;
    }
    auto close_output() -> capy::task<bool> { ++closes; co_return !fail_close && !socket.shutdown(io::shutdown_send); }
    auto cancel() noexcept -> void { ++cancels; socket.cancel(); }
};
auto run_task(capy::task<bool> task, Result& result) -> capy::task<> {
    result.ok = co_await std::move(task);
    result.done = true;
}

auto async_close(bool uring, bool fail) -> int {
    auto context = io::make_io_context(uring);
    Socket remote(context), peer(context);
    if (io::connect_pair(remote, peer)) return 1;
    FramedTransport transport{remote, fail};
    net::ByteStreamAdapter stream(transport);
    net::SocketByteStream carrier(stream);
    Pair pair(carrier, peer);
    if (!pair.establish(context)) return 2;
    Result result;
    context.restart();
    capy::run_async(context.get_executor())(run_task(pair.client.close_output(), result));
    context.run_for(1s);
    if (!result.done || result.ok == fail || transport.closes != 1 || transport.cancels != (fail ? 1u : 0u)) return 3;
    Result again;
    context.restart();
    capy::run_async(context.get_executor())(run_task(pair.client.close_output(), again));
    context.run_for(1s);
    return again.done && !again.ok && transport.closes == 1 ? 0 : 4;
}

auto write_close(Socket& socket,std::span<std::uint8_t const> bytes,Result& result) -> capy::task<> {
    while (!bytes.empty()) {
        auto [error,n]=co_await socket.write_some(capy::const_buffer(bytes.data(),bytes.size()));
        if (error || !n) { result.done=true; co_return; } bytes=bytes.subspan(n);
    }
    result.ok=!socket.shutdown(io::shutdown_send); result.done=true;
}
auto read_all(Socket& socket,Result& result) -> capy::task<> {
    std::array<std::uint8_t,512> bytes{};
    for (;;) {
        auto [error,n]=co_await socket.read_some(capy::mutable_buffer(bytes.data(),bytes.size()));
        if (capy::is_eof(error) || (!error && !n)) { result.ok=true; break; }
        if (error || !n) break;
        result.bytes.insert(result.bytes.end(),bytes.begin(),bytes.begin()+n);
    }
    result.done=true;
}
auto respond(Stream& server, std::span<std::uint8_t const> bytes, Result& result) -> capy::task<> {
    if (co_await server.send(bytes)) result.ok = co_await server.close_output();
    result.done = true;
}

auto collect(Stream& server, Result& result) -> capy::task<> {
    std::array<std::uint8_t, 512> bytes;
    for (;;) {
        auto read = co_await server.read(bytes);
        if (!read) break;
        if (!*read) { result.ok = true; break; }
        result.bytes.insert(result.bytes.end(), bytes.begin(), bytes.begin() + *read);
    }
    result.done = true;
}

auto exchange(bool uring, bool framed, bool cancel) -> int {
    auto context = io::make_io_context(uring);
    Socket client(context), local(context), remote(context), peer(context);
    if (io::connect_pair(client, local) || io::connect_pair(remote, peer)) return 1;
    FramedTransport transport{remote};
    net::ByteStreamAdapter stream(transport);
    net::SocketByteStream raw(remote);
    net::SocketByteStream wrapped(stream);
    auto carrier = framed ? relay::plugin::StreamIo(wrapped) : relay::plugin::StreamIo(raw);
    Pair pair(carrier, peer);
    if (!pair.establish(context)) return 2;
    net::ByteRelayAdapter relay{local, pair.client, []{}, true, net::stream_relay::Delivery{}};
    Result local_send, peer_send, local_read, peer_read, up, down;
    std::array<std::uint8_t,5> hello{'h','e','l','l','o'}, world{'w','o','r','l','d'};
    auto ex = context.get_executor();
    context.restart();
    capy::run_async(ex)(run_task(net::stream_relay::upload(relay), up));
    capy::run_async(ex)(run_task(net::stream_relay::download(relay), down));
    if (cancel) {
        context.run_for(30ms);
        if (up.done || down.done) return 3;
        relay.cancel();
        context.restart();
        context.run_for(1s);
        if (!up.done || !down.done || up.ok || down.ok || !context.stopped()) return 4;
        return 0;
    }
    capy::run_async(ex)(write_close(client, hello, local_send));
    capy::run_async(ex)(respond(pair.server, world, peer_send));
    capy::run_async(ex)(read_all(client, local_read));
    capy::run_async(ex)(collect(pair.server, peer_read));
    context.run_for(3s);
    for (auto const* result : {&local_send, &peer_send, &local_read, &peer_read, &up, &down})
        if (!result->done || !result->ok) return 5;
    if (!std::ranges::equal(local_read.bytes, world) || !std::ranges::equal(peer_read.bytes, hello)) return 6;
    if (framed && (transport.closes != 1 || transport.cancels)) return 7;
    return 0;
}
}

int main() {
    for (bool uring : {false, true}) {
        if (uring && !corosio::has_uring) continue;
        for (bool fail : {false, true})
            if (auto result = async_close(uring, fail)) return (fail ? 20 : 10) + result;
        for (bool framed : {false, true})
            for (bool cancel : {false, true})
                if (auto result = exchange(uring, framed, cancel)) return (framed ? 50 : 30) + (cancel ? 10 : 0) + result;
    }
    std::println("Shadowsocks 2022 Corosio duplex relay and cancellation passed");
}
