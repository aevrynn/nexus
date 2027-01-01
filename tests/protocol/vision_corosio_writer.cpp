#include <boost/corosio/backend.hpp>
#include <sys/socket.h>
#include <cerrno>
import std;
import crypto;
import plugin.vless.wire;
import plugin.vless.vision;
import relay.plugin;
import net.datagram_frame;
import net.stream_relay;
import tls.byte_stream;
import tls.application_io;
import tls.corosio_application;
import capy;
import corosio;
#include "vision_tls_fixture.hpp"

namespace f = vision_tls;
namespace io = corosio;
namespace t = tls;
using namespace std::chrono_literals;

struct Stream {
    io::local_stream_socket& socket; int close_mode=0; unsigned closes=0,cancels=0;
    auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t,int>> {
        auto [error,n]=co_await socket.read_some(capy::mutable_buffer(bytes.data(),bytes.size()));
        if (capy::is_eof(error)) co_return 0;
        if (error) co_return std::unexpected(1);
        co_return n;
    }
    auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
        while (!bytes.empty()) {
            auto [error,n]=co_await socket.write_some(capy::const_buffer(bytes.data(),bytes.size()));
            if (error || !n || n>bytes.size()) co_return false;
            bytes=bytes.subspan(n);
        }
        co_return true;
    }
    auto close_output() -> capy::task<bool> {
        ++closes;
        if (close_mode==2) {
            std::array<std::uint8_t,1> byte{};
            auto [error,n]=co_await socket.read_some(capy::mutable_buffer(byte.data(),byte.size()));
            (void)n; co_return !error && n > 0;
        }
        co_return close_mode==0 && !socket.shutdown(io::shutdown_send);
    }
    auto cancel() noexcept -> void { ++cancels; socket.cancel(); }
};

auto blocked_write(f::Stream& stream, bool& done, bool& success) -> capy::task<> {
    f::Data data(8192,42);
    success = co_await stream.send(data);
    done = true;
}

template<class Backend>
auto cancel_test(Backend backend) -> bool {
    io::io_context context(backend);
    f::Socket a(context),b(context);
    if (io::connect_pair(a,b)) return false;
    t::detail::ApplicationConnection connection(a,f::records(false,false),{});
    t::detail::ByteStream carrier(connection);
    auto settings = vless_fixture::profile(false,true);
    if (!settings) return false;
    f::Stream stream(*settings,carrier);
    bool started = false;
    capy::run_async(context.get_executor(),[&](bool ok) { started=ok; },
        [](std::exception_ptr) noexcept {})(f::connect(stream,false));
    context.restart(); (void)context.run_for(1s);
    if (!context.stopped() || !started) { stream.cancel(); return false; }
    std::array<char,4096> filler{};
    for (;;) {
        auto n=::send(a.native_handle(),filler.data(),filler.size(),MSG_DONTWAIT|MSG_NOSIGNAL);
        if (n>0 || (n<0 && errno==EINTR)) continue;
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) break;
        return false;
    }
    bool done = false, success = false;
    capy::run_async(context.get_executor())(blocked_write(stream,done,success));
    context.restart(); (void)context.run_for(30ms);
    bool waiting = !done && !connection.idle();
    stream.cancel(); context.restart(); (void)context.run_for(1s);
    return waiting && context.stopped() && done && !success && connection.idle() && !connection.active();
}

auto execute(f::Stream& stream, f::Bytes hello, f::Bytes record, f::Bytes tail, bool& done, bool& success)
    -> capy::task<> {
    if (co_await f::connect(stream,false)) {
        std::array<std::uint8_t, 256> buffer;
        auto n = co_await stream.read(buffer);
        if (n && *n == hello.size() && std::ranges::equal(hello,std::span(buffer).first(*n)) &&
            co_await stream.send(record) && co_await stream.send(tail))
            success = co_await stream.close_output();
    }
    done = true;
}

template<bool Adapted,class Backend>
auto run(Backend backend,int close_mode=0) -> bool {
    io::io_context context(backend);
    f::Socket a(context),b(context);
    if (io::connect_pair(a,b)) return false;
    Stream stream{a,close_mode}; net::ByteStreamAdapter adapter(stream);
    auto& socket=[&]() -> auto& { if constexpr (Adapted) return adapter; else return a; }();
    t::detail::ApplicationConnection connection(socket,f::records(false,false),{});
    t::detail::ByteStream carrier(connection);
    auto settings = vless_fixture::profile(false,true);
    if (!settings) return false;
    f::Stream writer(*settings,carrier);
    f::Data hello(85);
    hello[0]=0x16; hello[1]=hello[2]=3; hello[4]=80; hello[5]=2;
    hello[43]=32; hello[76]=0x13; hello[77]=1;
    std::ranges::copy(std::array<std::uint8_t,6>{0,0x2b,0,2,3,4},hello.begin()+79);
    f::Data response{0,0};
    response.append_range(f::framed(hello,f::vision::Action::more));
    if (!f::send(b,true,response,false)) return false;
    f::Data data(8192,0x55), tail{9,8,7};
    data[0]=0x17; data[1]=data[2]=3; data[3]=0x1f; data[4]=0xfb;
    bool success=false, done=false;
    capy::run_async(context.get_executor())(execute(writer,hello,data,tail,done,success));
    context.restart(); (void)context.run_for(close_mode == 2 ? 50ms : 3s);
    bool blocked = !done && stream.closes == 1;
    if (!context.stopped()) {
        writer.cancel(); context.restart(); (void)context.run_for(1s);
    }
    if (!context.stopped() || !done || !connection.idle() || (Adapted && stream.closes != 1)) return false;
    if (close_mode) return !success && stream.cancels >= 1 && (close_mode != 2 || blocked);
    return success && f::matches(f::read(b),f::request(f::Command::connect,true),data,true,false,tail);
}

int main() {
    if (!run<false>(io::epoll) || !run<true>(io::epoll) || !run<true>(io::epoll,1) || !run<true>(io::epoll,2) || !cancel_test(io::epoll)) return 1;
#if BOOST_COROSIO_HAVE_LIBURING
    if (!run<false>(io::uring) || !run<true>(io::uring) || !run<true>(io::uring,1) || !run<true>(io::uring,2) || !cancel_test(io::uring)) return 2;
#endif
    std::cout << "Vision writer TLS-to-raw ordering and shutdown passed\n";
}
