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

auto execute(f::Stream& stream, bool mux, f::Bytes payload, f::Bytes reply, bool& ok) -> capy::task<> {
    if (!co_await f::connect(stream, mux) || !co_await stream.send(payload) ||
        !co_await f::receive(stream,reply) || !co_await stream.close_output()) co_return;
    ok = true;
}

template<class Backend>
auto run(Backend backend, bool mux, bool vision, bool direct = false) -> bool {
    io::io_context context(backend);
    f::Socket local(context), peer(context);
    if (io::connect_pair(local,peer)) return false;
    f::Data payload{1,2,3}, reply{9,8,7,6}, raw;
    if (direct) raw = {5,4,3,2,1};
    f::Data response{0,0};
    if (vision) response.append_range(f::framed(reply,direct ? f::vision::Action::direct : f::vision::Action::plain));
    else response.append_range(reply);
    if (!f::send(peer,true,response,!direct,raw) || (direct && peer.shutdown(io::shutdown_send))) return false;
    reply.append_range(raw);
    t::detail::ApplicationConnection connection(local,f::records(false,false),{});
    t::detail::ByteStream carrier(connection);
    auto settings = vless_fixture::profile(false,vision);
    if (!settings) return false;
    f::Stream stream(*settings,carrier);
    bool ok = false;
    capy::run_async(context.get_executor())(execute(stream,mux,payload,reply,ok));
    context.restart();
    (void)context.run_for(3s);
    if (!context.stopped()) {
        stream.cancel(); context.restart(); (void)context.run_for(1s); return false;
    }
    auto header = f::request(mux ? f::Command::multiplex : f::Command::connect,vision);
    return ok && connection.idle() && f::matches(f::read(peer),header,payload,vision,true);
}

template<class Backend>
auto relay_case(Backend backend, bool cancel) -> bool {
    io::io_context context(backend);
    f::Socket remote(context), peer(context), local(context), app(context);
    if (io::connect_pair(remote,peer) || io::connect_pair(local,app)) return false;
    t::detail::ApplicationConnection connection(remote,f::records(false,false),{});
    t::detail::ByteStream carrier(connection);
    auto settings = vless_fixture::profile(false,true);
    if (!settings) return false;
    f::Stream stream(*settings,carrier);
    bool started = false;
    capy::run_async(context.get_executor(),[&](bool ok) { started=ok; },
        [](std::exception_ptr) noexcept {})(f::connect(stream,false));
    context.restart(); (void)context.run_for(1s);
    if (!context.stopped() || !started) { stream.cancel(); return false; }
    f::Data payload{1,2,3}, reply{9,8,7,6};
    if (!cancel) {
        f::Data response{0,0};
        response.append_range(f::framed(reply));
        if (!f::send(peer,true,response) ||
            ::send(app.native_handle(),payload.data(),payload.size(),MSG_NOSIGNAL) != static_cast<ssize_t>(payload.size()) ||
            app.shutdown(io::shutdown_send)) return false;
    }
    net::ByteRelayAdapter adapter(local,stream,[] {},true,net::stream_relay::Delivery{});
    bool up = false, down = false, uploaded = false, downloaded = false;
    capy::run_async(context.get_executor(),[&](bool result) { up=true; uploaded=result; },
        [](std::exception_ptr) noexcept {})(net::stream_relay::upload(adapter));
    capy::run_async(context.get_executor(),[&](bool result) { down=true; downloaded=result; },
        [](std::exception_ptr) noexcept {})(net::stream_relay::download(adapter));
    context.restart(); (void)context.run_for(cancel ? 30ms : 3s);
    if (cancel) {
        bool waiting = !up && !down && !connection.idle();
        adapter.cancel(); context.restart(); (void)context.run_for(1s);
        return waiting && context.stopped() && up && down && !uploaded && !downloaded &&
               connection.idle() && !connection.active();
    }
    if (!context.stopped()) {
        adapter.cancel(); context.restart(); (void)context.run_for(1s); return false;
    }
    std::array<std::uint8_t,1> tail;
    return up && down && uploaded && downloaded && f::read(app) == reply &&
           ::recv(app.native_handle(),tail.data(),1,MSG_DONTWAIT) == 0 &&
           f::matches(f::read(peer),f::request(f::Command::connect,true),payload,true,true);
}

template<class Backend>
auto cases(Backend backend) -> bool {
    return run(backend,false,true) && run(backend,true,true) && run(backend,true,false) &&
           run(backend,false,true,true) && relay_case(backend,false) && relay_case(backend,true);
}

auto main() -> int {
    if (!cases(io::epoll)) return 1;
#if BOOST_COROSIO_HAVE_LIBURING
    if (!cases(io::uring)) return 2;
#endif
    std::println("VLESS Vision TLS client early upload, response suffix, relay FIN and cancellation passed");
}
