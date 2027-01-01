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

auto serve(f::Stream& server, f::Command command, bool vision, f::Bytes payload, f::Bytes reply, bool& ok)
    -> capy::task<> {
    auto until = std::chrono::steady_clock::now() + 2s;
    relay::plugin::Destination peer;
    auto request = co_await server.accept(until, {}, &peer);
    if (!request || server.principal() != "user-0") co_return;
    if (command == f::Command::connect) {
        if (!*request || (**request).port != 443 || peer) co_return;
    } else if (command == f::Command::datagram) {
        if (*request || !peer || peer->port != 53) co_return;
    } else if (*request || peer) co_return;
    auto* constraints = nx_protocol_constraints(nx_builtin_vless());
    if (!constraints || !constraints->direct || bool(constraints->direct(server.state())) == vision) co_return;
    if (!co_await server.reply(true,until) || !co_await f::receive(server,payload) ||
        !co_await server.send(reply) || !co_await server.close_output()) co_return;
    ok = true;
}

template<class Backend>
auto run(Backend backend, f::Command command, bool vision, bool supports_vision) -> bool {
    io::io_context context(backend);
    f::Socket local(context), peer(context);
    if (io::connect_pair(local,peer)) return false;
    f::Data payload{1,2,3,4}, reply{9,8,7};
    auto wire = f::request(command,vision);
    if (wire.empty()) return false;
    if (vision) wire.append_range(f::framed(payload));
    else wire.append_range(payload);
    if (!f::send(peer,false,wire)) return false;
    t::detail::ApplicationConnection connection(local,f::records(false,true),{});
    t::detail::ByteStream carrier(connection);
    auto settings = vless_fixture::profile(true,supports_vision);
    if (!settings) return false;
    f::Stream stream(*settings,carrier);
    bool ok = false;
    capy::run_async(context.get_executor())(serve(stream,command,vision,payload,reply,ok));
    context.restart();
    (void)context.run_for(3s);
    if (!context.stopped()) {
        stream.cancel(); context.restart(); (void)context.run_for(1s); return false;
    }
    return ok && connection.idle() && f::matches(f::read(peer), f::Data{0,0}, reply, vision,true);
}

template<class Backend>
auto cases(Backend backend) -> bool {
    return run(backend,f::Command::connect,true,true) && run(backend,f::Command::multiplex,true,true) &&
           run(backend,f::Command::multiplex,false,false) && run(backend,f::Command::datagram,false,true) &&
           run(backend,f::Command::connect,false,false) && run(backend,f::Command::multiplex,false,true);
}

auto main() -> int {
    if (!cases(io::epoll)) return 1;
#if BOOST_COROSIO_HAVE_LIBURING
    if (!cases(io::uring)) return 2;
#endif
    std::println("VLESS TLS server, Vision, read-ahead, UDP fallback and multiplex passed");
}
