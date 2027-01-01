import std;
import grpc.headers;
import grpc.session;
import grpc.stream;
import net.socket_stream;
import tls.byte_stream;
import relay.plugin;
import net.datagram_frame;
import plugin.vless.wire;
import capy;
import corosio;
import relay.module_loader;
#include "support/grpc_test_profile.hpp"
#include "protocol/vless_stream_fixture.hpp"
namespace g=grpc;
namespace fixture=vless_fixture;
namespace io = ::corosio;
using namespace std::chrono_literals;
struct ReadPolicy {
    using Error=tls::detail::ByteStreamError;
    static auto convert(g::Failure failure) noexcept -> Error {
        return failure.error==g::Error::state ? Error::state : failure.error==g::Error::transport ||
            failure.error==g::Error::timeout || failure.error==g::Error::canceled ? Error::io : Error::protocol;
    }
};
using Lower=net::SocketByteStream<io::local_stream_socket>;
using Channel=g::Channel<Lower,ReadPolicy>;
using Client=relay::plugin::Stream;
using Inbound=relay::plugin::Stream;
struct Result {bool done=false,passed=false;};
auto failure() -> capy::results<> {return {std::make_error_code(std::errc::io_error)};}
auto client_app(Channel& channel,std::span<std::uint8_t const> payload,bool mux)
    -> capy::task<capy::results<>> {
    auto profile=fixture::profile(false);
    if (!profile) co_return failure();
    Client client(*profile,channel);
    if (!co_await client.connect({io::ipv4_address::loopback(),1234}, {}, mux, g::Clock::now()+3s, {}) ||
        !co_await client.send(payload) || !co_await client.close_output()) co_return failure();
    std::array<std::uint8_t,137> bytes{};std::size_t offset=0;
    for (;;) {
        auto got=co_await client.read(bytes);if (!got || *got>payload.size()-offset) co_return failure();
        if (!*got) break;
        if (!std::ranges::equal(std::span(bytes).first(*got),payload.subspan(offset,*got))) co_return failure();
        offset+=*got;
    }
    co_return offset==payload.size() ? capy::results<>{} : failure();
}
auto server_app(Channel& channel,std::span<std::uint8_t const> payload,bool mux) -> capy::task<capy::results<>> {
    if (!co_await channel.accept(g::Clock::now()+3s)) co_return failure();
    auto profile = fixture::profile(true);
    if (!profile) co_return failure();
    Inbound inbound(*profile, channel);
    auto header = co_await inbound.accept(g::Clock::now()+3s, {});
    if (!header || header->has_value() == mux || inbound.principal() != "user-0") co_return failure();
    if (!mux) {
        auto const& request = **header;
        if (request.port != 1234 || request.family != net::ProxyAddressFamily::ipv4 ||
            !std::ranges::equal(std::span(request.bytes).first(request.length),
                                std::array<std::uint8_t,4>{127,0,0,1})) co_return failure();
    }
    if (!co_await inbound.reply(true,g::Clock::now()+3s)) co_return failure();
    auto [delayed]=co_await io::delay(40ms);if (delayed) co_return failure();
    std::array<std::uint8_t,1031> bytes{};std::size_t offset=0;
    for (;;) {
        auto got=co_await inbound.read(bytes);if (!got || *got>payload.size()-offset) co_return failure();
        if (!*got) break;
        if (!std::ranges::equal(std::span(bytes).first(*got),payload.subspan(offset,*got))) co_return failure();
        offset+=*got;
    }
    if (offset!=payload.size() || !co_await inbound.send(payload) || !co_await inbound.close_output()) co_return failure();
    co_return capy::results<>{};
}
auto run(Channel& client,Channel& server,std::span<std::uint8_t const> payload,bool mux,Result& result) -> capy::task<> {
    try {
        auto [error,cr,sr,ca,sa]=co_await capy::when_all(client.run(),server.run(),client_app(client,payload,mux),server_app(server,payload,mux));
        (void)cr;(void)sr;(void)ca;(void)sa;
        result.passed=!error && client.finished() && server.finished() && client.drained() && server.drained() && !client.failure() && !server.failure();
    } catch (...) {client.cancel();server.cancel();}
    result.done=true;
}
auto main() -> int {
    static_assert(!std::is_polymorphic_v<Client> && !std::is_polymorphic_v<Inbound>);
    static_assert(std::is_same_v<decltype(std::declval<Channel&>().read(std::span<std::uint8_t>{})),capy::task<std::expected<std::size_t,tls::detail::ByteStreamError>>>);
    for (bool uring:{false,true}) for (bool mux:{false,true}) {
        auto context=io::make_io_context(uring);io::local_stream_socket left(context),right(context);
        if (io::connect_pair(left,right)) return 1;
        auto profile=grpc_test_profile("nexus.Service","host",false);if (!profile) return 2;
        g::Limits limits{2048,1032,1024,131072,64,4194304};
        auto cp=g::Session::create(g::Role::client,*profile,g::ResponsePolicy::standard,limits);
        auto sp=g::Session::create(g::Role::server,*profile,g::ResponsePolicy::standard,limits);if (!cp || !sp) return 3;
        Lower cl(left),sl(right);Channel c(cl,std::move(*cp),g::Clock::now()+4s),s(sl,std::move(*sp),g::Clock::now()+4s);
        std::vector<std::uint8_t> payload(131072);for (std::size_t i=0;i<payload.size();++i) payload[i]=static_cast<std::uint8_t>(i*37);
        Result result;capy::run_async(context.get_executor())(run(c,s,payload,mux,result));context.run_for(5s);
        if (!result.done || !context.stopped()) std::_Exit(65);
        if (!result.passed) {std::println("failed backend={} mux={}",uring,mux);return 4;}
    }
    std::println("Shared VLESS parser/response/relay over direct gRPC read tasks: TCP and mux, small-window128KiB, independent FIN and full graceful H2 EOF both backends passed");
    std::println("gRPC plugin stream size {}", sizeof(Client));
}
