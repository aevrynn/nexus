import std;
import crypto;
import tls.client_flight;
import tls.corosio_application;
import tls.byte_stream;
import plugin.vless.wire;
import relay.plugin;
import capy;
import corosio;
#include "protocol/vless_stream_fixture.hpp"
namespace t=tls;
namespace fixture=vless_fixture;
namespace io = ::corosio;
static thread_local bool watch_allocations=false;
static thread_local std::size_t allocations=0;
void* operator new(std::size_t size) {
    if (watch_allocations) ++allocations;
    if (auto pointer=std::malloc(size ? size : 1)) return pointer;
    throw std::bad_alloc{};
}
void operator delete(void* pointer) noexcept { std::free(pointer); }
void operator delete(void* pointer,std::size_t) noexcept { std::free(pointer); }
using Socket=io::local_stream_socket;
using Stream=relay::plugin::Stream;
using Carrier=t::detail::ByteStream<Socket>;
auto secret(unsigned value) -> t::Secret { return t::Secret(::crypto::Bytes(32,static_cast<std::uint8_t>(value))); }
auto layer(t::RecordDirection direction,unsigned value) -> t::RecordLayer {
    auto root=secret(value);
    auto key=t::expand_label(::crypto::Hash::sha256,root.view(),"key",{},16),iv=t::expand_label(::crypto::Hash::sha256,root.view(),"iv",{},12);
    if (!key || !iv) std::abort();
    auto result=t::RecordLayer::create(direction,::crypto::Aead::aes_128_gcm,key->view(),iv->view());
    if (!result) std::abort(); return std::move(*result);
}
auto records() -> t::ApplicationRecords {
    return {layer(t::RecordDirection::send,1),layer(t::RecordDirection::receive,2),16385,16385,::crypto::Hash::sha256,
        ::crypto::Aead::aes_128_gcm,16,secret(1),secret(2),t::ApplicationRole::client};
}
auto main() -> int {
    static_assert(!std::is_polymorphic_v<Stream> && !std::is_polymorphic_v<Carrier>);
    auto context=io::make_io_context(false);
    Socket remote(context);
    t::detail::ApplicationConnection connection(remote,records(),{});
    auto client = fixture::profile(false), server = fixture::profile(true);
    auto vision_client = fixture::profile(false, true), vision_server = fixture::profile(true, true);
    if (!client || !server || !vision_client || !vision_server) return 1;
    allocations=0;
    watch_allocations=true;
    Carrier tls(connection);
    relay::plugin::StreamIo borrowed(tls);
    Stream outbound(*client,borrowed), inbound(*server,borrowed);
    Stream vision_out(*vision_client,borrowed), vision_in(*vision_server,borrowed);
    watch_allocations=false;
    if (allocations) {
        std::println("VLESS TLS stream construction unexpectedly allocated {} blocks", allocations);
        return 2;
    }
    std::println("VLESS TLS stream={} carrier={} borrowed={} reader={} lock={} allocations={}",
        sizeof(Stream),sizeof(Carrier),sizeof(borrowed),sizeof(t::detail::ApplicationStreamReader<Socket>),
        sizeof(capy::async_mutex),allocations);
    std::println("VLESS read={} write={}",sizeof(decltype(outbound.read({}))),sizeof(decltype(inbound.send({}))));
}
