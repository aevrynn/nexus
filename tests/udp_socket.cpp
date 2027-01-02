#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
import std;
import relay.plugin;
import net.udp_dial;
import net.associated_udp_ingress;
import rules;
import capy;
import corosio;
import platform.socket_options;
namespace s = net::associated_udp;
static_assert(std::same_as<decltype(&::setsockopt),::platform::linux_socket_abi::SetOptionSignature>);
static_assert(SOL_SOCKET==::platform::linux_socket_abi::socket_level);
static_assert(IPPROTO_TCP==::platform::linux_socket_abi::tcp_level);
static_assert(SO_KEEPALIVE==::platform::linux_socket_abi::keepalive);

auto readable(s::UdpSocket& socket) -> bool {
    auto handles=socket.native_handles();
    auto it=std::ranges::find_if(handles,[](int fd){return fd>=0;});
    if (it==handles.end()) return false;
    auto ctx=corosio::make_io_context(false);
    corosio::udp_socket watch(ctx);
    auto fd=::dup(*it);
    if (fd<0) return false;
    if (watch.assign(fd)) { ::close(fd); return false; }
    bool ready=false;
    auto wait=[&]() -> capy::task<> {
        auto [ec]=co_await watch.wait(corosio::wait_type::read);
        ready=!ec;
    };
    capy::run_async(ctx.get_executor())(wait());
    (void)ctx.run_for(std::chrono::seconds(2));
    if (!ctx.stopped()) { watch.close(); ctx.run(); }
    return ready;
}

auto reply_space(s::UdpPeer peer) -> bool {
    auto codec = relay::plugin::load_proxy_request("module:socks5");
    if (!codec) return false;
    auto association=s::UdpAssociation::create(peer,peer, **codec);
    auto policy=rules::RouteProgram::compile_policy(std::span<rules::ProgramRule const>{},0,3);
    std::array<std::uint8_t,11> wire{0,0,0,1,127,0,0,1,0,53,42};
    if (!policy || !association || !association->admit(peer,wire)) return false;
    s::UdpIngress ingress(*association,*policy);
    auto local=peer; local.port=0;
    if (!ingress.open(local)) return false;
    auto ctx=corosio::make_io_context(false);
    int resumed=0;
    auto wait=[&]() -> capy::task<> {
        auto [ec]=co_await ingress.wait_reply_space();
        resumed+=ec ? -100 : 1;
    };
    auto arm=[&] {
        ctx.restart();
        capy::run_async(ctx.get_executor())(wait());
        ctx.poll();
    };
    auto queue=[&](s::UdpReplyStatus expected) {
        auto result=ingress.queue_tunnel_reply(peer,wire,2);
        return result && *result==expected;
    };
    arm();
    if (resumed!=1 || !queue(s::UdpReplyStatus::queued) || !queue(s::UdpReplyStatus::busy)) return false;
    arm();
    if (resumed!=1) return false;
    ingress.interrupt_replies(); ctx.poll();
    if (resumed!=2 || !queue(s::UdpReplyStatus::busy)) return false;
    arm();
    if (resumed!=2) return false;
    auto step=ingress.step();
    ctx.poll();
    if (!step || !step->delivered || resumed!=3 || !queue(s::UdpReplyStatus::queued)) return false;
    arm();
    if (resumed!=3) return false;
    ingress.close(); ctx.poll();
    return resumed==4 && !ingress.queue_tunnel_reply(peer,wire);
}

auto run(int family) -> bool {
    int fd=::socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if (fd<0) return false;
    struct Guard { int fd; ~Guard(){::close(fd);} } guard{fd};
    timeval timeout{2,0};
    if (::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))) return false;
    sockaddr_storage addr{}; socklen_t length;
    if (family==AF_INET) {
        auto& a=*reinterpret_cast<sockaddr_in*>(&addr); a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK); length=sizeof(a);
    } else {
        auto& a=*reinterpret_cast<sockaddr_in6*>(&addr); a.sin6_family=AF_INET6; a.sin6_addr=in6addr_loopback; length=sizeof(a);
    }
    if (::bind(fd,reinterpret_cast<sockaddr*>(&addr),length) || ::getsockname(fd,reinterpret_cast<sockaddr*>(&addr),&length)) return false;
    s::UdpPeer target{};
    if (family==AF_INET) {
        auto& a=*reinterpret_cast<sockaddr_in*>(&addr); target={4,{127,0,0,1},ntohs(a.sin_port)};
    } else {
        auto& a=*reinterpret_cast<sockaddr_in6*>(&addr); target.family=6; target.address[15]=1; target.port=ntohs(a.sin6_port);
    }
    s::UdpSocket socket;
    std::array<std::uint8_t,3> payload{1,2,3}, incoming{};
    auto empty=socket.peek(incoming); if (!empty || *empty || !socket.send(target,payload)) return false;
    sockaddr_storage peer{}; socklen_t peer_len=sizeof(peer);
    auto n=::recvfrom(fd,incoming.data(),incoming.size(),0,reinterpret_cast<sockaddr*>(&peer),&peer_len);
    if (n!=3 || incoming!=payload || ::sendto(fd,payload.data(),payload.size(),0,reinterpret_cast<sockaddr*>(&peer),peer_len)!=3) return false;
    if (!readable(socket)) return false;
    auto peeked=socket.peek(std::span(incoming).first(1)); if (!peeked) return false;
    auto packet=*peeked;
    if (!packet || packet->valid || packet->size!=3) return false;
    auto full=socket.peek(incoming);
    if (!full || !*full || !(**full).valid || (**full).source!=target || incoming!=payload) return false;
    auto consumed=socket.consume(); if (!consumed || !*consumed || **consumed!=3) return false;
    empty=socket.peek(incoming); if (!empty || *empty) return false;
    if (::sendto(fd,nullptr,0,0,reinterpret_cast<sockaddr*>(&peer),peer_len)!=0) return false;
    if (!readable(socket)) return false;
    peeked=socket.peek(incoming); if (!peeked) return false;
    packet=*peeked;
    if (!packet || !packet->valid || packet->size!=0 || packet->source!=target) return false;
    consumed=socket.consume(); if (!consumed || !*consumed || **consumed!=0) return false;
    net::UdpEndpoint remote{family==AF_INET ? std::uint8_t{4} : std::uint8_t{6},target.address,target.port};
    net::UdpDialSockets direct(nullptr, 43123);
    if (!direct.send(remote,payload)) return false;
    auto local=direct.local_endpoints()[0];
    if (!local || !local->port || local->port==43123) return false;
    peer_len=sizeof(peer);
    if (::recvfrom(fd,incoming.data(),incoming.size(),0,reinterpret_cast<sockaddr*>(&peer),&peer_len)!=3) return false;
    auto source_port=family==AF_INET ? reinterpret_cast<sockaddr_in*>(&peer)->sin_port :
                                      reinterpret_cast<sockaddr_in6*>(&peer)->sin6_port;
    if (ntohs(source_port)!=local->port) return false;
    socket.close();
    return !socket.send(target,payload) && !socket.peek(incoming) && !socket.consume() && reply_space(target);
}
int main() { return run(AF_INET) && run(AF_INET6) ? 0 : 1; }
