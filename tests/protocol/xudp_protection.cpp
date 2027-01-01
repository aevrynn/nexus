#if defined(__linux__)
#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <boost/corosio/backend.hpp>
import std;
import net.datagram_frame;
import net.packet_channel;
import plugin.vless.wire;
import plugin.vless.datagram;
import plugin.vless.association;
import capy;
import corosio;
import platform.socket_options;
import platform.unique_fd;
import net.udp_socket;
import rules;
import net.packet_ports;
import net.packet_server;
import net.packet_activity;
#include "xudp_fixture.hpp"

namespace {
    namespace io=::corosio;
    using namespace std::chrono_literals;
    using Bytes=std::vector<std::uint8_t>;
    enum class Mode { allow, deny, expire, cancel, change, timeout };

    struct Stream {
        Bytes input,output;
        std::size_t offset=0;
        bool closed=false;
        auto read(std::span<std::uint8_t> buffer) -> capy::task<std::expected<std::size_t,int>> {
            if (closed) co_return std::unexpected(1);
            // Split the first frame to exercise the decoder's owned payload.
            auto n=std::min({buffer.size(),input.size()-offset,offset ? input.size() : std::size_t{5}});
            std::copy_n(input.data()+offset,n,buffer.begin());
            offset+=n;
            co_return n;
        }
        auto write(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            output.insert(output.end(),bytes.begin(),bytes.end());
            co_return !closed;
        }
        auto cancel() noexcept -> void { closed=true; }
    };
    struct Resolver {
        io::io_context& context;
        auto resolve(xudp_fixture::Address const&) -> capy::task<std::expected<std::vector<net::UdpEndpoint>,int>> {
            co_return std::unexpected(1);
        }
        auto cancel() noexcept -> void {}
    };
    struct Counts {
        std::uint64_t generation=1;
        unsigned sent=0;
    };
    struct Accounting : net::channel::NoServerAccounting {
        Counts& counts;
        auto network_version() const noexcept -> std::uint64_t { return counts.generation; }
        auto current(net::channel::ServerToken,std::uint64_t version) const noexcept -> bool { return counts.generation==version; }
        auto delivered(net::channel::ServerToken,bool upstream,std::size_t bytes) noexcept -> void {
            if (upstream && bytes==1) ++counts.sent;
        }
    };
    using Server=net::channel::ServerIo<Stream,Resolver,net::channel::ServerDirect,Accounting>;
    auto read(Server& server,Mode mode,bool& ok) -> capy::task<> {
        auto result=co_await server.read_one();
        if (mode==Mode::cancel) { ok=!result; co_return; }
        if (!result) co_return;
        if (mode==Mode::allow && !co_await server.read_one()) co_return;
        ok=true;
    }
    auto quiet(int udp) -> bool {
        char byte;
        return ::recv(udp,&byte,1,MSG_DONTWAIT)<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
    }
    auto bridge(io::io_context& ctx,Server& server,Counts& counts,int listener,int udp,Mode mode,bool& ok)
        -> capy::task<> {
        auto until=std::chrono::steady_clock::now()+2s;
        io::posix_stream_descriptor accept_ready(ctx),request_ready(ctx);
        platform::UniqueFd watched{::dup(listener)};
        if (!watched || accept_ready.assign(watched.get())) co_return;
        (void)watched.release();
        auto [ec]=co_await io::timeout(accept_ready.wait(io::wait_type::read),until);
        if (ec) co_return;
        platform::UniqueFd accepted{::accept4(listener,nullptr,nullptr,SOCK_CLOEXEC|SOCK_NONBLOCK)};
        if (!accepted || request_ready.assign(accepted.get())) co_return;
        int fd=accepted.release();
        auto [failed]=co_await io::timeout(request_ready.wait(io::wait_type::read),until);
        char byte{};
        if (failed || ::recv(fd,&byte,1,MSG_DONTWAIT)!=1 || byte!=1 || counts.sent || !quiet(udp)) co_return;
        // The kernel discards SCM_RIGHTS descriptors not requested by recv().
        if (mode==Mode::cancel) server.cancel();
        else if (mode==Mode::expire) {
            auto expired=co_await server.expire_one(std::chrono::steady_clock::now()+20s,10s);
            if (!expired || !*expired) co_return;
        } else if (mode!=Mode::timeout) {
            if (mode==Mode::change) ++counts.generation;
            char ack=mode==Mode::deny ? 1 : 0;
            ok=::send(fd,&ack,1,MSG_NOSIGNAL|MSG_DONTWAIT)==1;
            co_return;
        }
        auto [closed]=co_await io::timeout(request_ready.wait(io::wait_type::read),until);
        ok=!closed && ::recv(fd,&byte,1,MSG_DONTWAIT)==0;
    }
    auto run(Mode mode) -> bool {
        char directory[]="/tmp/nexus-xudp-XXXXXX";
        if (!::mkdtemp(directory)) return false;
        struct Cleanup {
            std::string dir,path=dir+"/protect";
            ~Cleanup() { ::unlink(path.c_str()); ::rmdir(dir.c_str()); }
        } cleanup{directory};
        platform::UniqueFd listener{::socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};
        sockaddr_un path{};
        path.sun_family=AF_UNIX;
        std::ranges::copy(cleanup.path,path.sun_path);
        if (!listener || ::bind(listener.get(),reinterpret_cast<sockaddr*>(&path),sizeof(path)) || ::listen(listener.get(),2)) return false;
        platform::UniqueFd udp{::socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};
        sockaddr_in origin{};
        origin.sin_family=AF_INET;
        origin.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        socklen_t size=sizeof(origin);
        if (!udp || ::bind(udp.get(),reinterpret_cast<sockaddr*>(&origin),size) ||
            ::getsockname(udp.get(),reinterpret_cast<sockaddr*>(&origin),&size)) return false;
        auto policy=rules::RouteProgram::compile_policy(std::span<rules::ProgramRule const>{},0,3);
        if (!policy) return false;

        io::io_context context(io::epoll);
        Resolver resolver{context};
        Stream stream;
        platform::SocketBinding binding;
        binding.protect_path=cleanup.path;
        binding.inet4_bind_address=std::array<std::uint8_t,4>{127,0,0,1};
        Counts counts;
        Server server(stream,resolver,xudp_fixture::transport(),nullptr,*policy,2,nullptr,{},&binding,Accounting{{},counts});
        xudp_fixture::Address target;
        target.length=4; target.bytes[0]=127; target.bytes[3]=1; target.port=ntohs(origin.sin_port);
        for (std::uint8_t i=1;i<=2;++i) {
            auto frame=xudp_fixture::encode(xudp_fixture::Frame{7,i==1 ? xudp_fixture::Kind::open : xudp_fixture::Kind::data,
                                                true,false,target,{},std::span(&i,1)});
            if (!frame) return false;
            stream.input.insert(stream.input.end(),frame->begin(),frame->end());
        }
        bool sent=false,checked=false;
        capy::run_async(context.get_executor())(bridge(context,server,counts,listener.get(),udp.get(),mode,checked));
        capy::run_async(context.get_executor())(read(server,mode,sent));
        (void)context.run();
        if (!sent || !checked) return false;
        if (mode==Mode::allow) {
            for (int i=1;i<=2;++i) {
                char byte;
                if (::recv(udp.get(),&byte,1,MSG_DONTWAIT)!=1 || byte!=i) return false;
            }
            return counts.sent==2 && stream.output.empty() && quiet(udp.get());
        }
        if (counts.sent || !quiet(udp.get())) return false;
        if (mode==Mode::cancel || mode==Mode::change) return stream.output.empty();
        auto end=xudp_fixture::parse(stream.output);
        return end && end->consumed==stream.output.size() &&
               end->packet.kind==xudp_fixture::Kind::end && end->packet.id==7 && end->packet.failed==(mode!=Mode::expire);
    }
}
int main() {
    for (auto mode:{Mode::allow,Mode::deny,Mode::expire,Mode::cancel,Mode::change,Mode::timeout})
        if (!run(mode)) return 1+static_cast<int>(mode);
}
#else
int main() {}
#endif
