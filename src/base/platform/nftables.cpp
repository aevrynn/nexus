module;
#include <cerrno>
#include <linux/netlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

module platform.nftables;
import std;
import platform.linux_random;

namespace platform::nftables {
    namespace {
        auto error() noexcept -> std::error_code {return {errno,std::generic_category()};}
    }

    auto Table::close_socket() noexcept -> void {
        if (socket_>=0) { (void)::close(socket_); socket_=-1; }
    }

    auto Table::exchange(Transaction const& request,Clock::time_point deadline) -> ExchangeResult {
        sockaddr_nl kernel{.nl_family=AF_NETLINK};
        auto sent=::sendto(socket_,request.bytes.data(),request.bytes.size(),0,
            reinterpret_cast<sockaddr const*>(&kernel),sizeof kernel);
        if (sent<0) return {error(),true};
        if (static_cast<std::size_t>(sent)!=request.bytes.size()) return {std::make_error_code(std::errc::io_error),false};
        auto first=sequence_;
        sequence_=request.end;
        auto span_len=sequence_-first;
        if (span_len<2) return {std::make_error_code(std::errc::protocol_error),false};
        std::vector<std::uint8_t> acknowledgements(span_len,0);
        auto remaining=span_len-2;
        while (Clock::now()<deadline) {
            auto delay=std::chrono::ceil<std::chrono::milliseconds>(deadline-Clock::now()).count();
            auto timeout=static_cast<int>(std::clamp<std::int64_t>(delay,0,std::numeric_limits<int>::max()));
            pollfd descriptor{socket_,POLLIN,0};
            auto ready=::poll(&descriptor,1,timeout);
            if (ready<0) {
                if (errno==EINTR) continue;
                return {error(),false};
            }
            if (!ready) break;
            alignas(nlmsghdr) std::array<std::uint8_t,32768> buffer;
            sockaddr_nl sender{};
            socklen_t width=sizeof sender;
            auto received=::recvfrom(socket_,buffer.data(),buffer.size(),MSG_TRUNC,
                reinterpret_cast<sockaddr*>(&sender),&width);
            if (received<0) {
                if (errno==EAGAIN || errno==EINTR) continue;
                return {error(),false};
            }
            if (sender.nl_pid!=0 || sender.nl_family!=AF_NETLINK || received>static_cast<ssize_t>(buffer.size()))
                return {std::make_error_code(std::errc::protocol_error),false};
            for (auto offset=std::size_t{}; offset<static_cast<std::size_t>(received);) {
                nlmsghdr header{};
                if (std::size_t(received)-offset<sizeof header)
                    return {std::make_error_code(std::errc::protocol_error),false};
                std::memcpy(&header,buffer.data()+offset,sizeof header);
                if (header.nlmsg_len<sizeof header || header.nlmsg_len>std::size_t(received)-offset)
                    return {std::make_error_code(std::errc::protocol_error),false};
                if (header.nlmsg_seq>=first && header.nlmsg_seq<sequence_ && header.nlmsg_type==NLMSG_ERROR) {
                    if (header.nlmsg_len<NLMSG_LENGTH(sizeof(nlmsgerr)))
                        return {std::make_error_code(std::errc::protocol_error),false};
                    nlmsgerr ack{};
                    std::memcpy(&ack,buffer.data()+offset+NLMSG_HDRLEN,sizeof ack);
                    if (ack.error) return {{-ack.error,std::generic_category()},true,header.nlmsg_seq};
                    auto index=header.nlmsg_seq-first;
                    if (index && index<span_len-1 && !acknowledgements[index]) {
                        acknowledgements[index]=1;
                        --remaining;
                    }
                }
                offset+=NLMSG_ALIGN(header.nlmsg_len);
            }
            if (!remaining) return {{},false};
        }
        return {std::make_error_code(std::errc::timed_out),false};
    }

    // A separate owner socket removes the unhooked probe table on every exit,
    // including a lost ACK. Never replay the production transaction.
    auto Table::probe_local_fib(Clock::time_point deadline) -> std::expected<bool,std::error_code> {
        Table probe;
        std::array<std::uint64_t,2> token{};
        if (auto random=secure_random(std::as_writable_bytes(std::span(token)));!random)
            return std::unexpected(random.error());
        auto name=std::format("nexus_auto_redirect_probe_{:016x}{:016x}",token[0],token[1]);
        auto tx=encode_fib_probe(name,probe.sequence_);
        probe.socket_=::socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_NETFILTER);
        if (probe.socket_<0) return std::unexpected(error());
        auto res=probe.exchange(tx,deadline);
        if (!res.error) return true;
        // Only the rule immediately before BATCH_END tests expression support.
        if (res.rejected_seq==tx.end-2 && (res.error==std::errc::operation_not_supported ||
                                         res.error==std::errc::no_such_file_or_directory)) return false;
        return std::unexpected(res.error);
    }

    Table::~Table() { close_socket(); }
    auto Table::start(Redirect const& redirect,Clock::time_point deadline) -> std::error_code {
        if (socket_>=0) return std::make_error_code(std::errc::operation_in_progress);
        std::array<std::uint64_t,2> token{};
        if (auto random=secure_random(std::as_writable_bytes(std::span(token)));!random) return random.error();
        name_=std::format("nexus_auto_redirect_{:016x}{:016x}",token[0],token[1]);
        auto plan=encode_staged(name_,redirect,sequence_,0,{},{},false,false);
        if (!plan) return plan.error();
        socket_=::socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_NETFILTER);
        if (socket_<0) return error();
        int buf_sz=4*1024*1024;
        if (::setsockopt(socket_,SOL_SOCKET,SO_SNDBUFFORCE,&buf_sz,sizeof buf_sz)<0)
            (void)::setsockopt(socket_,SOL_SOCKET,SO_SNDBUF,&buf_sz,sizeof buf_sz);
        if (::setsockopt(socket_,SOL_SOCKET,SO_RCVBUFFORCE,&buf_sz,sizeof buf_sz)<0)
            (void)::setsockopt(socket_,SOL_SOCKET,SO_RCVBUF,&buf_sz,sizeof buf_sz);
        sockaddr_nl local{.nl_family=AF_NETLINK};
        if (::bind(socket_,reinterpret_cast<sockaddr*>(&local),sizeof local)<0) {
            auto ec=error(); close_socket(); return ec;
        }
        auto cleanup_table=[&]{
            if (auto del=encode(name_,nullptr,sequence_)) (void)exchange(*del,Clock::now()+std::chrono::seconds(1));
            close_socket(); owned_=false; active_chains_.clear(); active_sets_.clear(); had_tproxy_=false; dirty_=false;
        };
        bool created_table=false;
        for (auto const& tx : plan->setup) {
            auto res=exchange(tx,deadline);
            if (!res.error) { created_table=true; continue; }
            if (created_table || !res.rejected) cleanup_table();
            else { close_socket(); owned_=false; }
            return res.error;
        }
        auto result=exchange(plan->commit,deadline);
        if (result.error) {
            if (created_table || !result.rejected) cleanup_table();
            else { close_socket(); owned_=false; }
            return result.error;
        }
        active_chains_=std::move(plan->chain_names); active_sets_=std::move(plan->set_names); gen_=0; had_tproxy_=redirect.tproxy_mark!=0; owned_=true; dirty_=false;
        return {};
    }

    auto Table::replace(Redirect const& redirect,Clock::time_point deadline) -> std::error_code {
        if (!owned_ || socket_<0 || dirty_) return std::make_error_code(std::errc::not_connected);
        auto const next_gen=gen_+1;
        auto plan=encode_staged(name_,redirect,sequence_,next_gen,active_chains_,active_sets_,true,had_tproxy_);
        if (!plan) return plan.error();
        bool const staged=!plan->setup.empty();
        bool staged_created=false;
        auto cleanup_new=[&]{
            if (plan->chain_names.empty() && plan->set_names.empty()) return;
            if (auto del=encode_cleanup_staged(name_,plan->chain_names,plan->set_names,sequence_);
                !del || exchange(*del,Clock::now()+std::chrono::seconds(1)).error) dirty_=true;
        };
        for (auto const& tx : plan->setup) {
            auto res=exchange(tx,deadline);
            if (!res.error) { staged_created=true; continue; }
            if (!res.rejected) { dirty_=true; return res.error; }
            if (staged_created) cleanup_new();
            return res.error;
        }
        auto result=exchange(plan->commit,deadline);
        if (result.error) {
            if (!result.rejected) { dirty_=true; return result.error; }
            if (staged) cleanup_new();
            return result.error;
        }
        active_chains_=std::move(plan->chain_names); active_sets_=std::move(plan->set_names); gen_=next_gen; had_tproxy_=redirect.tproxy_mark!=0;
        return {};
    }

    auto Table::stop(Clock::time_point deadline) -> std::error_code {
        if (!owned_) { close_socket(); return {}; }
        auto messages=encode(name_,nullptr,sequence_);
        auto result=messages ? exchange(*messages,deadline).error : messages.error();
        close_socket();
        owned_=false; dirty_=false; had_tproxy_=false; active_chains_.clear(); active_sets_.clear();
        if (!result || result==std::errc::no_such_file_or_directory) return {};
        return result;
    }
}
