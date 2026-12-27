module platform.netlink_watch;
import std;
import platform.netlink_abi;
import platform.netlink_codec;

namespace platform::netlink {
    auto Watch::receive(std::span<std::uint8_t> input) -> std::expected<std::span<std::uint8_t const>,Failure> {
        abi::sockaddr_nl source{};unsigned size=sizeof(source);
        auto received=abi::recvfrom(fd_,input.data(),input.size(),abi::MSG_TRUNC,reinterpret_cast<abi::sockaddr*>(&source),&size);
        if(received<0) {
            auto code=error();
            return fail(code==std::errc::no_buffer_space?Error::uncertain:Error::system,code);
        }
        if(!received || static_cast<std::size_t>(received)>input.size())return fail(Error::uncertain);
        if(size!=sizeof(source)||source.nl_family!=abi::AF_NETLINK||source.nl_pid||!source.nl_groups||(source.nl_groups&~groups_))return fail(Error::protocol);
        return input.first(static_cast<std::size_t>(received));
    }

    auto Watch::open(std::span<int const> groups) noexcept -> std::expected<void,Failure> {
        if(fd_>=0 || groups.empty())return fail(Error::configuration);
        fd_=abi::socket(abi::AF_NETLINK,abi::SOCK_RAW|abi::SOCK_NONBLOCK|abi::SOCK_CLOEXEC,abi::NETLINK_ROUTE);
        if(fd_<0)return fail(Error::system,error());
        auto failure=[&](std::error_code code){close();return fail(Error::system,code);};
        abi::sockaddr_nl local{.nl_family=abi::AF_NETLINK};
        if(abi::bind(fd_,reinterpret_cast<abi::sockaddr const*>(&local),sizeof(local))<0)return failure(error());
        unsigned size=sizeof(local);
        if(abi::getsockname(fd_,reinterpret_cast<abi::sockaddr*>(&local),&size)<0)return failure(error());
        if(size!=sizeof(local)||local.nl_family!=abi::AF_NETLINK||!local.nl_pid||local.nl_groups){close();return fail(Error::protocol);}
        port_=local.nl_pid;
        for(auto group:groups) {
            if(group<1 || group>32){close();return fail(Error::configuration);}
            auto bit=std::uint32_t{1}<<(group-1);if(groups_&bit){close();return fail(Error::configuration);}
            if(auto code=abi::setsockopt(fd_,abi::SOL_NETLINK,abi::NETLINK_ADD_MEMBERSHIP,&group,sizeof(group)) ? error() : std::error_code{})return failure(code);
            groups_|=bit;
        }
        return {};
    }
}
