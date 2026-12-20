module platform.netlink_watch;
import std;
import platform.netlink_abi;
import platform.netlink_codec;

namespace platform::netlink {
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
