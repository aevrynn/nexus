// Linux LP64 (x86_64 / aarch64) netlink ABI module.
module;
#if (!defined(__x86_64__) && !defined(__aarch64__)) || !defined(__LP64__)
#error "This netlink boundary is verified for Linux x86-64 / aarch64 LP64 only"
#endif
#include <cstddef>
#include <signal.h>

namespace platform::netlink_abi_detail {
    struct sockaddr {
        unsigned short sa_family;
        char sa_data[14];
    };
    struct pollfd {
        int fd;
        short int events;
        short int revents;
    };
    extern "C" int socket (int __domain, int __type, int __protocol) noexcept (true);
    extern "C" int setsockopt (int, int, int, void const*, unsigned int) noexcept (true);
    extern "C" int bind (int __fd, const struct sockaddr * __addr, unsigned int __len) noexcept (true);
    extern "C" int getsockname (int __fd, struct sockaddr * __addr, unsigned int * __len) noexcept (true);
    extern "C" std::ptrdiff_t sendto (int __fd, const void *__buf, std::size_t __n, int __flags, const struct sockaddr * __addr, unsigned int __addr_len);
    extern "C" std::ptrdiff_t recvfrom (int __fd, void * __buf, std::size_t __n, int __flags, struct sockaddr * __addr, unsigned int * __addr_len);
    extern "C" int close (int __fd);
    extern "C" int poll (struct pollfd *__fds, unsigned long __nfds, int __timeout) ;
    extern "C" std::ptrdiff_t readlink (const char * __path, char * __buf, std::size_t __len) noexcept (true) ;
    extern "C" int *__errno_location (void) noexcept (true) ;
    extern "C" int ioctl (int __fd, unsigned long int __request, ...) noexcept (true);
    extern "C" int fcntl (int __fd, int __cmd, ...);
    extern "C" int unshare (int __flags) noexcept (true);
    extern "C" std::ptrdiff_t write (int __fd, const void *__buf, std::size_t __n) ;
    extern "C" std::ptrdiff_t read (int __fd, void *__buf, std::size_t __nbytes) ;
    extern "C" int open (const char *__file, int __oflag, ...) ;
}

#undef SIGINT
#undef SIGTERM
#undef SIGHUP
#undef SIG_BLOCK
#undef SIG_SETMASK

export module platform.netlink_abi;
import std;

export namespace platform::netlink_abi {
    using ::sigset_t;
    using platform::netlink_abi_detail::sockaddr;
    using platform::netlink_abi_detail::pollfd;
    using ::sigemptyset;
    using ::sigaddset;
    using ::pthread_sigmask;
    using platform::netlink_abi_detail::socket;
    using platform::netlink_abi_detail::setsockopt;
    using platform::netlink_abi_detail::bind;
    using platform::netlink_abi_detail::getsockname;
    using platform::netlink_abi_detail::sendto;
    using platform::netlink_abi_detail::recvfrom;
    using platform::netlink_abi_detail::close;
    using platform::netlink_abi_detail::poll;
    using platform::netlink_abi_detail::readlink;
    using platform::netlink_abi_detail::__errno_location;
    using platform::netlink_abi_detail::ioctl;
    using platform::netlink_abi_detail::fcntl;
    using platform::netlink_abi_detail::unshare;
    using platform::netlink_abi_detail::write;
    using platform::netlink_abi_detail::read;
    using platform::netlink_abi_detail::open;
    struct sockaddr_nl {
        unsigned short nl_family;
        unsigned short nl_pad;
        std::uint32_t nl_pid;
        std::uint32_t nl_groups;
    };
    struct nlmsghdr {
        std::uint32_t nlmsg_len;
        std::uint16_t nlmsg_type;
        std::uint16_t nlmsg_flags;
        std::uint32_t nlmsg_seq;
        std::uint32_t nlmsg_pid;
    };
    struct nlmsgerr {
        int error;
        struct nlmsghdr msg;
    };
    struct ifinfomsg {
        unsigned char ifi_family;
        unsigned char __ifi_pad;
        unsigned short ifi_type;
        int ifi_index;
        unsigned ifi_flags;
        unsigned ifi_change;
    };
    struct ifaddrmsg {
        std::uint8_t ifa_family;
        std::uint8_t ifa_prefixlen;
        std::uint8_t ifa_flags;
        std::uint8_t ifa_scope;
        std::uint32_t ifa_index;
    };
    struct ifa_cacheinfo {
        std::uint32_t ifa_prefered;
        std::uint32_t ifa_valid;
        std::uint32_t cstamp;
        std::uint32_t tstamp;
    };
    struct ndmsg {
        std::uint8_t family;
        std::uint8_t pad1;
        std::uint16_t pad2;
        std::int32_t index;
        std::uint16_t state;
        std::uint8_t flags, type;
    };
    static_assert(sizeof(ndmsg)==12);
    struct rtmsg {
        unsigned char rtm_family;
        unsigned char rtm_dst_len;
        unsigned char rtm_src_len;
        unsigned char rtm_tos;
        unsigned char rtm_table;
        unsigned char rtm_protocol;
        unsigned char rtm_scope;
        unsigned char rtm_type;
        unsigned rtm_flags;
    };
    struct rtattr {
        unsigned short rta_len;
        unsigned short rta_type;
    };
    struct rta_cacheinfo {
        std::uint32_t rta_clntref;
        std::uint32_t rta_lastuse;
        std::int32_t rta_expires;
        std::uint32_t rta_error;
        std::uint32_t rta_used;
        std::uint32_t rta_id;
        std::uint32_t rta_ts;
        std::uint32_t rta_tsage;
    };
    struct fib_rule_hdr {
        std::uint8_t family;
        std::uint8_t dst_len;
        std::uint8_t src_len;
        std::uint8_t tos;
        std::uint8_t table;
        std::uint8_t res1;
        std::uint8_t res2;
        std::uint8_t action;
        std::uint32_t flags;
    };
    struct netconfmsg {
        std::uint8_t ncm_family;
    };
    inline constexpr int AF_UNSPEC=0;
    inline constexpr int AF_INET=2;
    inline constexpr int AF_INET6=10;
    inline constexpr int AF_NETLINK=16;
    inline constexpr int NETLINK_ROUTE=0;
    inline constexpr int SOCK_RAW=3;
    inline constexpr int SOCK_NONBLOCK=2048;
    inline constexpr int SOCK_CLOEXEC=524288;
    inline constexpr int MSG_TRUNC=32;
    inline constexpr int NLMSG_NOOP=1;
    inline constexpr int NLMSG_ERROR=2;
    inline constexpr int NLMSG_DONE=3;
    inline constexpr int NLMSG_OVERRUN=4;
    inline constexpr int NLM_F_APPEND=2048;
    inline constexpr int NLM_F_REQUEST=1;
    inline constexpr int NLM_F_ACK=4;
    inline constexpr int NLM_F_EXCL=512;
    inline constexpr int NLM_F_CREATE=1024;
    inline constexpr int NLM_F_DUMP=768;
    inline constexpr int NLM_F_DUMP_INTR=16;
    inline constexpr int NLM_F_MULTI=2;
    inline constexpr int RTM_DELLINK=17;
    inline constexpr int RTM_GETLINK=18;
    inline constexpr int RTM_NEWLINK=16;
    inline constexpr int RTM_NEWADDR=20;
    inline constexpr int RTM_DELADDR=21;
    inline constexpr int RTM_GETADDR=22;
    inline constexpr int RTM_NEWROUTE=24;
    inline constexpr int RTM_DELROUTE=25;
    inline constexpr int RTM_GETROUTE=26;
    inline constexpr int RTM_NEWNEIGH=28;
    inline constexpr int RTM_GETNEIGH=30;
    inline constexpr int NDA_DST=1;
    inline constexpr int NDA_LLADDR=2;
    inline constexpr int NUD_VALID_ETHERNET=0x9e;
    inline constexpr int IFLA_IFNAME=3;
    inline constexpr int IFLA_MTU=4;
    inline constexpr int IFLA_IFALIAS=20;
    inline constexpr int IFLA_LINKINFO=18;
    inline constexpr int IFLA_INFO_KIND=1;
    inline constexpr int IFLA_AF_SPEC=26;
    inline constexpr int IFLA_INET6_ADDR_GEN_MODE=8;
    inline constexpr int IN6_ADDR_GEN_MODE_NONE=1;
    inline constexpr int IFA_LOCAL=2;
    inline constexpr int IFA_ADDRESS=1;
    inline constexpr int IFA_FLAGS=8;
    inline constexpr int IFA_LABEL=3;
    inline constexpr int IFA_CACHEINFO=6;
    inline constexpr int IFA_PROTO=11;
    inline constexpr int IFA_F_NOPREFIXROUTE=512;
    inline constexpr int IFA_F_NODAD=2;
    inline constexpr int IFA_F_PERMANENT=128;
    inline constexpr int IFA_F_TENTATIVE=64;
    inline constexpr int IFA_F_DADFAILED=8;
    inline constexpr int RTA_DST=1;
    inline constexpr int RTA_SRC=2;
    inline constexpr int RTA_OIF=4;
    inline constexpr int RTA_TABLE=15;
    inline constexpr int RTA_PRIORITY=6;
    inline constexpr int RTA_PREFSRC=7;
    inline constexpr int RTA_GATEWAY=5;
    inline constexpr int RTA_MULTIPATH=9;
    inline constexpr int RTA_CACHEINFO=12;
    inline constexpr int RTA_PREF=20;
    inline constexpr int RTA_EXPIRES=23;
    inline constexpr int RTA_MARK=16;
    inline constexpr int RTA_IP_PROTO=27;
    inline constexpr int RTA_SPORT=28;
    inline constexpr int RTA_DPORT=29;
    inline constexpr int RTNH_F_LINKDOWN=16;
    inline constexpr int RT_TABLE_MAIN=254;
    inline constexpr int RT_TABLE_LOCAL=255;
    inline constexpr int RT_TABLE_COMPAT=252;
    inline constexpr std::uint8_t RTPROT_BOOT=3;
    inline constexpr int RTPROT_STATIC=4;
    inline constexpr int RT_SCOPE_UNIVERSE=0;
    inline constexpr int RT_SCOPE_LINK=253;
    inline constexpr int RTN_UNICAST=1;
    inline constexpr int RTN_LOCAL=2;
    inline constexpr int RTN_THROW=8;
    inline constexpr int LOOPBACK_IFINDEX=1;
    inline constexpr int RTM_F_LOOKUP_TABLE=4096;
    inline constexpr int IPPROTO_UDP=17;
    inline constexpr int TUNSETPERSIST=1074025675;
    inline constexpr int F_GETFD=1;
    inline constexpr int F_GETFL=3;
    inline constexpr int O_NONBLOCK=2048;
    inline constexpr int CLONE_NEWNET=1073741824;
    inline constexpr int IFF_UP=1;
    inline constexpr int IFF_LOWER_UP=65536;
    inline constexpr int IFF_POINTOPOINT=16;
    inline constexpr int ARPHRD_NONE=65534;
    inline constexpr int ARPHRD_LOOPBACK=772;
    inline constexpr int NLA_F_NESTED=32768;
    inline constexpr int NLA_TYPE_MASK=-49153;
    inline constexpr int POLLIN=1;
    inline constexpr int POLLOUT=4;
    inline constexpr int POLLERR=8;
    inline constexpr int POLLHUP=16;
    inline constexpr int POLLNVAL=32;
    inline constexpr int SIGINT=2;
    inline constexpr int SIGTERM=15;
    inline constexpr int SIGHUP=1;
    inline constexpr int SIGNAL_ERROR=-1;
    inline constexpr int SIG_BLOCK=0;
    inline constexpr int SIG_SETMASK=2;
    inline constexpr int RTM_GETNETCONF=82;
    inline constexpr int RTM_NEWNETCONF=80;
    inline constexpr int RTM_DELNETCONF=81;
    inline constexpr int NETCONFA_IFINDEX=1;
    inline constexpr int NETCONFA_RP_FILTER=3;
    inline constexpr int NETCONFA_IFINDEX_ALL=-1;
    inline constexpr int NETCONFA_IFINDEX_DEFAULT=-2;
    inline constexpr int RTNLGRP_IPV4_NETCONF=24;
    inline constexpr int O_RDONLY=0;
    inline constexpr int O_WRONLY=1;
    inline constexpr int O_CLOEXEC=524288;
#if defined(__aarch64__)
    inline constexpr int O_NOFOLLOW=32768;
#elif defined(__x86_64__)
    inline constexpr int O_NOFOLLOW=131072;
#endif
    inline constexpr int RTM_NEWRULE=32;
    inline constexpr int RTM_DELRULE=33;
    inline constexpr int RTM_GETRULE=34;
    inline constexpr int FRA_PRIORITY=6;
    inline constexpr int FRA_TABLE=15;
    inline constexpr int FRA_FWMARK=10;
    inline constexpr int FRA_FWMASK=16;
    inline constexpr int FRA_PROTOCOL=21;
    inline constexpr int FRA_SUPPRESS_PREFIXLEN=14;
    inline constexpr int FRA_IIFNAME=3;
    inline constexpr int FRA_DST=1;
    inline constexpr int FRA_UID_RANGE=20;
    inline constexpr int FRA_IP_PROTO=22;
    inline constexpr int FRA_DPORT_RANGE=24;
    inline constexpr int FRA_DPORT_MASK=29;
    inline constexpr int FR_ACT_TO_TBL=1;
    inline constexpr int FR_ACT_UNREACHABLE=7;
    inline constexpr int FIB_RULE_INVERT=2;
    inline constexpr int RT_TABLE_UNSPEC=0;
    inline constexpr int RTNLGRP_LINK=1;
    inline constexpr int RTNLGRP_NEIGH=3;
    inline constexpr int RTNLGRP_IPV4_IFADDR=5;
    inline constexpr int RTNLGRP_IPV6_IFADDR=9;
    inline constexpr int RTNLGRP_IPV4_ROUTE=7;
    inline constexpr int RTNLGRP_IPV6_ROUTE=11;
    inline constexpr int RTNLGRP_IPV4_RULE=8;
    inline constexpr int RTNLGRP_IPV6_RULE=19;
    inline constexpr int SOL_NETLINK=270;
    inline constexpr int NETLINK_ADD_MEMBERSHIP=1;
}
