module;
#include <arpa/inet.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>

module platform.process_owner;
import std;

namespace platform {
    namespace {
        auto same_ip4(std::uint32_t be_addr, IpAddress const& ip) noexcept -> bool {
            return ip.size == 4 && std::memcmp(&be_addr, ip.bytes.data(), 4) == 0;
        }
        auto same_ip6(in6_addr const& addr, IpAddress const& ip) noexcept -> bool {
            if (ip.size == 16) return std::memcmp(&addr, ip.bytes.data(), 16) == 0;
            if (ip.size == 4) {
                auto const* raw = reinterpret_cast<std::uint8_t const*>(&addr);
                return std::all_of(raw, raw + 10, [](std::uint8_t b) { return b == 0; }) &&
                    raw[10] == 0xff && raw[11] == 0xff && std::memcmp(raw + 12, ip.bytes.data(), 4) == 0;
            }
            return false;
        }
        auto is_zero4(std::uint32_t be_addr) noexcept -> bool { return be_addr == 0; }
        auto is_zero6(in6_addr const& addr) noexcept -> bool {
            in6_addr zero{};
            return std::memcmp(&addr, &zero, sizeof(zero)) == 0;
        }
        auto executable_from_procargs2(pid_t pid) -> std::string {
            int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
            std::size_t size = 0;
            if (::sysctl(mib, 3, nullptr, &size, nullptr, 0) != 0 || size <= sizeof(int) || size > 1048576u) return {};
            std::string buf(size, '\0');
            if (::sysctl(mib, 3, buf.data(), &size, nullptr, 0) != 0 || size <= sizeof(int)) return {};
            std::size_t start = sizeof(int);
            while (start < size && buf[start] == '\0') ++start;
            auto end = buf.find('\0', start);
            if (end == std::string::npos || end <= start) return {};
            return buf.substr(start, end - start);
        }
    }

    auto lookup_socket_owner(SocketTuple const& tuple) -> std::optional<ProcessOwner> {
        if (tuple.local_port == 0) return std::nullopt;
        int needed = ::proc_listallpids(nullptr, 0);
        if (needed <= 0) return std::nullopt;
        std::vector<pid_t> pids(static_cast<std::size_t>(needed) + 64);
        int count = ::proc_listallpids(pids.data(), static_cast<int>(pids.size() * sizeof(pid_t)));
        if (count <= 0) return std::nullopt;
        pids.resize(static_cast<std::size_t>(count));

        std::optional<ProcessOwner> wildcard;
        for (pid_t pid : pids) {
            if (pid <= 0) continue;
            int fd_bytes = ::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
            if (fd_bytes <= 0) continue;
            std::vector<struct proc_fdinfo> fds(static_cast<std::size_t>(fd_bytes) / sizeof(struct proc_fdinfo) + 8);
            int actual = ::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(), static_cast<int>(fds.size() * sizeof(struct proc_fdinfo)));
            if (actual <= 0) continue;
            fds.resize(static_cast<std::size_t>(actual) / sizeof(struct proc_fdinfo));

            for (auto const& fd : fds) {
                if (fd.proc_fdtype != PROX_FDTYPE_SOCKET) continue;
                struct socket_fdinfo si{};
                if (::proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si)) != sizeof(si)) continue;
                auto kind = si.psi.soi_kind;
                if (tuple.is_udp ? (kind != SOCKINFO_IN) : (kind != SOCKINFO_TCP && kind != SOCKINFO_IN)) continue;
                int proto = si.psi.soi_protocol;
                if (tuple.is_udp ? (proto != IPPROTO_UDP) : (proto != IPPROTO_TCP)) continue;
                auto const& ins = (kind == SOCKINFO_TCP) ? si.psi.soi_proto.pri_tcp.tcpsi_ini
                                                         : si.psi.soi_proto.pri_in;
                std::uint16_t lport = ntohs(static_cast<std::uint16_t>(ins.insi_lport));
                std::uint16_t rport = ntohs(static_cast<std::uint16_t>(ins.insi_fport));
                if (lport != tuple.local_port) continue;
                if (!tuple.is_udp && rport == 0) continue;

                bool v6 = (ins.insi_vflag & INI_IPV6) != 0;
                bool loc_exact = v6 ? same_ip6(ins.insi_laddr.ina_6, tuple.local_ip)
                                    : same_ip4(ins.insi_laddr.ina_46.i46a_addr4.s_addr, tuple.local_ip);
                bool loc_zero = v6 ? is_zero6(ins.insi_laddr.ina_6)
                                   : is_zero4(ins.insi_laddr.ina_46.i46a_addr4.s_addr);
                bool rem_match = (rport == tuple.remote_port) &&
                    (rport == 0 || tuple.remote_ip.size == 0 ||
                     (v6 ? same_ip6(ins.insi_faddr.ina_6, tuple.remote_ip)
                         : same_ip4(ins.insi_faddr.ina_46.i46a_addr4.s_addr, tuple.remote_ip)));
                bool udp_wild = tuple.is_udp && (loc_exact || loc_zero) && rport == 0;
                if (!(loc_exact && rem_match) && !udp_wild) continue;

                ProcessOwner owner{.pid = static_cast<std::uint32_t>(pid)};
                struct proc_bsdinfo bsd{};
                if (::proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd)) == sizeof(bsd))
                    owner.uid = static_cast<std::uint32_t>(bsd.pbi_uid);
                char path_buf[PROC_PIDPATHINFO_MAXSIZE]{};
                if (::proc_pidpath(pid, path_buf, sizeof(path_buf)) > 0) owner.executable = path_buf;
                else owner.executable = executable_from_procargs2(pid);
                if (loc_exact && rem_match) return owner;
                if (!wildcard || (loc_exact && !loc_zero)) wildcard = std::move(owner);
            }
        }
        return wildcard;
    }
}
