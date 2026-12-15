module;
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <linux/netfilter_ipv4.h>

module platform.socket_fast_io;
import std;
import platform.ip_address;
import platform.socket_options;

namespace platform {
    namespace {
        [[nodiscard]] auto to_fd(std::uintptr_t handle) noexcept -> int {
            if (handle == kInvalidSocketHandle || handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
                return -1;
            return static_cast<int>(handle);
        }
    }

    auto query_original_dst(std::uintptr_t handle, bool ipv6, bool allow_scoped_dns) noexcept
        -> std::optional<OriginalDestination> {
#if defined(SO_ORIGINAL_DST)
        int const fd = to_fd(handle);
        if (fd < 0) return std::nullopt;
        if (ipv6) {
            sockaddr_in6 original{};
            socklen_t size = sizeof(original);
            if (::getsockopt(fd, IPPROTO_IPV6, SO_ORIGINAL_DST, &original, &size) < 0 ||
                size != sizeof(original) || original.sin6_family != AF_INET6)
                return std::nullopt;
            auto const port = net_to_host16(original.sin6_port);
            if (original.sin6_scope_id && !(allow_scoped_dns && port == 53)) return std::nullopt;
            OriginalDestination dst{};
            dst.ipv6 = true;
            std::memcpy(dst.address.data(), original.sin6_addr.s6_addr, 16);
            dst.scope_id = original.sin6_scope_id;
            dst.port = port;
            return dst;
        }
        sockaddr_in original{};
        socklen_t size = sizeof(original);
        if (::getsockopt(fd, IPPROTO_IP, SO_ORIGINAL_DST, &original, &size) < 0 ||
            size != sizeof(original) || original.sin_family != AF_INET)
            return std::nullopt;
        OriginalDestination dst{};
        dst.ipv6 = false;
        std::memcpy(dst.address.data(), &original.sin_addr, 4);
        dst.port = net_to_host16(original.sin_port);
        return dst;
#else
        (void)handle; (void)ipv6; (void)allow_scoped_dns;
        return std::nullopt;
#endif
    }

    auto disable_udp_fragmentation(std::uintptr_t handle) noexcept -> bool {
        int const fd = to_fd(handle);
        if (fd < 0) return false;
        int domain = AF_UNSPEC;
        socklen_t dlen = sizeof(domain);
        if (::getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &dlen) < 0) {
            sockaddr_storage ss{};
            socklen_t slen = sizeof(ss);
            if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &slen) == 0) domain = ss.ss_family;
        }
#if defined(IP_MTU_DISCOVER) && defined(IPV6_MTU_DISCOVER)
        if (domain == AF_INET) {
            int mode = IP_PMTUDISC_DO;
            return ::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) == 0;
        }
        if (domain == AF_INET6) {
            int mode = IPV6_PMTUDISC_DO;
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &mode, sizeof(mode)) < 0) return false;
            int v6only = 0;
            socklen_t vlen = sizeof(v6only);
            if (::getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &vlen) != 0 || v6only == 0) {
                int v4 = IP_PMTUDISC_DO;
                (void)::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &v4, sizeof(v4));
            }
            return true;
        }
        int mode = IP_PMTUDISC_DO;
        if (::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) < 0) return false;
        mode = IPV6_PMTUDISC_DO;
        return ::setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &mode, sizeof(mode)) == 0;
#elif defined(IP_DONTFRAG) && defined(IPV6_DONTFRAG)
        int on = 1;
        if (domain == AF_INET) return ::setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, sizeof(on)) == 0;
        if (domain == AF_INET6) {
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &on, sizeof(on)) < 0) return false;
            (void)::setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, sizeof(on));
            return true;
        }
        if (::setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, sizeof(on)) < 0) return false;
        return ::setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &on, sizeof(on)) == 0;
#else
        return true;
#endif
    }

    auto try_splice_nonblock(std::uintptr_t in_handle, std::uintptr_t out_handle,
        std::size_t max_bytes) noexcept -> FastIoResult {
        int const in_fd = to_fd(in_handle);
        int const out_fd = to_fd(out_handle);
        if (in_fd < 0 || out_fd < 0)
            return {FastIoStatus::error, 0, std::make_error_code(std::errc::bad_file_descriptor)};
        constexpr unsigned int kFlags = SPLICE_F_MOVE | SPLICE_F_NONBLOCK;
        for (;;) {
            ssize_t const n = ::splice(in_fd, nullptr, out_fd, nullptr, max_bytes, kFlags);
            if (n > 0) return {FastIoStatus::ok, static_cast<std::size_t>(n), {}};
            if (n == 0) return {FastIoStatus::eof, 0, {}};
            int const err = errno;
            if (err == EINTR) continue;
            if (err == EAGAIN || err == EWOULDBLOCK) return {FastIoStatus::would_block, 0, {}};
            if (err == EINVAL || err == ENOSYS || err == EOPNOTSUPP || err == EPERM || err == EACCES)
                return {FastIoStatus::unsupported, 0, {err, std::generic_category()}};
            return {FastIoStatus::error, 0, {err, std::generic_category()}};
        }
    }
}
