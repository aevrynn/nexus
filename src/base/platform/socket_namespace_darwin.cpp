module;
#include <cerrno>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
module platform.socket_options;
import std;

namespace platform {
    namespace {
        [[nodiscard]] auto to_fd(std::uintptr_t handle) noexcept -> int {
            if (handle == kInvalidSocketHandle || handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
                return -1;
            return static_cast<int>(handle);
        }

        auto socket_is_ipv6(int fd) noexcept -> std::expected<bool, std::error_code> {
            sockaddr_storage local{};
            socklen_t len = sizeof(local);
            if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) != 0)
                return std::unexpected(std::error_code(errno, std::generic_category()));
            if (local.ss_family == AF_INET6) return true;
            if (local.ss_family == AF_INET) return false;
            return std::unexpected(std::make_error_code(std::errc::address_family_not_supported));
        }

        auto bind_interface_non_linux(int fd, std::string_view name, std::uint32_t index,
            bool ipv6) noexcept -> std::error_code {
            unsigned int ifidx = index;
            if (!ifidx && !name.empty()) {
                char buf[IF_NAMESIZE]{};
                if (name.size() >= sizeof(buf)) return std::make_error_code(std::errc::invalid_argument);
                std::ranges::copy(name, buf);
                ifidx = ::if_nametoindex(buf);
                if (!ifidx) return std::make_error_code(std::errc::no_such_device);
            }
            if (!ifidx) return {};
            int level = ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
            int opt = ipv6 ? IPV6_BOUND_IF : IP_BOUND_IF;
            if (::setsockopt(fd, level, opt, &ifidx, sizeof(ifidx)) != 0)
                return {errno, std::generic_category()};
            return {};
        }
    }

    namespace socket_detail {
        auto set(int fd, int level, int name, void const* bytes, unsigned int size) noexcept -> std::error_code {
            if (::setsockopt(fd, level, name, bytes, size) == 0) return {};
            return {errno, std::generic_category()};
        }

        auto get_raw(int fd, int level, int name, void* out, unsigned int size,
            std::errc size_error) noexcept -> std::error_code {
            socklen_t actual = size;
            if (::getsockopt(fd, level, name, out, &actual) != 0) return {errno, std::generic_category()};
            if (actual != size) return std::make_error_code(size_error);
            return {};
        }
    }

    auto close_unadopted_socket(std::uintptr_t handle) noexcept -> void {
        int const fd = to_fd(handle);
        if (fd >= 0) (void)::close(fd);
    }

    auto disable_udp_connreset(std::uintptr_t) noexcept -> void {}

    auto open_physical_socket_handle(bool ipv6, bool datagram, bool multipath,
        std::string const& network_namespace) noexcept -> std::expected<std::uintptr_t, std::error_code> {
        auto opened = open_physical_socket(ipv6, datagram, multipath, network_namespace);
        if (!opened) return std::unexpected(opened.error());
        return to_socket_handle(*opened);
    }

    auto open_physical_socket(bool ipv6, bool datagram, bool multipath,
        std::string const& network_namespace) noexcept -> std::expected<int, std::error_code> {
        if (multipath || !network_namespace.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
        int fd = ::socket(ipv6 ? AF_INET6 : AF_INET, datagram ? SOCK_DGRAM : SOCK_STREAM, 0);
        if (fd < 0) return std::unexpected(std::error_code(errno, std::generic_category()));
        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 || ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
            int err = errno;
            ::close(fd);
            return std::unexpected(std::error_code(err, std::generic_category()));
        }
        int one = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        return fd;
    }

    auto apply_socket_binding(std::uintptr_t handle, SocketBinding const& options, bool datagram,
        SocketDeadline) noexcept -> std::error_code {
        int const fd = to_fd(handle);
        if (!options.valid()) return std::make_error_code(std::errc::invalid_argument);
        if (options.routing_mark || !options.network_namespace.empty())
            return std::make_error_code(std::errc::operation_not_supported);
        if (options.reuse_addr) {
            if (auto error = socket_detail::set(fd, SOL_SOCKET, SO_REUSEADDR, *options.reuse_addr ? 1 : 0)) return error;
        }
        auto name = options.interface_name();
        if (!name.empty() || options.interface_index || options.network) {
            auto ipv6 = socket_is_ipv6(fd);
            if (!ipv6) return ipv6.error();
            std::uint32_t index = options.interface_index;
            if (!index && options.network) {
                index = (*options.network)(*ipv6).first();
                if (!index) return std::make_error_code(std::errc::network_unreachable);
            }
            if (auto error = bind_interface_non_linux(fd, name, index, *ipv6)) return error;
        }
        if (datagram && options.udp_fragment) {
#if defined(IP_DONTFRAG) && defined(IPV6_DONTFRAG)
            auto ipv6 = socket_is_ipv6(fd);
            if (!ipv6) return ipv6.error();
            int val = *options.udp_fragment ? 0 : 1;
            if (auto error = socket_detail::set(fd, *ipv6 ? IPPROTO_IPV6 : IPPROTO_IP,
                *ipv6 ? IPV6_DONTFRAG : IP_DONTFRAG, val)) return error;
#endif
        }
        if (auto error = invoke_protect_fd(fd)) return error;
        return options.protect_path.empty() ? std::error_code{} : std::make_error_code(std::errc::operation_not_supported);
    }

    auto apply_tcp_options(std::uintptr_t handle, TcpSocketOptions const& options,
        SocketDeadline deadline) noexcept -> std::error_code {
        int const fd = to_fd(handle);
        if (!options.valid()) return std::make_error_code(std::errc::invalid_argument);
        if (auto error = apply_socket_binding(handle, options.binding, false, deadline)) return error;
        if (options.bind_address_no_port) return std::make_error_code(std::errc::operation_not_supported);
        (void)socket_detail::set(fd, SOL_SOCKET, SO_NOSIGPIPE, 1);
        if (!options.keepalive_configured()) return {};
        auto enabled = options.keepalive.value_or(true);
        if (auto error = socket_detail::set(fd, SOL_SOCKET, SO_KEEPALIVE, enabled ? 1 : 0)) return error;
        if (options.keepalive_idle_seconds) {
            if (auto error = socket_detail::set(fd, IPPROTO_TCP, TCP_KEEPALIVE,
                static_cast<int>(*options.keepalive_idle_seconds))) return error;
        }
        if (options.keepalive_interval_seconds) {
            if (auto error = socket_detail::set(fd, IPPROTO_TCP, TCP_KEEPINTVL,
                static_cast<int>(*options.keepalive_interval_seconds))) return error;
        }
        if (options.keepalive_count) {
            if (auto error = socket_detail::set(fd, IPPROTO_TCP, TCP_KEEPCNT,
                static_cast<int>(*options.keepalive_count))) return error;
        }
        return {};
    }

    auto tune_tcp_low_latency(std::uintptr_t handle, std::uint32_t) noexcept -> void {
        int const fd = to_fd(handle);
        if (fd < 0) return;
        (void)socket_detail::set(fd, IPPROTO_TCP, TCP_NODELAY, 1);
        (void)socket_detail::set(fd, SOL_SOCKET, SO_NOSIGPIPE, 1);
    }

    auto attach_quic_reuseport_cid_bpf(std::uintptr_t, unsigned) noexcept -> std::error_code {
        return std::make_error_code(std::errc::operation_not_supported);
    }

    auto default_listen_backlog() noexcept -> int { return SOMAXCONN; }
    auto supports_reuse_port() noexcept -> bool { return true; }
    auto socket_requires_cancel_before_release() noexcept -> bool { return false; }

    auto configure_tcp_listener_socket(std::uintptr_t handle, std::optional<bool> reuse_addr, bool admission_reuse,
        std::optional<bool> tcp_fast_open, bool, bool tproxy) noexcept -> std::error_code {
        int const fd = to_fd(handle);
        if (fd < 0) return std::make_error_code(std::errc::bad_file_descriptor);
        if (admission_reuse && !reuse_addr) reuse_addr = true;
        if (reuse_addr) {
            int val = *reuse_addr ? 1 : 0;
            if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val)) < 0)
                return {errno, std::generic_category()};
        }
        if (tcp_fast_open) {
#if defined(TCP_FASTOPEN)
            int qlen = *tcp_fast_open ? 1 : 0;
            if (::setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN, &qlen, sizeof(qlen)) < 0)
                return {errno, std::generic_category()};
#else
            if (*tcp_fast_open) return std::make_error_code(std::errc::operation_not_supported);
#endif
        }
        if (tproxy) return std::make_error_code(std::errc::operation_not_supported);
        return {};
    }

    auto configure_udp_listener_socket(std::uintptr_t handle, std::optional<bool> reuse_addr,
        std::optional<bool> udp_fragment, bool ipv6) noexcept -> std::error_code {
        int const fd = to_fd(handle);
        if (fd < 0) return std::make_error_code(std::errc::bad_file_descriptor);
        if (reuse_addr) {
            int val = *reuse_addr ? 1 : 0;
            if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val)) < 0)
                return {errno, std::generic_category()};
        }
        if (udp_fragment) {
            (void)ipv6;
#if defined(IP_DONTFRAG) && defined(IPV6_DONTFRAG)
            int val = *udp_fragment ? 0 : 1;
            if (::setsockopt(fd, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP,
                ipv6 ? IPV6_DONTFRAG : IP_DONTFRAG, &val, sizeof(val)) < 0)
                return {errno, std::generic_category()};
#endif
        }
        return {};
    }
}
