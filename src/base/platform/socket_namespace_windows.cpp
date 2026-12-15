module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <netioapi.h>
module platform.socket_options;
import std;
import platform.platform_defaults;

namespace platform {
    namespace {
        auto socket_is_ipv6(SOCKET s, bool fallback_ipv6) noexcept -> bool {
            WSAPROTOCOL_INFOW info{};
            int len = static_cast<int>(sizeof(info));
            if (::getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFOW,
                reinterpret_cast<char*>(&info), &len) == 0) {
                if (info.iAddressFamily == AF_INET6) return true;
                if (info.iAddressFamily == AF_INET) return false;
            }
            return fallback_ipv6;
        }

        auto resolve_windows_ifindex(std::string_view name) noexcept -> ULONG {
            if (name.empty() || name.size() >= 256) return 0;
            int const wlen = ::MultiByteToWideChar(CP_UTF8, 0, name.data(), static_cast<int>(name.size()), nullptr, 0);
            if (wlen > 0 && wlen < 256) {
                wchar_t wbuf[256]{};
                if (::MultiByteToWideChar(CP_UTF8, 0, name.data(), static_cast<int>(name.size()), wbuf, wlen) == wlen) {
                    wbuf[wlen] = L'\0';
                    NET_LUID luid{};
                    if (::ConvertInterfaceAliasToLuid(wbuf, &luid) == NO_ERROR) {
                        NET_IFINDEX idx = 0;
                        if (::ConvertInterfaceLuidToIndex(&luid, &idx) == NO_ERROR && idx != 0)
                            return static_cast<ULONG>(idx);
                    }
                }
            }
            char buf[256]{};
            std::ranges::copy(name, buf);
            return ::if_nametoindex(buf);
        }

        auto bind_interface_non_linux(SOCKET s, std::string_view name, std::uint32_t index,
            bool ipv6, bool datagram) noexcept -> std::error_code {
            ULONG ifidx = index;
            if (!ifidx && !name.empty()) {
                if (name.size() >= 256) return std::make_error_code(std::errc::invalid_argument);
                ifidx = resolve_windows_ifindex(name);
                if (!ifidx) return std::make_error_code(std::errc::no_such_device);
            }
            if (!ifidx) return {};
            auto set_if = [&](bool v6) noexcept -> std::error_code {
                DWORD val = windows_unicast_if_option_value(static_cast<std::uint32_t>(ifidx), v6);
                if (::setsockopt(s, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_UNICAST_IF : IP_UNICAST_IF,
                    reinterpret_cast<char const*>(&val), sizeof(val)) != 0)
                    return {static_cast<int>(::WSAGetLastError()), std::system_category()};
                return {};
            };
            if (datagram && ipv6) {
                auto err6 = set_if(true);
                auto err4 = set_if(false);
                // Dual-stack UDP sockets route IPv4 via IP_UNICAST_IF and IPv6 via IPV6_UNICAST_IF;
                // succeed if at least one family binds (e.g. IPv6 disabled on the NIC).
                if (err6 && err4) return err6;
                return {};
            }
            return set_if(ipv6);
        }
    }

    auto disable_udp_connreset(std::uintptr_t handle) noexcept -> void {
        if (handle == kInvalidSocketHandle) return;
        BOOL enable = FALSE;
        DWORD returned = 0;
        (void)::WSAIoctl(static_cast<SOCKET>(handle), SIO_UDP_CONNRESET, &enable, sizeof(enable),
                         nullptr, 0, &returned, nullptr, nullptr);
    }

    namespace socket_detail {
        auto set(int, int, int, void const*, unsigned int) noexcept -> std::error_code {
            return std::make_error_code(std::errc::operation_not_supported);
        }

        auto get_raw(int, int, int, void*, unsigned int, std::errc) noexcept -> std::error_code {
            return std::make_error_code(std::errc::operation_not_supported);
        }
    }

    auto open_physical_socket_handle(bool ipv6, bool datagram, bool multipath,
        std::string const& network_namespace) noexcept -> std::expected<std::uintptr_t, std::error_code> {
        if (multipath || !network_namespace.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
        SOCKET s = ::socket(ipv6 ? AF_INET6 : AF_INET, datagram ? SOCK_DGRAM : SOCK_STREAM, 0);
        if (s == INVALID_SOCKET)
            return std::unexpected(std::error_code(static_cast<int>(::WSAGetLastError()), std::system_category()));
        u_long nonblock = 1;
        if (::ioctlsocket(s, FIONBIO, &nonblock) != 0) {
            int err = static_cast<int>(::WSAGetLastError());
            ::closesocket(s);
            return std::unexpected(std::error_code(err, std::system_category()));
        }
        auto const handle = static_cast<std::uintptr_t>(s);
        if (datagram) disable_udp_connreset(handle);
        return handle;
    }

    auto open_physical_socket(bool ipv6, bool datagram, bool multipath,
        std::string const& network_namespace) noexcept -> std::expected<int, std::error_code> {
        auto opened = open_physical_socket_handle(ipv6, datagram, multipath, network_namespace);
        if (!opened) return std::unexpected(opened.error());
        if (*opened > static_cast<std::uintptr_t>(std::numeric_limits<int>::max())) {
            close_unadopted_socket(*opened);
            return std::unexpected(std::make_error_code(std::errc::value_too_large));
        }
        return static_cast<int>(*opened);
    }

    auto close_unadopted_socket(std::uintptr_t handle) noexcept -> void {
        if (handle != kInvalidSocketHandle) (void)::closesocket(static_cast<SOCKET>(handle));
    }

    auto apply_socket_binding(std::uintptr_t handle, SocketBinding const& options, bool datagram,
        SocketDeadline) noexcept -> std::error_code {
        if (!options.valid()) return std::make_error_code(std::errc::invalid_argument);
        if (datagram) disable_udp_connreset(handle);
        if (options.routing_mark || !options.network_namespace.empty())
            return std::make_error_code(std::errc::operation_not_supported);
        bool const fallback_ipv6 = options.inet6_bind_address.has_value() && !options.inet4_bind_address.has_value();
        auto name = options.interface_name();
        if (!name.empty() || options.interface_index || options.network) {
            if (handle == kInvalidSocketHandle) return std::make_error_code(std::errc::bad_file_descriptor);
            auto const s = static_cast<SOCKET>(handle);
            bool const ipv6 = socket_is_ipv6(s, fallback_ipv6);
            std::uint32_t index = options.interface_index;
            if (!index && options.network) {
                index = (*options.network)(ipv6).first();
                if (!index) return std::make_error_code(std::errc::network_unreachable);
            }
            if (auto error = bind_interface_non_linux(s, name, index, ipv6, datagram)) return error;
        }
        if (datagram && options.udp_fragment) {
#if defined(IP_DONTFRAG) && defined(IPV6_DONTFRAG)
            if (handle == kInvalidSocketHandle) return std::make_error_code(std::errc::bad_file_descriptor);
            auto const s = static_cast<SOCKET>(handle);
            bool const ipv6 = socket_is_ipv6(s, fallback_ipv6);
            DWORD dval = *options.udp_fragment ? 0u : 1u;
            if (::setsockopt(s, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP,
                ipv6 ? IPV6_DONTFRAG : IP_DONTFRAG, reinterpret_cast<char const*>(&dval), sizeof(dval)) != 0)
                return {static_cast<int>(::WSAGetLastError()), std::system_category()};
#endif
        }
        if (has_protect_fd_callback()) {
            if (handle == kInvalidSocketHandle) return std::make_error_code(std::errc::bad_file_descriptor);
            if (handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
                return std::make_error_code(std::errc::value_too_large);
            if (auto error = invoke_protect_fd(static_cast<int>(handle))) return error;
        }
        return options.protect_path.empty() ? std::error_code{} : std::make_error_code(std::errc::operation_not_supported);
    }

    auto apply_tcp_options(std::uintptr_t handle, TcpSocketOptions const& options,
        SocketDeadline deadline) noexcept -> std::error_code {
        if (!options.valid()) return std::make_error_code(std::errc::invalid_argument);
        if (auto error = apply_socket_binding(handle, options.binding, false, deadline)) return error;
        if (options.bind_address_no_port) return std::make_error_code(std::errc::operation_not_supported);
        if (!options.keepalive_configured()) return {};
        if (handle == kInvalidSocketHandle) return std::make_error_code(std::errc::bad_file_descriptor);
        auto const s = static_cast<SOCKET>(handle);
        BOOL const enabled = options.keepalive.value_or(true) ? TRUE : FALSE;
        if (::setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<char const*>(&enabled), sizeof(enabled)) != 0)
            return {static_cast<int>(::WSAGetLastError()), std::system_category()};
        bool need_fallback = false;
        if (options.keepalive_idle_seconds) {
#ifdef TCP_KEEPIDLE
            DWORD v = static_cast<DWORD>(*options.keepalive_idle_seconds);
            if (::setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, reinterpret_cast<char const*>(&v), sizeof(v)) != 0)
                need_fallback = true;
#else
            need_fallback = true;
#endif
        }
        if (options.keepalive_interval_seconds) {
#ifdef TCP_KEEPINTVL
            DWORD v = static_cast<DWORD>(*options.keepalive_interval_seconds);
            if (::setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, reinterpret_cast<char const*>(&v), sizeof(v)) != 0)
                need_fallback = true;
#else
            need_fallback = true;
#endif
        }
        if (options.keepalive_count) {
#ifdef TCP_KEEPCNT
            DWORD v = static_cast<DWORD>(*options.keepalive_count);
            if (::setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, reinterpret_cast<char const*>(&v), sizeof(v)) != 0)
                return {static_cast<int>(::WSAGetLastError()), std::system_category()};
#else
            return std::make_error_code(std::errc::operation_not_supported);
#endif
        }
        if (need_fallback && enabled) {
            tcp_keepalive ka{};
            ka.onoff = 1;
            auto const idle_s = options.keepalive_idle_seconds.value_or(300u);
            auto const intvl_s = options.keepalive_interval_seconds.value_or(75u);
            ka.keepalivetime = idle_s > (0xffffffffu / 1000u) ? 0xffffffffu : static_cast<ULONG>(idle_s * 1000u);
            ka.keepaliveinterval = intvl_s > (0xffffffffu / 1000u) ? 0xffffffffu : static_cast<ULONG>(intvl_s * 1000u);
            DWORD returned = 0;
            if (::WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), nullptr, 0, &returned, nullptr, nullptr) != 0)
                return {static_cast<int>(::WSAGetLastError()), std::system_category()};
        }
        return {};
    }

    auto tune_tcp_low_latency(std::uintptr_t handle, std::uint32_t) noexcept -> void {
        if (handle == kInvalidSocketHandle) return;
        BOOL one = TRUE;
        (void)::setsockopt(static_cast<SOCKET>(handle), IPPROTO_TCP, TCP_NODELAY,
            reinterpret_cast<char const*>(&one), sizeof(one));
    }

    auto attach_quic_reuseport_cid_bpf(std::uintptr_t, unsigned) noexcept -> std::error_code {
        return std::make_error_code(std::errc::operation_not_supported);
    }

    auto default_listen_backlog() noexcept -> int { return SOMAXCONN; }
    auto supports_reuse_port() noexcept -> bool { return false; }
    auto socket_requires_cancel_before_release() noexcept -> bool { return true; }

    auto configure_tcp_listener_socket(std::uintptr_t handle, std::optional<bool>, bool,
        std::optional<bool> tcp_fast_open, bool, bool tproxy) noexcept -> std::error_code {
        if (handle == kInvalidSocketHandle) return std::make_error_code(std::errc::bad_file_descriptor);
        auto const s = static_cast<SOCKET>(handle);
        // Windows SO_REUSEADDR allows port hijacking and conflicts with SO_EXCLUSIVEADDRUSE.
        int exclusive = 1;
        if (::setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
            reinterpret_cast<char const*>(&exclusive), sizeof(exclusive)) != 0)
            return {static_cast<int>(::WSAGetLastError()), std::system_category()};
        if (tcp_fast_open) {
#if defined(TCP_FASTOPEN)
            int qlen = *tcp_fast_open ? 256 : 0;
            if (::setsockopt(s, IPPROTO_TCP, TCP_FASTOPEN,
                reinterpret_cast<char const*>(&qlen), sizeof(qlen)) != 0)
                return {static_cast<int>(::WSAGetLastError()), std::system_category()};
#else
            if (*tcp_fast_open) return std::make_error_code(std::errc::operation_not_supported);
#endif
        }
        if (tproxy) return std::make_error_code(std::errc::operation_not_supported);
        return {};
    }

    auto configure_udp_listener_socket(std::uintptr_t handle, std::optional<bool>,
        std::optional<bool> udp_fragment, bool ipv6) noexcept -> std::error_code {
        if (handle == kInvalidSocketHandle) return std::make_error_code(std::errc::bad_file_descriptor);
        auto const s = static_cast<SOCKET>(handle);
        int exclusive = 1;
        if (::setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
            reinterpret_cast<char const*>(&exclusive), sizeof(exclusive)) != 0)
            return {static_cast<int>(::WSAGetLastError()), std::system_category()};
        if (udp_fragment) {
            (void)ipv6;
#if defined(IP_DONTFRAG) && defined(IPV6_DONTFRAG)
            DWORD dval = *udp_fragment ? 0u : 1u;
            if (::setsockopt(s, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP,
                ipv6 ? IPV6_DONTFRAG : IP_DONTFRAG, reinterpret_cast<char const*>(&dval), sizeof(dval)) != 0)
                return {static_cast<int>(::WSAGetLastError()), std::system_category()};
#endif
        }
        return {};
    }
}
