module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <cstddef>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif

module net.datagram_driver;
import std;
import corosio;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;

namespace net::datagram_detail {
    static_assert(kWsaMsgSize == WSAEMSGSIZE && kWinMoreData == ERROR_MORE_DATA);

    auto supports_sync_udp_batch() noexcept -> bool { return false; }

    auto is_transient_peer_send_error(std::error_code const& e) noexcept -> bool {
        if (e == std::errc::network_unreachable || e == std::errc::host_unreachable ||
            e == std::errc::operation_not_permitted || e == std::errc::permission_denied ||
            is_message_size_error(e) || e == std::errc::connection_refused ||
            e == std::errc::connection_reset || e == std::errc::no_buffer_space)
            return true;
        if (e.category() == std::system_category()) {
            int const v = e.value();
            return v == WSAENETUNREACH || v == WSAEHOSTUNREACH || v == WSAEACCES ||
                v == WSAECONNREFUSED || v == WSAECONNRESET || v == WSAENOBUFS || v == WSAENETDOWN;
        }
        return false;
    }

    auto is_transient_unconnected_recv_error(std::error_code const& e) noexcept -> bool {
        if (!e) return false;
        if (e == std::errc::connection_reset || e == std::errc::network_reset ||
            e == std::errc::connection_refused)
            return true;
        if (e.category() == std::system_category()) {
            int const v = e.value();
            return v == WSAECONNRESET || v == WSAENETRESET || v == WSAECONNREFUSED;
        }
        return false;
    }

    auto is_unconnected_socket(std::uintptr_t handle) noexcept -> bool {
        if (handle == platform::kInvalidSocketHandle) return false;
        auto const sock = static_cast<SOCKET>(handle);
        if (sock == INVALID_SOCKET) return false;
        sockaddr_storage peer{};
        int len = static_cast<int>(sizeof(peer));
        return ::getpeername(sock, reinterpret_cast<sockaddr*>(&peer), &len) == SOCKET_ERROR &&
            ::WSAGetLastError() == WSAENOTCONN;
    }

    auto decode_udp_peer(void const* addr, std::size_t len) noexcept -> std::optional<corosio::endpoint> {
        constexpr std::size_t kFamilyOffset = offsetof(sockaddr, sa_family);
        if (!addr || len < kFamilyOffset + sizeof(ADDRESS_FAMILY)) return std::nullopt;
        ADDRESS_FAMILY family{};
        std::memcpy(&family, static_cast<char const*>(addr) + kFamilyOffset, sizeof(family));
        if (family == AF_INET && len >= sizeof(sockaddr_in)) {
            sockaddr_in a{};
            std::memcpy(&a, addr, sizeof(a));
            corosio::ipv4_address::bytes_type b{};
            std::memcpy(b.data(), &a.sin_addr, 4);
            return corosio::endpoint(corosio::ipv4_address(b), platform::net_to_host16(a.sin_port));
        }
        if (family == AF_INET6 && len >= sizeof(sockaddr_in6)) {
            sockaddr_in6 a{};
            std::memcpy(&a, addr, sizeof(a));
            corosio::ipv6_address::bytes_type b{};
            std::memcpy(b.data(), &a.sin6_addr, 16);
            return corosio::endpoint(
                corosio::ipv6_address(b, static_cast<std::uint32_t>(a.sin6_scope_id)),
                platform::net_to_host16(a.sin6_port));
        }
        return std::nullopt;
    }

    auto encode_udp_peer(corosio::endpoint const& ep, void* out, std::size_t cap) noexcept -> std::size_t {
        if (!out || cap < sizeof(sockaddr_storage)) return 0;
        sockaddr_storage ss{};
        if (ep.address().is_v6()) {
            sockaddr_in6 a{};
            a.sin6_family = AF_INET6;
            a.sin6_port = platform::host_to_net16(ep.port());
            auto v6 = ep.address().to_v6();
            auto b = v6.to_bytes();
            std::memcpy(&a.sin6_addr, b.data(), 16);
            a.sin6_scope_id = static_cast<ULONG>(v6.scope_id());
            std::memcpy(&ss, &a, sizeof(a));
            std::memcpy(out, &ss, sizeof(ss));
            return sizeof(a);
        }
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = platform::host_to_net16(ep.port());
        auto b = ep.address().to_v4().to_bytes();
        std::memcpy(&a.sin_addr, b.data(), 4);
        std::memcpy(&ss, &a, sizeof(a));
        std::memcpy(out, &ss, sizeof(ss));
        return sizeof(a);
    }

    auto send_udp_single_sync(int, corosio::endpoint const&, std::span<std::uint8_t const>) noexcept
        -> std::expected<std::size_t, std::error_code> {
        return std::size_t{0};
    }

    auto send_udp_gso_sync(platform::UdpGsoSender&, int, corosio::endpoint const&,
        std::span<std::uint8_t const>, std::uint16_t) noexcept
        -> std::expected<std::size_t, std::error_code> {
        return std::size_t{0};
    }
}
