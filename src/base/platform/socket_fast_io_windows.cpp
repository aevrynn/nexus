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

module platform.socket_fast_io;
import std;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;

namespace platform {
    namespace {
        [[nodiscard]] auto encode_peer(SocketPeer const& peer, sockaddr_storage& out) noexcept -> int {
            if (peer.family == 6) {
                sockaddr_in6 a{};
                a.sin6_family = AF_INET6;
                a.sin6_port = host_to_net16(peer.port);
                a.sin6_scope_id = peer.scope_id;
                std::memcpy(&a.sin6_addr, peer.address.data(), 16);
                std::memcpy(&out, &a, sizeof(a));
                return static_cast<int>(sizeof(a));
            }
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = host_to_net16(peer.port);
            std::memcpy(&a.sin_addr, peer.address.data(), 4);
            std::memcpy(&out, &a, sizeof(a));
            return static_cast<int>(sizeof(a));
        }

        [[nodiscard]] auto map_wsa_error(int err) noexcept -> std::error_code {
            switch (err) {
            case WSAEMSGSIZE: return std::make_error_code(std::errc::message_size);
            case WSAENETUNREACH: return std::make_error_code(std::errc::network_unreachable);
            case WSAEHOSTUNREACH: return std::make_error_code(std::errc::host_unreachable);
            case WSAECONNREFUSED: return std::make_error_code(std::errc::connection_refused);
            default: return {err, std::system_category()};
            }
        }
    }
    auto try_recv_nonblock(std::uintptr_t, std::span<std::byte>) noexcept -> FastIoResult {
        return {FastIoStatus::would_block, 0, {}};
    }

    auto try_send_nonblock(std::uintptr_t, std::span<std::byte const>) noexcept -> FastIoResult {
        return {FastIoStatus::would_block, 0, {}};
    }

    auto has_nonblock_udp_sendto() noexcept -> bool { return false; }
    auto has_nonblock_udp_recvfrom() noexcept -> bool { return false; }

    auto try_sendto_nonblock(std::uintptr_t, SocketPeer const&, std::span<std::byte const>) noexcept -> FastIoResult {
        return {FastIoStatus::unsupported, 0, {}};
    }

    auto decode_sockaddr_peer_scoped(void const* addr, std::size_t len) noexcept -> std::optional<SocketPeer> {
        constexpr std::size_t kFamilyOffset = offsetof(sockaddr, sa_family);
        if (!addr || len < kFamilyOffset + sizeof(ADDRESS_FAMILY)) return std::nullopt;
        ADDRESS_FAMILY family{};
        std::memcpy(&family, static_cast<char const*>(addr) + kFamilyOffset, sizeof(family));
        if (family == AF_INET && len >= sizeof(sockaddr_in)) {
            sockaddr_in a{};
            std::memcpy(&a, addr, sizeof(a));
            SocketPeer ep{4, {}, net_to_host16(a.sin_port)};
            std::memcpy(ep.address.data(), &a.sin_addr, 4);
            return ep;
        }
        if (family == AF_INET6 && len >= sizeof(sockaddr_in6)) {
            sockaddr_in6 a{};
            std::memcpy(&a, addr, sizeof(a));
            SocketPeer ep{6, {}, net_to_host16(a.sin6_port), static_cast<std::uint32_t>(a.sin6_scope_id)};
            std::memcpy(ep.address.data(), &a.sin6_addr, 16);
            return ep;
        }
        return std::nullopt;
    }

    auto decode_sockaddr_peer(void const* addr, std::size_t len) noexcept -> std::optional<SocketPeer> {
        auto ep = decode_sockaddr_peer_scoped(addr, len);
        if (ep && ep->family == 6 && ep->scope_id != 0) return std::nullopt;
        return ep;
    }

    auto try_recvfrom_nonblock(std::uintptr_t handle, std::span<std::byte> buf) noexcept -> FastDatagramResult {
        if (handle == kInvalidSocketHandle)
            return {FastIoStatus::error, {}, 0, false, std::make_error_code(std::errc::bad_file_descriptor)};
        sockaddr_storage from{};
        int width = static_cast<int>(sizeof(from));
        int const cap = static_cast<int>(std::min<std::size_t>(buf.size(), static_cast<std::size_t>(std::numeric_limits<int>::max())));
        int const count = ::recvfrom(static_cast<SOCKET>(handle), reinterpret_cast<char*>(buf.data()), cap, 0,
            reinterpret_cast<sockaddr*>(&from), &width);
        if (count == SOCKET_ERROR) {
            int const err = ::WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINTR) return {FastIoStatus::would_block};
            if (err == WSAEMSGSIZE) return {FastIoStatus::ok, {}, buf.size() + 1, true, {}};
            return {FastIoStatus::error, {}, 0, false, {err, std::system_category()}};
        }
        auto const size = static_cast<std::size_t>(count);
        auto peer = decode_sockaddr_peer(&from, width > 0 ? static_cast<std::size_t>(width) : 0u);
        if (!peer) return {FastIoStatus::ok, {}, size, false, {}};
        return {FastIoStatus::ok, *peer, size, false, {}};
    }

    auto query_original_dst(std::uintptr_t, bool, bool) noexcept -> std::optional<OriginalDestination> {
        return std::nullopt;
    }

    auto disable_udp_fragmentation(std::uintptr_t handle) noexcept -> bool {
        if (handle == kInvalidSocketHandle) return false;
#if defined(IP_DONTFRAG) && defined(IPV6_DONTFRAG)
        DWORD on = 1;
        auto const s = static_cast<SOCKET>(handle);
        WSAPROTOCOL_INFOW pinfo{};
        int plen = sizeof(pinfo);
        int family = AF_UNSPEC;
        if (::getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFOW, reinterpret_cast<char*>(&pinfo), &plen) == 0)
            family = pinfo.iAddressFamily;
        if (family == AF_INET)
            return ::setsockopt(s, IPPROTO_IP, IP_DONTFRAG, reinterpret_cast<char const*>(&on), sizeof(on)) == 0;
        if (family == AF_INET6) {
            if (::setsockopt(s, IPPROTO_IPV6, IPV6_DONTFRAG, reinterpret_cast<char const*>(&on), sizeof(on)) != 0)
                return false;
            DWORD v6only = 1;
            int vlen = sizeof(v6only);
            if (::getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&v6only), &vlen) == 0 && v6only == 0)
                (void)::setsockopt(s, IPPROTO_IP, IP_DONTFRAG, reinterpret_cast<char const*>(&on), sizeof(on));
            return true;
        }
        if (::setsockopt(s, IPPROTO_IP, IP_DONTFRAG, reinterpret_cast<char const*>(&on), sizeof(on)) != 0)
            return false;
        return ::setsockopt(s, IPPROTO_IPV6, IPV6_DONTFRAG, reinterpret_cast<char const*>(&on), sizeof(on)) == 0;
#else
        return true;
#endif
    }

    auto try_splice_nonblock(std::uintptr_t, std::uintptr_t, std::size_t) noexcept -> FastIoResult {
        return {FastIoStatus::unsupported, 0, {}};
    }

    auto duplicate_socket_handle(std::uintptr_t handle) noexcept -> std::expected<std::uintptr_t, std::error_code> {
        if (handle == kInvalidSocketHandle)
            return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        WSAPROTOCOL_INFOW info{};
        if (::WSADuplicateSocketW(static_cast<SOCKET>(handle), ::GetCurrentProcessId(), &info) != 0)
            return std::unexpected(std::error_code(static_cast<int>(::WSAGetLastError()), std::system_category()));
        SOCKET const dup = ::WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0,
            WSA_FLAG_OVERLAPPED);
        if (dup == INVALID_SOCKET)
            return std::unexpected(std::error_code(static_cast<int>(::WSAGetLastError()), std::system_category()));
        return static_cast<std::uintptr_t>(dup);
    }

    auto duplicate_socket_fd(std::uintptr_t handle) noexcept -> std::expected<int, std::error_code> {
        auto dup = duplicate_socket_handle(handle);
        if (!dup) return std::unexpected(dup.error());
        if (*dup > static_cast<std::uintptr_t>(std::numeric_limits<int>::max())) {
            close_unadopted_socket(*dup);
            return std::unexpected(std::make_error_code(std::errc::value_too_large));
        }
        return static_cast<int>(*dup);
    }

    auto open_bound_udp_socket_handle(SocketPeer const& local) noexcept
        -> std::expected<BoundUdpSocketHandle, std::error_code> {
        if (local.family != 4 && local.family != 6)
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto opened = open_physical_socket_handle(local.family == 6, true, false, {});
        if (!opened) return std::unexpected(opened.error());
        std::uintptr_t const handle = *opened;
        auto const s = static_cast<SOCKET>(handle);
        if (local.family == 6) {
            DWORD on = 1;
            if (::setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char const*>(&on), sizeof(on)) != 0) {
                std::error_code ec{static_cast<int>(::WSAGetLastError()), std::system_category()};
                close_unadopted_socket(handle);
                return std::unexpected(ec);
            }
        }
        sockaddr_storage ss{};
        int const slen = encode_peer(local, ss);
        if (::bind(s, reinterpret_cast<sockaddr const*>(&ss), slen) != 0) {
            std::error_code ec{static_cast<int>(::WSAGetLastError()), std::system_category()};
            close_unadopted_socket(handle);
            return std::unexpected(ec);
        }
        sockaddr_storage bound{};
        int blen = static_cast<int>(sizeof(bound));
        if (::getsockname(s, reinterpret_cast<sockaddr*>(&bound), &blen) != 0) {
            std::error_code ec{static_cast<int>(::WSAGetLastError()), std::system_category()};
            close_unadopted_socket(handle);
            return std::unexpected(ec);
        }
        auto const bound_len = blen > 0 ? std::min<std::size_t>(static_cast<std::size_t>(blen), sizeof(bound)) : 0u;
        auto peer = local.family == 6 && local.scope_id != 0
            ? decode_sockaddr_peer_scoped(&bound, bound_len)
            : decode_sockaddr_peer(&bound, bound_len);
        if (!peer) {
            close_unadopted_socket(handle);
            return std::unexpected(std::make_error_code(std::errc::address_family_not_supported));
        }
        tune_udp_buffers_native(handle);
        return BoundUdpSocketHandle{handle, *peer};
    }

    auto open_bound_udp_socket(SocketPeer const& local) noexcept -> std::expected<BoundUdpSocket, std::error_code> {
        auto bound = open_bound_udp_socket_handle(local);
        if (!bound) return std::unexpected(bound.error());
        if (bound->handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max())) {
            close_unadopted_socket(bound->handle);
            return std::unexpected(std::make_error_code(std::errc::value_too_large));
        }
        return BoundUdpSocket{static_cast<int>(bound->handle), bound->local};
    }

    auto send_raw_datagram(std::uintptr_t handle, SocketPeer const& dst,
        std::span<std::byte const> payload) noexcept -> FastIoResult {
        if (handle == kInvalidSocketHandle || (dst.family != 4 && dst.family != 6))
            return {FastIoStatus::error, 0, std::make_error_code(std::errc::invalid_argument)};
        sockaddr_storage ss{};
        int const slen = encode_peer(dst, ss);
        static constexpr char kEmpty = 0;
        int const sent = ::sendto(static_cast<SOCKET>(handle),
            payload.empty() ? &kEmpty : reinterpret_cast<char const*>(payload.data()),
            static_cast<int>(payload.size()), 0, reinterpret_cast<sockaddr const*>(&ss), slen);
        if (sent != SOCKET_ERROR) return {FastIoStatus::ok, static_cast<std::size_t>(sent), {}};
        int const err = static_cast<int>(::WSAGetLastError());
        if (err == WSAEWOULDBLOCK || err == WSAEINTR) return {FastIoStatus::would_block, 0, {}};
        return {FastIoStatus::error, 0, map_wsa_error(err)};
    }
}
