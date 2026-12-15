module;
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

module platform.os_socket;
import std;
import platform.ip_address;

namespace platform {
    namespace {
        [[nodiscard]] auto to_fd(std::uintptr_t handle) noexcept -> int {
            if (handle == kInvalidSocketHandle || handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
                return -1;
            return static_cast<int>(handle);
        }

        [[nodiscard]] auto encode_peer(SocketPeer const& peer, sockaddr_storage& out) noexcept -> socklen_t {
            std::memset(&out, 0, sizeof(out));
            if (peer.family == 6) {
                sockaddr_in6 a{};
                a.sin6_family = AF_INET6;
                a.sin6_port = host_to_net16(peer.port);
                a.sin6_scope_id = peer.scope_id;
                std::memcpy(&a.sin6_addr, peer.address.data(), 16);
                std::memcpy(&out, &a, sizeof(a));
                return static_cast<socklen_t>(sizeof(a));
            }
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = host_to_net16(peer.port);
            std::memcpy(&a.sin_addr, peer.address.data(), 4);
            std::memcpy(&out, &a, sizeof(a));
            return static_cast<socklen_t>(sizeof(a));
        }

        [[nodiscard]] auto is_retry_io() noexcept -> bool {
            return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
        }
    }

    auto ensure_sockets_initialized() noexcept -> void {}

    auto query_local_endpoint(std::uintptr_t handle) noexcept -> std::optional<SocketPeer> {
        int const fd = to_fd(handle);
        if (fd < 0) return std::nullopt;
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0) return std::nullopt;
        return decode_sockaddr_peer_scoped(&ss, std::min<std::size_t>(static_cast<std::size_t>(len), sizeof(ss)));
    }

    auto resolve_socket_endpoints(std::string_view host, std::uint16_t port, bool datagram)
        -> std::vector<SocketPeer> {
        addrinfo hints{};
        hints.ai_socktype = datagram ? SOCK_DGRAM : SOCK_STREAM;
        addrinfo* raw = nullptr;
        std::string host_s(host), port_s = std::to_string(port);
        if (::getaddrinfo(host_s.c_str(), port_s.c_str(), &hints, &raw) != 0 || !raw) return {};
        struct FreeAi { addrinfo* p; ~FreeAi() { if (p) ::freeaddrinfo(p); } } guard{raw};
        std::vector<SocketPeer> out;
        for (auto* ai = raw; ai != nullptr; ai = ai->ai_next) {
            if (auto decoded = decode_sockaddr_peer_scoped(ai->ai_addr, ai->ai_addrlen)) out.push_back(*decoded);
        }
        return out;
    }

    auto open_udp_probe_socket(std::uint8_t family, bool nonblocking) noexcept -> OwnedSocket {
        if (family != 4 && family != 6) return {};
        int const fd = ::socket(family == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return {};
        if (nonblocking) {
            int const fl = ::fcntl(fd, F_GETFL, 0);
            if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
        return OwnedSocket{to_socket_handle(fd)};
    }

    auto connect_udp_socket_peer(std::uintptr_t handle, SocketPeer const& dst) noexcept -> bool {
        int const fd = to_fd(handle);
        if (fd < 0 || (dst.family != 4 && dst.family != 6)) return false;
        sockaddr_storage ss{};
        auto const slen = encode_peer(dst, ss);
        return ::connect(fd, reinterpret_cast<sockaddr const*>(&ss), slen) == 0;
    }

    auto wait_socket_status(std::uintptr_t handle, bool for_write, std::uint32_t timeout_ms) noexcept -> SocketWaitStatus {
        int const fd = to_fd(handle);
        if (fd < 0) return SocketWaitStatus::error;
        auto const end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        short const ev = static_cast<short>(for_write ? POLLOUT : POLLIN);
        for (;;) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
            if (rem < 0) rem = 0;
            int const ms = static_cast<int>(std::min<long long>(rem, std::numeric_limits<int>::max()));
            pollfd pfd{fd, ev, 0};
            int const rc = ::poll(&pfd, 1, ms);
            if (rc < 0 && errno == EINTR) continue;
            if (rc < 0) return SocketWaitStatus::error;
            if (rc == 0) return SocketWaitStatus::timeout;
            if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) return SocketWaitStatus::error;
            if (!for_write && (pfd.revents & POLLIN) != 0) return SocketWaitStatus::ready;
            if ((pfd.revents & POLLHUP) != 0) return for_write ? SocketWaitStatus::error : SocketWaitStatus::ready;
            if ((pfd.revents & ev) != 0) return SocketWaitStatus::ready;
            return SocketWaitStatus::timeout;
        }
    }

    auto wait_socket_ready(std::uintptr_t handle, bool for_write, std::uint32_t timeout_ms) noexcept -> bool {
        return wait_socket_status(handle, for_write, timeout_ms) == SocketWaitStatus::ready;
    }

    auto tcp_connect_timed(std::string_view host, std::uint16_t port, std::uint32_t timeout_ms,
        SocketPeer* connected_peer, double* connect_ms) -> std::expected<OwnedSocket, std::string> {
        auto const endpoints = resolve_socket_endpoints(host, port, false);
        if (endpoints.empty()) return std::unexpected("DNS resolution failed");
        for (auto const& ep : endpoints) {
            int const fd = ::socket(ep.family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
            if (fd < 0) continue;
            OwnedSocket sock{to_socket_handle(fd)};
            int const fl = ::fcntl(fd, F_GETFL, 0);
            if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            sockaddr_storage ss{};
            auto const slen = encode_peer(ep, ss);
            auto const t0 = std::chrono::steady_clock::now();
            int const rc = ::connect(fd, reinterpret_cast<sockaddr const*>(&ss), slen);
            if (rc != 0 && errno != EINPROGRESS) continue;
            if (rc != 0) {
                if (!wait_socket_ready(sock.get(), true, timeout_ms)) continue;
                int so_err = 0;
                socklen_t elen = sizeof(so_err);
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0) continue;
            }
            if (connect_ms) *connect_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            if (connected_peer) *connected_peer = ep;
            return sock;
        }
        return std::unexpected("TCP connect failed or timed out");
    }

    auto tcp_write_all_timed(std::uintptr_t handle, std::span<std::uint8_t const> data,
        std::uint32_t timeout_ms) noexcept -> bool {
        int const fd = to_fd(handle);
        if (fd < 0) return false;
#ifdef MSG_NOSIGNAL
        constexpr int kFlags = MSG_NOSIGNAL;
#else
        constexpr int kFlags = 0;
#endif
        auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (std::size_t off = 0; off < data.size();) {
            auto const rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0 || !wait_socket_ready(handle, true, static_cast<std::uint32_t>(rem))) return false;
            auto const n = ::send(fd, data.data() + off, data.size() - off, kFlags);
            if (n < 0 && is_retry_io()) continue;
            if (n <= 0) return false;
            off += static_cast<std::size_t>(n);
        }
        return true;
    }

    auto tcp_read_exact_timed(std::uintptr_t handle, std::span<std::uint8_t> data,
        std::uint32_t timeout_ms) noexcept -> bool {
        int const fd = to_fd(handle);
        if (fd < 0) return false;
        auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (std::size_t off = 0; off < data.size();) {
            auto const rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0 || !wait_socket_ready(handle, false, static_cast<std::uint32_t>(rem))) return false;
            auto const n = ::recv(fd, data.data() + off, data.size() - off, 0);
            if (n < 0 && is_retry_io()) continue;
            if (n <= 0) return false;
            off += static_cast<std::size_t>(n);
        }
        return true;
    }

    auto socket_sendto_peer(std::uintptr_t handle, SocketPeer const& dst,
        std::span<std::uint8_t const> payload) noexcept -> bool {
        int const fd = to_fd(handle);
        if (fd < 0 || (dst.family != 4 && dst.family != 6)) return false;
        sockaddr_storage ss{};
        auto const slen = encode_peer(dst, ss);
        static constexpr std::uint8_t kEmpty = 0;
        return ::sendto(fd, payload.empty() ? &kEmpty : payload.data(), payload.size(), 0,
            reinterpret_cast<sockaddr const*>(&ss), slen) >= 0;
    }

    auto socket_recvfrom_peer_status(std::uintptr_t handle, std::span<std::uint8_t> buf, SocketPeer* src) noexcept -> RecvFromResult {
        int const fd = to_fd(handle);
        if (fd < 0 || buf.empty()) return {RecvFromResult::Status::error, 0};
        for (;;) {
            sockaddr_storage from{};
            socklen_t width = sizeof(from);
            ssize_t const n = ::recvfrom(fd, buf.data(), buf.size(), 0,
                src ? reinterpret_cast<sockaddr*>(&from) : nullptr, src ? &width : nullptr);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return {RecvFromResult::Status::would_block, 0};
                return {RecvFromResult::Status::error, 0};
            }
            if (src) {
                if (auto decoded = decode_sockaddr_peer_scoped(&from, std::min<std::size_t>(static_cast<std::size_t>(width), sizeof(from))))
                    *src = *decoded;
                else *src = {};
            }
            return {RecvFromResult::Status::ok, static_cast<std::size_t>(n)};
        }
    }

    auto socket_recvfrom_peer(std::uintptr_t handle, std::span<std::uint8_t> buf, SocketPeer* src) noexcept -> std::ptrdiff_t {
        auto const r = socket_recvfrom_peer_status(handle, buf, src);
        return r.status == RecvFromResult::Status::ok ? static_cast<std::ptrdiff_t>(r.bytes) : -1;
    }
}
