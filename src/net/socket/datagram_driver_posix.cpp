module;
#include <cerrno>
#include <cstddef>
#include <netinet/in.h>
#include <sys/socket.h>

module net.datagram_driver;
import std;
import corosio;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;

namespace net::datagram_detail {
    namespace {
        auto encode_sockaddr(corosio::endpoint const& ep, sockaddr_storage& s) noexcept -> socklen_t {
            s = {};
            if (ep.address().is_v6()) {
                sockaddr_in6 a{};
                a.sin6_family = AF_INET6;
                a.sin6_port = platform::host_to_net16(ep.port());
                auto v6 = ep.address().to_v6();
                auto b = v6.to_bytes();
                std::memcpy(&a.sin6_addr, b.data(), 16);
                a.sin6_scope_id = static_cast<std::uint32_t>(v6.scope_id());
                std::memcpy(&s, &a, sizeof(a));
                return static_cast<socklen_t>(sizeof(a));
            }
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = platform::host_to_net16(ep.port());
            auto b = ep.address().to_v4().to_bytes();
            std::memcpy(&a.sin_addr, b.data(), 4);
            std::memcpy(&s, &a, sizeof(a));
            return static_cast<socklen_t>(sizeof(a));
        }
    }

    auto supports_sync_udp_batch() noexcept -> bool { return true; }

    auto is_transient_peer_send_error(std::error_code const& e) noexcept -> bool {
        return e == std::errc::network_unreachable || e == std::errc::host_unreachable ||
            e == std::errc::operation_not_permitted || e == std::errc::permission_denied ||
            is_message_size_error(e) || e == std::errc::connection_refused ||
            e == std::errc::connection_reset || e == std::errc::no_buffer_space;
    }

    auto is_transient_unconnected_recv_error(std::error_code const& e) noexcept -> bool {
        if (!e) return false;
        return e == std::errc::connection_reset || e == std::errc::network_reset ||
            e == std::errc::connection_refused;
    }

    auto is_unconnected_socket(std::uintptr_t handle) noexcept -> bool {
        if (handle == platform::kInvalidSocketHandle ||
            handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
            return false;
        int const fd = static_cast<int>(handle);
        sockaddr_storage peer{};
        socklen_t len = sizeof(peer);
        return ::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len) != 0 && errno == ENOTCONN;
    }

    auto decode_udp_peer(void const* addr, std::size_t len) noexcept -> std::optional<corosio::endpoint> {
        constexpr std::size_t kFamilyOffset = offsetof(sockaddr, sa_family);
        if (!addr || len < kFamilyOffset + sizeof(sa_family_t)) return std::nullopt;
        sa_family_t family{};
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
        auto const slen = encode_sockaddr(ep, ss);
        std::memcpy(out, &ss, sizeof(ss));
        return static_cast<std::size_t>(slen);
    }

    auto send_udp_single_sync(int fd, corosio::endpoint const& peer,
        std::span<std::uint8_t const> payload) noexcept -> std::expected<std::size_t, std::error_code> {
        sockaddr_storage ss{};
        auto const slen = encode_sockaddr(peer, ss);
        platform::UdpSendSlot slot{reinterpret_cast<sockaddr const*>(&ss), slen, payload.data(), payload.size()};
        return platform::send_udp_batch(fd, std::span(&slot, 1));
    }

    auto send_udp_gso_sync(platform::UdpGsoSender& sender, int fd, corosio::endpoint const& peer,
        std::span<std::uint8_t const> payload, std::uint16_t segment_size) noexcept
        -> std::expected<std::size_t, std::error_code> {
        sockaddr_storage ss{};
        auto const slen = encode_sockaddr(peer, ss);
        return sender.send_segments(fd, reinterpret_cast<sockaddr const*>(&ss), slen, payload, segment_size);
    }
}
