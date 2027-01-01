module;
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>

module relay;
import std;
import config.listen_types;
import net.udp_socket;
import platform.socket_options;
import platform.udp_batch;
import relay.listener_options;
import :tproxy_reply_cache;

namespace relay::tproxy_detail {
    namespace {
        struct Address {
            sockaddr_storage value{};
            socklen_t size{};
            explicit Address(net::UdpEndpoint const& endpoint) noexcept {
                if (endpoint.family == 4) {
                    sockaddr_in address{};
                    address.sin_family = AF_INET;
                    address.sin_port = htons(endpoint.port);
                    std::memcpy(&address.sin_addr, endpoint.address.data(), 4);
                    std::memcpy(&value, &address, sizeof(address));
                    size = sizeof(address);
                } else {
                    sockaddr_in6 address{};
                    address.sin6_family = AF_INET6;
                    address.sin6_port = htons(endpoint.port);
                    std::memcpy(&address.sin6_addr, endpoint.address.data(), 16);
                    std::memcpy(&value, &address, sizeof(address));
                    size = sizeof(address);
                }
            }
            [[nodiscard]] auto get() const noexcept -> sockaddr const* {
                return reinterpret_cast<sockaddr const*>(&value);
            }
        };
    }

    auto Socket::close() noexcept -> void {
        if (fd >= 0) ::close(std::exchange(fd, -1));
    }

    auto Socket::bind(net::UdpEndpoint const& local, bool receive, bool reuse, std::optional<std::uint32_t> mark,
        config::ListenOptions const* listen) -> std::error_code {
        bool ipv6 = local.family == 6;
        auto error = [] { return std::error_code(errno, std::generic_category()); };
        if (listen && !listen->netns.empty()) {
            auto opened = platform::open_physical_socket(ipv6, true, false, listen->netns);
            if (!opened) return opened.error();
            fd = *opened;
        } else {
            fd = ::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (fd < 0) return error();
        }
        int one = 1;
        auto set = [&](int level, int name, auto value) {
            return ::setsockopt(fd, level, name, &value, sizeof(value)) == 0;
        };
        auto level = ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
        if (receive && listen && listen->configured()) {
            if (auto ec = apply_udp_listen_options(fd, *listen, ipv6)) { close(); return ec; }
        }
        if (!set(level, ipv6 ? IPV6_TRANSPARENT : IP_TRANSPARENT, one) ||
            (ipv6 && !set(IPPROTO_IPV6, IPV6_V6ONLY, one)) ||
            (receive && (!set(level, ipv6 ? IPV6_RECVORIGDSTADDR : IP_RECVORIGDSTADDR, one) ||
                         !set(level, ipv6 ? IPV6_RECVPKTINFO : IP_PKTINFO, one) ||
                         !set(level, ipv6 ? IPV6_RECVTCLASS : IP_RECVTOS, one))) ||
            (receive && reuse && !set(SOL_SOCKET, SO_REUSEPORT, one)) ||
            (!receive && !set(SOL_SOCKET, SO_REUSEADDR, one)) ||
            (mark && !(receive && listen && listen->routing_mark) && !set(SOL_SOCKET, SO_MARK, *mark))) {
            auto ec = error();
            close();
            return ec;
        }
        Address address(local);
        if (::bind(fd, address.get(), address.size) < 0) {
            auto ec = error();
            close();
            return ec;
        }
        platform::tune_udp_buffers(fd);
        return {};
    }

    auto Socket::send_errno(net::UdpEndpoint const& endpoint, std::span<std::uint8_t const> bytes) const noexcept -> int {
        Address address(endpoint);
        auto n = ::sendto(fd, bytes.data(), bytes.size(), MSG_DONTWAIT, address.get(), address.size);
        if (n == static_cast<ssize_t>(bytes.size())) return 0;
        return n < 0 ? errno : EMSGSIZE;
    }

    auto current_netns_inode() noexcept -> std::uint64_t {
        struct stat st{};
        return ::stat("/proc/self/ns/net", &st) == 0 ? static_cast<std::uint64_t>(st.st_ino) : 0;
    }

    auto TproxyReplySocketCache::send(net::UdpEndpoint const& source, std::optional<std::uint32_t> mark,
        net::UdpEndpoint const& client, std::span<std::uint8_t const> bytes, Clock::time_point now) -> SendResult {
        auto key = make_key(source, mark, netns_);
        auto h = hash_key(key);
        if (auto hit = find_idx(key, h)) {
            auto& entry = entries_.at(*hit);
            int err = entry.socket.send_errno(client, bytes);
            if (err == 0) {
                entry.last_used = now;
                entries_.promote(*hit);
                return SendResult::sent;
            }
            if (err == EMSGSIZE) {
                entry.last_used = now;
                entries_.promote(*hit);
                return SendResult::dropped;
            }
            if (err != ENOBUFS && err != EINVAL && err != EADDRNOTAVAIL && err != EBADF &&
                err != ENETUNREACH && err != EHOSTUNREACH) {
                return SendResult::failed;
            }
            entries_.erase(*hit);
        }
        if (ensure_bound(source, mark, now)) return SendResult::failed;
        auto bound = find_idx(key, h);
        if (!bound) return SendResult::failed;
        auto& entry = entries_.at(*bound);
        int err = entry.socket.send_errno(client, bytes);
        if (err == 0) {
            entry.last_used = now;
            entries_.promote(*bound);
            return SendResult::sent;
        }
        if (err == EMSGSIZE) {
            entry.last_used = now;
            entries_.promote(*bound);
            return SendResult::dropped;
        }
        return SendResult::failed;
    }
}
