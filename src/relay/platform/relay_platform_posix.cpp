module;
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>

module relay;
import std;
import corosio;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;
import :tcp_listener_helpers;
import :platform;

namespace relay {
    namespace {
        auto to_fd(std::uintptr_t handle) noexcept -> int {
            if (handle == platform::kInvalidSocketHandle ||
                handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
                return -1;
            return static_cast<int>(handle);
        }

        auto sockaddr_to_io_endpoint(sockaddr_storage const& s, socklen_t len) noexcept -> std::optional<io::endpoint> {
            if (s.ss_family == AF_INET && len >= static_cast<socklen_t>(sizeof(sockaddr_in))) {
                sockaddr_in in{};
                std::memcpy(&in, &s, sizeof(in));
                io::ipv4_address::bytes_type b{};
                std::memcpy(b.data(), &in.sin_addr, 4);
                return io::endpoint(io::ipv4_address(b), platform::net_to_host16(in.sin_port));
            }
            if (s.ss_family == AF_INET6 && len >= static_cast<socklen_t>(sizeof(sockaddr_in6))) {
                sockaddr_in6 in6{};
                std::memcpy(&in6, &s, sizeof(in6));
                io::ipv6_address::bytes_type b{};
                std::memcpy(b.data(), &in6.sin6_addr, 16);
                return io::endpoint(io::ipv6_address(b), platform::net_to_host16(in6.sin6_port));
            }
            return std::nullopt;
        }

        auto io_endpoint_to_sockaddr(io::endpoint const& ep, sockaddr_storage& out) noexcept -> socklen_t {
            out = {};
            if (ep.address().is_v6()) {
                sockaddr_in6 in6{};
                in6.sin6_family = AF_INET6;
                in6.sin6_port = platform::host_to_net16(ep.port());
                auto v6 = ep.address().to_v6();
                auto b = v6.to_bytes();
                std::memcpy(&in6.sin6_addr, b.data(), 16);
                in6.sin6_scope_id = static_cast<std::uint32_t>(v6.scope_id());
                std::memcpy(&out, &in6, sizeof(in6));
                return static_cast<socklen_t>(sizeof(in6));
            }
            sockaddr_in in{};
            in.sin_family = AF_INET;
            in.sin_port = platform::host_to_net16(ep.port());
            auto b = ep.address().to_v4().to_bytes();
            std::memcpy(&in.sin_addr, b.data(), 4);
            std::memcpy(&out, &in, sizeof(in));
            return static_cast<socklen_t>(sizeof(in));
        }
    }

    namespace tcp_listener_detail {
        auto dissociate_native_socket(NativeSocketHandle h) noexcept -> bool {
            return is_valid_native_socket(h);
        }

        auto duplicate_native_socket(NativeSocketHandle src) noexcept
            -> std::expected<NativeSocketHandle, std::error_code> {
            if (!is_valid_native_socket(src))
                return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
            int dup = ::fcntl(src, F_DUPFD_CLOEXEC, 0);
            if (dup < 0) return std::unexpected(std::error_code(errno, std::generic_category()));
            return dup;
        }

        auto listen_native_socket(NativeSocketHandle fd) noexcept -> std::error_code {
            if (!is_valid_native_socket(fd)) return std::make_error_code(std::errc::bad_file_descriptor);
            if (::listen(fd, SOMAXCONN) < 0) return {errno, std::generic_category()};
            return {};
        }
    }

    namespace udp_batch_platform {
        auto drain_udp_recv_batch(std::uintptr_t handle, int max_rounds,
            KeepGoingFn keep_going, OnPacketFn on_packet, void* ctx) -> void {
            int const fd = to_fd(handle);
            if (fd < 0 || !keep_going || !on_packet || !keep_going(ctx)) return;
            constexpr std::size_t kUdpRecvBatch = 16;
            thread_local std::unique_ptr<std::uint8_t[]> slab;
            thread_local bool in_use = false;
            if (in_use) return;
            if (!slab) slab = std::make_unique_for_overwrite<std::uint8_t[]>(kUdpRecvBatch * 65536);
            in_use = true;
            struct BusyGuard { bool* f; ~BusyGuard() { *f = false; } } bg{&in_use};
            std::array<platform::UdpRecvSlot, kUdpRecvBatch> slots{};
            for (std::size_t i = 0; i < kUdpRecvBatch; ++i) {
                slots[i].data = slab.get() + i * 65536;
                slots[i].capacity = 65536;
            }
            for (int r = 0; r < max_rounds && keep_going(ctx); ++r) {
                auto got = platform::recv_udp_batch(fd, slots);
                if (!got || *got == 0) break;
                for (std::size_t i = 0; i < *got && keep_going(ctx); ++i) {
                    if (slots[i].truncated) continue;
                    if (auto ep = sockaddr_to_io_endpoint(slots[i].peer, slots[i].peer_len))
                        on_packet(ctx, *ep, std::span(slots[i].data, slots[i].received));
                }
                if (*got < kUdpRecvBatch) break;
            }
        }

        auto try_send_udp_batch_multi(std::uintptr_t handle,
            std::span<UdpBatchOutItem const> items) noexcept -> std::expected<std::size_t, std::error_code> {
            int const fd = to_fd(handle);
            if (fd < 0 || items.empty()) return std::size_t{0};
            auto const n = std::min(items.size(), platform::kUdpBatchMax);
            std::array<sockaddr_storage, platform::kUdpBatchMax> peers{};
            std::array<platform::UdpSendSlot, platform::kUdpBatchMax> slots{};
            for (std::size_t i = 0; i < n; ++i) {
                auto plen = io_endpoint_to_sockaddr(items[i].peer, peers[i]);
                slots[i] = {reinterpret_cast<sockaddr const*>(&peers[i]), plen, items[i].data, items[i].size};
            }
            return platform::send_udp_batch(fd, std::span(slots).first(n));
        }

        auto try_send_udp_batch_single(std::uintptr_t handle, io::endpoint const& peer,
            std::span<UdpBatchSlice const> items) noexcept -> std::expected<std::size_t, std::error_code> {
            int const fd = to_fd(handle);
            if (fd < 0 || items.empty()) return std::size_t{0};
            auto const n = std::min(items.size(), platform::kUdpBatchMax);
            sockaddr_storage dst_ss{};
            auto const dst_len = io_endpoint_to_sockaddr(peer, dst_ss);
            std::array<platform::UdpSendSlot, platform::kUdpBatchMax> slots{};
            for (std::size_t i = 0; i < n; ++i)
                slots[i] = {reinterpret_cast<sockaddr const*>(&dst_ss), dst_len, items[i].data, items[i].size};
            return platform::send_udp_batch(fd, std::span(slots).first(n));
        }
    }
}
