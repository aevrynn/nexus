module;
#include <cerrno>
#include <sys/socket.h>
module platform.udp_batch;
import std;

namespace platform::detail {
    auto default_send_gso(int, sockaddr const*, socklen_t, std::span<std::uint8_t const>,
        std::uint16_t) noexcept -> int {
        return EOPNOTSUPP;
    }
}

namespace platform {
    namespace {
        auto last_error() noexcept -> std::error_code {
            return {errno, std::generic_category()};
        }
    }

    auto enable_udp_gro(int) noexcept -> bool {
        return false;
    }

    auto recv_udp_gro(int, std::span<std::uint8_t>) noexcept
        -> std::expected<UdpGroDatagram, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }

    auto recv_udp_batch(int fd, std::span<UdpRecvSlot> slots) noexcept
        -> std::expected<std::size_t, std::error_code> {
        if (fd < 0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        auto const count = std::min(slots.size(), kUdpBatchMax);
        if (count == 0) return std::size_t{0};

        std::size_t got = 0;
        for (; got < count; ++got) {
            slots[got].peer = {};
            slots[got].peer_len = sizeof(sockaddr_storage);
            auto r = ::recvfrom(fd, slots[got].data, slots[got].capacity, MSG_DONTWAIT | MSG_TRUNC,
                reinterpret_cast<sockaddr*>(&slots[got].peer), &slots[got].peer_len);
            if (r < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                if (got > 0) break;
                return std::unexpected(last_error());
            }
            slots[got].received = static_cast<std::size_t>(r);
            slots[got].truncated = slots[got].received > slots[got].capacity;
        }
        return got;
    }

    auto send_udp_batch(int fd, std::span<UdpSendSlot const> slots) noexcept
        -> std::expected<std::size_t, std::error_code> {
        if (fd < 0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        auto const count = std::min(slots.size(), kUdpBatchMax);
        if (count == 0) return std::size_t{0};

        std::size_t sent = 0;
        for (; sent < count; ++sent) {
            auto r = ::sendto(fd, slots[sent].data, slots[sent].size, MSG_DONTWAIT,
                slots[sent].peer, slots[sent].peer_len);
            if (r < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                if (sent > 0) break;
                return std::unexpected(last_error());
            }
        }
        return sent;
    }
}
