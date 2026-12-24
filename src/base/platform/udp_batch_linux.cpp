module;
#include <cerrno>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
module platform.udp_batch;
import std;

namespace platform::detail {
    auto default_send_gso(int fd, sockaddr const* peer, socklen_t peer_len,
        std::span<std::uint8_t const> payload, std::uint16_t segment_size) noexcept -> int {
#if defined(UDP_SEGMENT) && defined(SOL_UDP)
        iovec iov{const_cast<std::uint8_t*>(payload.data()), payload.size()};
        alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(std::uint16_t))> ctrl{};
        msghdr msg{};
        msg.msg_name = const_cast<sockaddr*>(peer);
        msg.msg_namelen = peer_len;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.data();
        msg.msg_controllen = ctrl.size();
        auto* cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_UDP;
        cmsg->cmsg_type = UDP_SEGMENT;
        cmsg->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
        std::memcpy(CMSG_DATA(cmsg), &segment_size, sizeof(segment_size));
        ssize_t sent = 0;
        do {
            sent = ::sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
        } while (sent < 0 && errno == EINTR);
        return sent >= 0 ? 0 : errno;
#else
        (void)fd; (void)peer; (void)peer_len; (void)payload; (void)segment_size;
        return EOPNOTSUPP;
#endif
    }
}

namespace platform {
    namespace {
        auto last_error() noexcept -> std::error_code {
            return {errno, std::generic_category()};
        }
    }

    auto enable_udp_gro(int fd) noexcept -> bool {
        if (fd < 0) return false;
#if defined(SOL_UDP) && defined(UDP_GRO)
        int one = 1;
        return ::setsockopt(fd, SOL_UDP, UDP_GRO, &one, sizeof(one)) == 0;
#else
        return false;
#endif
    }

    auto recv_udp_gro(int fd, std::span<std::uint8_t> buffer) noexcept
        -> std::expected<UdpGroDatagram, std::error_code> {
        if (fd < 0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (buffer.empty()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        UdpGroDatagram out{};
        out.data = buffer.data();
        iovec iov{buffer.data(), buffer.size()};
        alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int)) + 64> ctrl{};
        msghdr msg{};
        msg.msg_name = &out.peer;
        msg.msg_namelen = sizeof(out.peer);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.data();
        msg.msg_controllen = ctrl.size();

        ssize_t n = 0;
        do {
            n = ::recvmsg(fd, &msg, MSG_DONTWAIT | MSG_TRUNC);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return out;
            return std::unexpected(last_error());
        }

        out.has_packet = true;
        out.peer_len = msg.msg_namelen;
        out.received = static_cast<std::size_t>(n);

        bool saw_gro_cmsg = false;
        bool bad_gro_cmsg = false;
#if defined(SOL_UDP) && defined(UDP_GRO)
        if (msg.msg_controllen >= sizeof(cmsghdr)) {
            for (auto* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
                if (cmsg->cmsg_level == SOL_UDP && cmsg->cmsg_type == UDP_GRO) {
                    int gso = -1;
                    if (cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
                        std::memcpy(&gso, CMSG_DATA(cmsg), sizeof(gso));
                    } else if (cmsg->cmsg_len >= CMSG_LEN(sizeof(std::uint16_t))) {
                        std::uint16_t gso16 = 0;
                        std::memcpy(&gso16, CMSG_DATA(cmsg), sizeof(gso16));
                        gso = static_cast<int>(gso16);
                    }
                    if (gso > 0 && gso <= 65535) {
                        out.segment_size = static_cast<std::uint16_t>(gso);
                        saw_gro_cmsg = true;
                    } else {
                        bad_gro_cmsg = true;
                    }
                }
            }
        }
#endif
        bool const ctrunc_lost_gro = (msg.msg_flags & MSG_CTRUNC) != 0 && !saw_gro_cmsg;
        out.truncated = (msg.msg_flags & MSG_TRUNC) != 0 || out.received > buffer.size() ||
            ctrunc_lost_gro || bad_gro_cmsg;
        return out;
    }

    auto recv_udp_batch(int fd, std::span<UdpRecvSlot> slots) noexcept
        -> std::expected<std::size_t, std::error_code> {
        if (fd < 0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        auto const count = std::min(slots.size(), kUdpBatchMax);
        if (count == 0) return std::size_t{0};

        if (count == 1) {
            auto& slot = slots.front();
            slot.peer = {};
            slot.peer_len = sizeof(slot.peer);
            slot.received = 0;
            slot.truncated = false;
            ssize_t n;
            do {
                n = ::recvfrom(fd, slot.data, slot.capacity, MSG_DONTWAIT | MSG_TRUNC,
                               reinterpret_cast<sockaddr*>(&slot.peer), &slot.peer_len);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return std::size_t{0};
                return std::unexpected(last_error());
            }
            slot.received = static_cast<std::size_t>(n);
            slot.truncated = slot.received > slot.capacity;
            return std::size_t{1};
        }

        std::array<mmsghdr, kUdpBatchMax> msgs;
        std::array<iovec, kUdpBatchMax> iovs;
        for (std::size_t i = 0; i < count; ++i) {
            slots[i].peer = {};
            slots[i].peer_len = sizeof(sockaddr_storage);
            slots[i].received = 0;
            slots[i].truncated = false;
            iovs[i] = {slots[i].data, slots[i].capacity};
            msgs[i] = {};
            msgs[i].msg_hdr.msg_name = &slots[i].peer;
            msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            msgs[i].msg_hdr.msg_iov = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        int n = 0;
        do {
            n = ::recvmmsg(fd, msgs.data(), static_cast<unsigned int>(count), MSG_DONTWAIT | MSG_TRUNC, nullptr);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return std::size_t{0};
            return std::unexpected(last_error());
        }
        auto const got = static_cast<std::size_t>(n);
        for (std::size_t i = 0; i < got; ++i) {
            slots[i].peer_len = msgs[i].msg_hdr.msg_namelen;
            slots[i].received = msgs[i].msg_len;
            slots[i].truncated = (msgs[i].msg_hdr.msg_flags & MSG_TRUNC) != 0 || slots[i].received > slots[i].capacity;
        }
        return got;
    }

    auto send_udp_batch(int fd, std::span<UdpSendSlot const> slots) noexcept
        -> std::expected<std::size_t, std::error_code> {
        if (fd < 0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        auto const count = std::min(slots.size(), kUdpBatchMax);
        if (count == 0) return std::size_t{0};
        if (count == 1) {
            auto const& s = slots[0];
            ssize_t sent = 0;
            do {
                sent = ::sendto(fd, s.data, s.size, MSG_DONTWAIT | MSG_NOSIGNAL, s.peer, s.peer_len);
            } while (sent < 0 && errno == EINTR);
            if (sent < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return std::size_t{0};
                return std::unexpected(last_error());
            }
            return std::size_t{1};
        }

        std::array<mmsghdr, kUdpBatchMax> msgs;
        std::array<iovec, kUdpBatchMax> iovs;
        for (std::size_t i = 0; i < count; ++i) {
            iovs[i] = {const_cast<std::uint8_t*>(slots[i].data), slots[i].size};
            msgs[i].msg_hdr = {};
            msgs[i].msg_hdr.msg_name = const_cast<sockaddr*>(slots[i].peer);
            msgs[i].msg_hdr.msg_namelen = slots[i].peer_len;
            msgs[i].msg_hdr.msg_iov = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
            msgs[i].msg_len = 0;
        }
        int n = 0;
        do {
            n = ::sendmmsg(fd, msgs.data(), static_cast<unsigned int>(count), MSG_DONTWAIT | MSG_NOSIGNAL);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return std::size_t{0};
            return std::unexpected(last_error());
        }
        return static_cast<std::size_t>(n);
    }
}
