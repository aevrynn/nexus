module;
#include <sys/socket.h>
export module platform.udp_batch;
import std;

export namespace platform {
    inline constexpr std::size_t kUdpBatchMax = 32;
    inline constexpr std::size_t kUdpGroBufferSize = 65536;

    struct UdpRecvSlot {
        sockaddr_storage peer{};
        socklen_t peer_len = 0;
        std::uint8_t* data = nullptr;
        std::size_t capacity = 0;
        std::size_t received = 0;
        bool truncated = false;
    };

    struct UdpGroDatagram {
        sockaddr_storage peer{};
        socklen_t peer_len = 0;
        std::uint8_t* data = nullptr;
        std::size_t received = 0;
        std::uint16_t segment_size = 0;
        bool has_packet = false;
        bool truncated = false;
    };

    struct UdpGroSegment {
        std::uint8_t* data = nullptr;
        std::size_t size = 0;
    };

    struct UdpSendSlot {
        sockaddr const* peer = nullptr;
        socklen_t peer_len = 0;
        std::uint8_t const* data = nullptr;
        std::size_t size = 0;
    };

    // Best-effort SO_RCVBUF / SO_SNDBUF sizing for high-throughput UDP sockets.
    auto tune_udp_buffers(int fd, std::size_t target_bytes = 8 * 1024 * 1024) noexcept -> void;
    inline auto tune_udp_buffers_native(std::uintptr_t handle, std::size_t target_bytes = 8 * 1024 * 1024) noexcept -> void {
        if (target_bytes > 0) tune_udp_buffers(static_cast<int>(handle), target_bytes);
    }

    // Best-effort Linux SOL_UDP / UDP_GRO receive coalescing opt-in.
    // Once this returns true for `fd`, ALL subsequent reads on `fd` MUST use
    // recv_udp_gro() so coalesced super-datagrams are parsed via UDP_GRO cmsg.
    [[nodiscard]] auto enable_udp_gro(int fd) noexcept -> bool;

    // Non-blocking recvmsg(MSG_DONTWAIT | MSG_TRUNC) reading up to buffer.size()
    // bytes and extracting SOL_UDP / UDP_GRO segment_size (0 if uncoalesced).
    // On EAGAIN/EWOULDBLOCK returns has_packet == false; a 0-byte datagram
    // returns has_packet == true with received == 0.
    [[nodiscard]] auto recv_udp_gro(int fd, std::span<std::uint8_t> buffer) noexcept
        -> std::expected<UdpGroDatagram, std::error_code>;

    // Splits a received GRO payload in exact wire order, advancing `offset` and
    // emitting up to `out.size()` contiguous segments (handles 0-byte datagrams).
    [[nodiscard]] auto split_udp_gro(std::span<std::uint8_t> payload, std::uint16_t segment_size,
        std::size_t& offset, std::span<UdpGroSegment> out) noexcept -> std::size_t;

    // Ready-only batch receive (never waits for full batch): drains up to
    // min(slots.size(), kUdpBatchMax) already-queued datagrams in one syscall.
    [[nodiscard]] auto recv_udp_batch(int fd, std::span<UdpRecvSlot> slots) noexcept
        -> std::expected<std::size_t, std::error_code>;

    // Non-blocking batch send (up to kUdpBatchMax packets per syscall).
    [[nodiscard]] auto send_udp_batch(int fd, std::span<UdpSendSlot const> slots) noexcept
        -> std::expected<std::size_t, std::error_code>;

    // UDP GSO sender with automatic lossless fallback to send_udp_batch on
    // kernels/NICs that return EIO/EINVAL/EOPNOTSUPP/ENOPROTOOPT/EMSGSIZE.
    class UdpGsoSender {
        bool gso_enabled_ = true;
        std::uint64_t fallback_bursts_ = 0;
    public:
        explicit UdpGsoSender(bool enable_gso = true) noexcept : gso_enabled_(enable_gso) {}

        [[nodiscard]] auto gso_enabled(this UdpGsoSender const& self) noexcept -> bool { return self.gso_enabled_; }
        [[nodiscard]] auto fallback_bursts(this UdpGsoSender const& self) noexcept -> std::uint64_t {
            return self.fallback_bursts_;
        }

        using SendGsoFn = int (*)(int, sockaddr const*, socklen_t, std::span<std::uint8_t const>, std::uint16_t) noexcept;

        // Sends contiguous equal-peer segments of size `segment_size` (last segment may be smaller).
        // Returns total bytes handed to the kernel; never drops or duplicates segments on GSO fallback.
        [[nodiscard]] auto send_segments(this UdpGsoSender& self, int fd, sockaddr const* peer, socklen_t peer_len,
            std::span<std::uint8_t const> payload, std::uint16_t segment_size,
            SendGsoFn custom_gso = nullptr) noexcept -> std::expected<std::size_t, std::error_code>;
    };
}
