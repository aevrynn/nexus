module platform.udp_batch;
import std;

namespace platform::detail {
    using PeerAddr = decltype(UdpSendSlot::peer);
    using PeerLen = decltype(UdpSendSlot::peer_len);

    auto default_send_gso(int fd, PeerAddr peer, PeerLen peer_len,
        std::span<std::uint8_t const> payload, std::uint16_t segment_size) noexcept -> int;
    auto gso_unsupported_error(int err) noexcept -> bool;
    auto gso_would_block_error(int err) noexcept -> bool;
    auto gso_error_code(int err) noexcept -> std::error_code;
}

namespace platform {
    auto UdpGsoSender::send_segments(this UdpGsoSender& self, int fd, detail::PeerAddr peer, detail::PeerLen peer_len,
        std::span<std::uint8_t const> payload, std::uint16_t segment_size,
        SendGsoFn custom_gso) noexcept -> std::expected<std::size_t, std::error_code> {
        if (fd < 0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (payload.empty()) return std::size_t{0};
        if (segment_size == 0) return std::unexpected(std::make_error_code(std::errc::invalid_argument));

        if (self.gso_enabled_ && payload.size() > segment_size && payload.size() <= 64u * segment_size) {
            auto fn = custom_gso ? custom_gso : detail::default_send_gso;
            int err = fn(fd, peer, peer_len, payload, segment_size);
            if (err == 0) return payload.size();
            if (detail::gso_unsupported_error(err)) {
                self.gso_enabled_ = false;
                ++self.fallback_bursts_;
            } else if (detail::gso_would_block_error(err)) {
                return std::size_t{0};
            } else {
                return std::unexpected(detail::gso_error_code(err));
            }
        }

        std::size_t offset = 0;
        std::array<UdpSendSlot, kUdpBatchMax> batch{};
        while (offset < payload.size()) {
            std::size_t n = 0;
            std::size_t probe = offset;
            while (n < kUdpBatchMax && probe < payload.size()) {
                auto chunk = std::min<std::size_t>(segment_size, payload.size() - probe);
                batch[n++] = {peer, peer_len, payload.data() + probe, chunk};
                probe += chunk;
            }
            auto sent = send_udp_batch(fd, std::span(batch).first(n));
            if (!sent) return offset > 0 ? std::expected<std::size_t, std::error_code>(offset) : std::unexpected(sent.error());
            // Only the very last segment may be short.
            if (*sent < n) {
                offset += *sent * segment_size;
                break;
            }
            offset = probe;
        }
        return offset;
    }
}
