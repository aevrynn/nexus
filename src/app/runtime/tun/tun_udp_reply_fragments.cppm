// Fragmentation helper for outbound UDP replies written onto the TUN link.
export module cli.tun_udp_reply_fragments;
import std;
import packet;
import platform.linux_random;

export namespace cli::tun_enabled {
    // Reply packets were already built and authorized by the UDP bridge.
    class TunUdpReplyFragments {
        std::uint32_t identification_ = 0;
        packet::Bytes pending_;
        static auto put16(std::span<std::uint8_t> bytes, std::size_t at, std::uint16_t value) noexcept -> void {
            bytes[at] = static_cast<std::uint8_t>(value >> 8);
            bytes[at + 1] = static_cast<std::uint8_t>(value);
        }
        auto write(packet::MemoryLink& link, packet::Bytes& bytes, std::size_t mtu)
            -> std::expected<void, packet::DeviceError> {
            if (bytes.size() <= mtu) return link.send_owned(packet::Side::second, std::move(bytes));
            auto ipv6 = bytes.front() >> 4 == 6;
            auto header = ipv6 ? 40u : 20u;
            auto overhead = header + (ipv6 ? 8u : 0u);
            if (mtu < overhead + 8) return std::unexpected(packet::DeviceError::packet_too_large);
            auto capacity = (mtu - overhead) & ~std::size_t{7};
            auto content = std::span(bytes).subspan(header);
            auto count = (content.size() + capacity - 1) / capacity;
            if (count > 64) return std::unexpected(packet::DeviceError::packet_too_large);
            if (auto ok = link.check_batch(packet::Side::second, count, content.size() + count * overhead); !ok)
                return ok;
            auto identification = ++identification_;
            std::vector<packet::Bytes> group;
            group.reserve(count);
            for (std::size_t offset = 0; offset < content.size(); offset += capacity) {
                auto length = std::min(capacity, content.size() - offset);
                bool more = length < content.size() - offset;
                packet::Bytes fragment(overhead + length);
                std::copy_n(bytes.begin(), header, fragment.begin());
                std::ranges::copy(content.subspan(offset, length), fragment.begin() + overhead);
                if (ipv6) {
                    put16(fragment, 4, static_cast<std::uint16_t>(length + 8));
                    fragment[6] = 44;
                    fragment[40] = 17;
                    put16(fragment, 42, static_cast<std::uint16_t>(offset | std::size_t(more)));
                    for (unsigned part = 0; part < 4; ++part)
                        fragment[44 + part] = static_cast<std::uint8_t>(identification >> (24 - part * 8));
                } else {
                    put16(fragment, 2, static_cast<std::uint16_t>(fragment.size()));
                    put16(fragment, 4, static_cast<std::uint16_t>(identification));
                    put16(fragment, 6, static_cast<std::uint16_t>(offset / 8 | (more ? 0x2000 : 0)));
                    put16(fragment, 10, 0);
                    put16(fragment, 10, packet::internet_checksum(std::span(fragment).first(header)));
                }
                group.push_back(std::move(fragment));
            }
            return link.send_packets(packet::Side::second, std::move(group));
        }
    public:
        auto clear() noexcept -> void { packet::Bytes{}.swap(pending_); }
        auto seed() noexcept -> bool {
            return platform::secure_random(std::as_writable_bytes(std::span{&identification_, 1})).has_value();
        }
        [[nodiscard]] auto blocked() const noexcept -> bool { return !pending_.empty(); }
        // Keep one complete wire packet under backpressure. Stop reading sockets
        // and popping queued replies until the link accepts the whole packet.
        auto send(packet::MemoryLink& link, packet::Bytes bytes, std::size_t mtu) -> bool {
            if (blocked()) return false;
            auto sent = write(link, bytes, mtu);
            if (sent) return true;
            if (sent.error() != packet::DeviceError::queue_full) return false;
            pending_ = std::move(bytes);
            return true;
        }
        auto flush(packet::MemoryLink& link, std::size_t mtu) -> bool {
            if (!blocked()) return false;
            auto sent = write(link, pending_, mtu);
            if (!sent && sent.error() == packet::DeviceError::queue_full) return false;
            packet::Bytes{}.swap(pending_);
            return sent.has_value();
        }
    };
}
