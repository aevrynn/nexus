export module plugin.openvpn.mssfix;
import std;

export namespace ovpn {
    namespace mssfix_detail {
        inline constexpr std::uint8_t kIpProtocolTcp = 6;
        inline constexpr std::size_t kIpv4MinHeader = 20;
        inline constexpr std::size_t kIpv6HeaderLen = 40;
        inline constexpr std::size_t kTcpMinHeader = 20;
        inline constexpr std::size_t kTcpChecksumOff = 16;
        inline constexpr std::uint8_t kTcpFlagSyn = 0x02;
        inline constexpr std::uint8_t kTcpOptEol = 0;
        inline constexpr std::uint8_t kTcpOptNop = 1;
        inline constexpr std::uint8_t kTcpOptMss = 2;
        inline constexpr std::uint8_t kTcpOptMssLen = 4;

        [[nodiscard]] inline auto read_be16(std::span<std::uint8_t const> s, std::size_t off) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t(s[off]) << 8) | s[off + 1]);
        }

        inline auto write_be16(std::span<std::uint8_t> s, std::size_t off, std::uint16_t v) noexcept -> void {
            s[off] = static_cast<std::uint8_t>(v >> 8);
            s[off + 1] = static_cast<std::uint8_t>(v & 0xffu);
        }

        // RFC 1624 Eq. 3 incremental one's-complement checksum update: HC' = ~(~HC + ~m + m').
        [[nodiscard]] inline auto update_checksum_16(std::uint16_t old_csum,
                                                     std::uint16_t old_word,
                                                     std::uint16_t new_word) noexcept -> std::uint16_t {
            std::uint32_t sum = static_cast<std::uint32_t>(static_cast<std::uint16_t>(~old_csum))
                              + static_cast<std::uint32_t>(static_cast<std::uint16_t>(~old_word))
                              + static_cast<std::uint32_t>(new_word);
            while ((sum >> 16) != 0) sum = (sum & 0xffffu) + (sum >> 16);
            return static_cast<std::uint16_t>(~sum);
        }

        [[nodiscard]] inline auto locate_tcp_syn_offset(std::span<std::uint8_t const> pkt) noexcept -> std::size_t {
            if (pkt.size() < kIpv4MinHeader + kTcpMinHeader) return 0;
            std::uint8_t const version = static_cast<std::uint8_t>(pkt[0] >> 4);
            std::size_t ip_hdr_len = 0;
            if (version == 4) {
                if (pkt[9] != kIpProtocolTcp) return 0;
                std::size_t const total_len = read_be16(pkt, 2);
                std::uint16_t const frag = read_be16(pkt, 6);
                if (total_len != pkt.size() || (frag & 0x3fffu) != 0) return 0;
                std::size_t const ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
                if (ihl < kIpv4MinHeader || ihl + kTcpMinHeader > pkt.size()) return 0;
                ip_hdr_len = ihl;
            } else if (version == 6) {
                if (pkt.size() < kIpv6HeaderLen + kTcpMinHeader) return 0;
                std::size_t const payload_len = read_be16(pkt, 4);
                if (kIpv6HeaderLen + payload_len != pkt.size()) return 0;
                std::uint8_t next_hdr = pkt[6];
                std::size_t off = kIpv6HeaderLen;
                // Walk standard IPv6 extension headers (Hop-by-Hop 0, Routing 43, Destination 60).
                for (int hops = 0; hops < 8 && (next_hdr == 0 || next_hdr == 43 || next_hdr == 60); ++hops) {
                    if (pkt.size() - off < 8) return 0;
                    std::size_t const ext_len = (static_cast<std::size_t>(pkt[off + 1]) + 1u) * 8u;
                    if (ext_len > pkt.size() - off) return 0;
                    next_hdr = pkt[off];
                    off += ext_len;
                }
                if (next_hdr != kIpProtocolTcp || off + kTcpMinHeader > pkt.size()) return 0;
                ip_hdr_len = off;
            } else {
                return 0;
            }
            if ((pkt[ip_hdr_len + 13] & kTcpFlagSyn) == 0) return 0;
            return ip_hdr_len;
        }

        [[nodiscard]] inline auto locate_tcp_syn_segment(std::span<std::uint8_t> pkt) noexcept -> std::span<std::uint8_t> {
            auto const off = locate_tcp_syn_offset(pkt);
            return off ? pkt.subspan(off) : std::span<std::uint8_t>{};
        }
    }

    // Fast read-only predicate for zero-copy mssfix fast-skip: true iff `pkt` is an unfragmented
    // IPv4 or IPv6 TCP segment with the SYN flag set.
    [[nodiscard]] inline auto is_tcp_syn_packet(std::span<std::uint8_t const> pkt) noexcept -> bool {
        return mssfix_detail::locate_tcp_syn_offset(pkt) != 0;
    }

    // Clamp the TCP MSS option in an IPv4 or IPv6 TCP SYN / SYN-ACK packet to at most `max_mss`,
    // updating the TCP checksum incrementally per RFC 1624. Returns true iff the packet was modified.
    [[nodiscard]] inline auto mssfix_clamp(std::span<std::uint8_t> ip_packet, std::uint16_t max_mss) noexcept -> bool {
        if (max_mss == 0) return false;
        auto tcp = mssfix_detail::locate_tcp_syn_segment(ip_packet);
        if (tcp.empty()) return false;
        std::size_t const data_off = static_cast<std::size_t>(tcp[12] >> 4) * 4u;
        if (data_off < mssfix_detail::kTcpMinHeader || data_off > tcp.size()) return false;

        bool clamped = false;
        std::size_t opt_off = mssfix_detail::kTcpMinHeader;
        while (opt_off < data_off) {
            std::uint8_t const kind = tcp[opt_off];
            if (kind == mssfix_detail::kTcpOptEol) break;
            if (kind == mssfix_detail::kTcpOptNop) {
                ++opt_off;
                continue;
            }
            if (opt_off + 1 >= data_off) break;
            std::size_t const opt_len = tcp[opt_off + 1];
            if (opt_len < 2 || opt_len > data_off - opt_off) break;
            if (kind == mssfix_detail::kTcpOptMss && opt_len == mssfix_detail::kTcpOptMssLen) {
                std::size_t const val_off = opt_off + 2;
                std::uint16_t const old_mss = mssfix_detail::read_be16(tcp, val_off);
                if (old_mss > max_mss) {
                    mssfix_detail::write_be16(tcp, val_off, max_mss);
                    std::uint16_t old_word = old_mss;
                    std::uint16_t new_word = max_mss;
                    if ((val_off & 1u) != 0) {
                        old_word = std::byteswap(old_word);
                        new_word = std::byteswap(new_word);
                    }
                    std::uint16_t const old_csum = mssfix_detail::read_be16(tcp, mssfix_detail::kTcpChecksumOff);
                    std::uint16_t const new_csum = mssfix_detail::update_checksum_16(old_csum, old_word, new_word);
                    mssfix_detail::write_be16(tcp, mssfix_detail::kTcpChecksumOff, new_csum);
                    clamped = true;
                }
            }
            opt_off += opt_len;
        }
        return clamped;
    }

    // OpenVPN --mssfix semantics: `max_v4_mss` is the IPv4 MSS cap; IPv6 reduces it by 20 bytes
    // to account for the 40-byte IPv6 header vs 20-byte IPv4 header.
    [[nodiscard]] inline auto mssfix_clamp_for_ipv4_budget(std::span<std::uint8_t> ip_packet,
                                                           std::uint16_t max_v4_mss) noexcept -> bool {
        if (ip_packet.empty() || max_v4_mss == 0) return false;
        std::uint16_t effective = max_v4_mss;
        if ((ip_packet[0] >> 4) == 6) {
            if (effective <= 20) return false;
            effective = static_cast<std::uint16_t>(effective - 20u);
        }
        return mssfix_clamp(ip_packet, effective);
    }
}
