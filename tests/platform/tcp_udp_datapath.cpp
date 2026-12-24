#if defined(__linux__)
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

import std;
import platform.socket_options;
import platform.udp_batch;

namespace {
    auto fail(std::string_view msg) -> int {
        std::cerr << "FAIL: " << msg << "\n";
        return 1;
    }

#if defined(__linux__)
    auto make_loopback_udp(std::uint16_t& port_out) -> int {
        int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr const*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            return -1;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            ::close(fd);
            return -1;
        }
        port_out = ntohs(addr.sin_port);
        return fd;
    }
#endif
}

int main() {
#if defined(__linux__)
    // 1. Verify tune_tcp_low_latency sets TCP_NODELAY=1 and TCP_USER_TIMEOUT=20000 on real socket.
    int tcp_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (tcp_fd < 0) return fail("create tcp socket");
    platform::tune_tcp_low_latency(tcp_fd, 20000);
    int nodelay = 0;
    socklen_t len = sizeof(nodelay);
    if (::getsockopt(tcp_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, &len) != 0 || nodelay != 1) {
        ::close(tcp_fd);
        return fail("TCP_NODELAY was not enabled");
    }
    unsigned int user_to = 0;
    len = sizeof(user_to);
    if (::getsockopt(tcp_fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &user_to, &len) != 0 || user_to != 20000u) {
        ::close(tcp_fd);
        return fail("TCP_USER_TIMEOUT was not set to 20000ms");
    }
    ::close(tcp_fd);

    // 2. Verify send_udp_batch (sendmmsg) + recv_udp_batch (recvmmsg) 24-packet burst + empty non-blocking poll.
    std::uint16_t rx_port = 0, tx_port = 0;
    int rx_fd = make_loopback_udp(rx_port);
    int tx_fd = make_loopback_udp(tx_port);
    if (rx_fd < 0 || tx_fd < 0) return fail("create loopback udp sockets");

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(rx_port);

    constexpr std::size_t kBurst = 24;
    std::array<std::array<std::uint8_t, 64>, kBurst> tx_bufs{};
    std::array<platform::UdpSendSlot, kBurst> send_slots{};
    for (std::size_t i = 0; i < kBurst; ++i) {
        tx_bufs[i].fill(static_cast<std::uint8_t>(i + 1));
        send_slots[i] = {reinterpret_cast<sockaddr const*>(&dst), sizeof(dst), tx_bufs[i].data(), 48};
    }
    auto sent = platform::send_udp_batch(tx_fd, send_slots);
    if (!sent || *sent != kBurst) return fail("send_udp_batch did not send full 24-packet burst");

    std::array<std::array<std::uint8_t, 128>, kBurst> rx_bufs{};
    std::array<platform::UdpRecvSlot, kBurst> recv_slots{};
    for (std::size_t i = 0; i < kBurst; ++i) {
        recv_slots[i].data = rx_bufs[i].data();
        recv_slots[i].capacity = rx_bufs[i].size();
    }
    auto got = platform::recv_udp_batch(rx_fd, recv_slots);
    if (!got || *got != kBurst) return fail("recv_udp_batch did not receive all 24 packets");
    for (std::size_t i = 0; i < kBurst; ++i) {
        if (recv_slots[i].received != 48 || recv_slots[i].truncated || rx_bufs[i][0] != static_cast<std::uint8_t>(i + 1)) {
            return fail("batch packet payload mismatch");
        }
    }
    // Ready-only contract: polling empty socket returns 0 immediately (never blocks).
    auto empty = platform::recv_udp_batch(rx_fd, recv_slots);
    if (!empty || *empty != 0) return fail("empty recv_udp_batch should return 0");

    // A zero-length datagram, an oversized datagram and an empty socket are distinct.
    auto single = std::span(recv_slots).first(1);
    single[0].capacity = 8;
    for (std::size_t size : {48u, 0u, 8u}) {
        auto packet = send_slots[0];
        packet.size = size;
        if (platform::send_udp_batch(tx_fd, {&packet, 1}) != 1u ||
            platform::recv_udp_batch(rx_fd, single) != 1u || single[0].received != size ||
            single[0].truncated != (size > single[0].capacity) || single[0].peer_len != sizeof(sockaddr_in))
            return fail("single-slot UDP receive length, address or truncation");
    }
    if (platform::recv_udp_batch(rx_fd, single) != 0u) return fail("single-slot poll did not drain");
    single[0].capacity = rx_bufs[0].size();

    // 3. Verify UdpGsoSender live burst + deterministic EIO fallback with zero packet loss.
    std::vector<std::uint8_t> burst_payload(1200 * 5 + 333);
    for (std::size_t i = 0; i < burst_payload.size(); ++i) {
        burst_payload[i] = static_cast<std::uint8_t>((i * 31u + 7u) & 0xffu);
    }
    // Cross two full software batches and a short final segment.
    platform::UdpGsoSender software(false);
    auto software_payload = std::span(burst_payload).first(64 * 32 + 7);
    if (software.send_segments(tx_fd, reinterpret_cast<sockaddr const*>(&dst), sizeof(dst), software_payload, 32) != software_payload.size())
        return fail("multi-batch fallback byte count");
    std::size_t consumed = 0;
    while (consumed < software_payload.size()) {
        auto count = platform::recv_udp_batch(rx_fd, recv_slots);
        if (!count || !*count) return fail("incomplete software burst");
        for (auto const& slot : std::span(recv_slots).first(*count)) {
            auto n = std::min<std::size_t>(32, software_payload.size() - consumed);
            if (!n || slot.received != n || slot.truncated ||
                !std::ranges::equal(std::span(slot.data, n), software_payload.subspan(consumed, n)))
                return fail("software burst tail or ordering");
            consumed += n;
        }
    }
    platform::UdpGsoSender gso(true);
    auto gso_res = gso.send_segments(tx_fd, reinterpret_cast<sockaddr const*>(&dst), sizeof(dst),
        burst_payload, 1200);
    if (!gso_res || *gso_res != burst_payload.size()) return fail("UdpGsoSender live burst failed");

    std::vector<std::uint8_t> reassembled;
    for (int attempt = 0; attempt < 10 && reassembled.size() < burst_payload.size(); ++attempt) {
        std::array<std::array<std::uint8_t, 2048>, 8> seg_bufs{};
        std::array<platform::UdpRecvSlot, 8> seg_slots{};
        for (std::size_t i = 0; i < 8; ++i) { seg_slots[i].data = seg_bufs[i].data(); seg_slots[i].capacity = 2048; }
        auto r = platform::recv_udp_batch(rx_fd, seg_slots);
        if (!r) return fail("recv after GSO burst failed");
        for (std::size_t i = 0; i < *r; ++i) {
            reassembled.insert(reassembled.end(), seg_bufs[i].begin(), seg_bufs[i].begin() + seg_slots[i].received);
        }
    }
    if (reassembled != burst_payload) return fail("reassembled GSO burst payload mismatch");

    // Simulated EIO fallback test: must latch gso_enabled() == false and deliver all segments via sendmmsg.
    platform::UdpGsoSender gso_fb(true);
    auto always_eio = [](int, sockaddr const*, socklen_t, std::span<std::uint8_t const>, std::uint16_t) noexcept -> int {
        return EIO;
    };
    auto fb_res = gso_fb.send_segments(tx_fd, reinterpret_cast<sockaddr const*>(&dst), sizeof(dst),
        burst_payload, 1200, always_eio);
    if (!fb_res || *fb_res != burst_payload.size() || gso_fb.gso_enabled() || gso_fb.fallback_bursts() != 1) {
        return fail("UdpGsoSender EIO fallback did not disable GSO or lost bytes");
    }
    reassembled.clear();
    for (int attempt = 0; attempt < 10 && reassembled.size() < burst_payload.size(); ++attempt) {
        std::array<std::array<std::uint8_t, 2048>, 8> seg_bufs{};
        std::array<platform::UdpRecvSlot, 8> seg_slots{};
        for (std::size_t i = 0; i < 8; ++i) { seg_slots[i].data = seg_bufs[i].data(); seg_slots[i].capacity = 2048; }
        auto r = platform::recv_udp_batch(rx_fd, seg_slots);
        if (!r) return fail("recv after GSO fallback failed");
        for (std::size_t i = 0; i < *r; ++i) {
            reassembled.insert(reassembled.end(), seg_bufs[i].begin(), seg_bufs[i].begin() + seg_slots[i].received);
        }
    }
    if (reassembled != burst_payload) return fail("reassembled GSO fallback payload mismatch");

    ::close(rx_fd);
    ::close(tx_fd);

#endif
    // Visit each borrowed segment in wire order, including short tails.
    {
        auto check=[](std::size_t length, std::uint16_t step, std::size_t expected) {
            std::vector<std::uint8_t> data(length+1);
            std::size_t count=0, offset=0;
            auto ok=platform::split_udp_gro(std::span(data).first(length),step,[&](auto part) {
                if (part.data()!=data.data()+offset ||
                    part.size()!=std::min<std::size_t>(step ? step : length,length-offset)) return false;
                ++count;
                offset+=part.size();
                return true;
            });
            return ok && offset==length && count==expected;
        };
        if (!check(0,0,1) || !check(0,1200,1) || !check(300,0,1) || !check(300,1200,1) ||
            !check(6333,1200,6) || !check(12800,100,128)) return fail("GRO segment boundaries");
        std::array<std::uint8_t,512> payload{};
        int calls=0;
        if (platform::split_udp_gro(payload,100,[&](auto) { return ++calls!=3; }) || calls!=3)
            return fail("GRO cancellation must stop delivery immediately");
    }

#if defined(__linux__)
    // Verify live Linux UDP_GRO loopback (IPv4 + IPv6): empty poll, 0-byte, GSO->GRO split, MSG_TRUNC.
    {
        auto test_gro_family = [&](int family) -> int {
            int rfd = ::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            int tfd = ::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (rfd < 0 || tfd < 0) {
                if (rfd >= 0) ::close(rfd);
                if (tfd >= 0) ::close(tfd);
                return family == AF_INET6 ? 0 : fail("create gro sockets");
            }
            struct ClosePair { int a, b; ~ClosePair() { ::close(a); ::close(b); } } guard{rfd, tfd};
            sockaddr_storage bind_addr{};
            socklen_t addr_len = 0;
            if (family == AF_INET) {
                sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                std::memcpy(&bind_addr, &a, sizeof(a)); addr_len = sizeof(a);
            } else {
                sockaddr_in6 a{}; a.sin6_family = AF_INET6; a.sin6_addr = in6addr_loopback;
                std::memcpy(&bind_addr, &a, sizeof(a)); addr_len = sizeof(a);
            }
            if (::bind(rfd, reinterpret_cast<sockaddr*>(&bind_addr), addr_len) != 0) {
                return family == AF_INET6 ? 0 : fail("bind gro rx");
            }
            if (::getsockname(rfd, reinterpret_cast<sockaddr*>(&bind_addr), &addr_len) != 0) return fail("getsockname gro rx");
            (void)platform::enable_udp_gro(rfd);

            std::vector<std::uint8_t> slab(platform::kUdpGroBufferSize);
            auto empty_gro = platform::recv_udp_gro(rfd, slab);
            if (!empty_gro || empty_gro->has_packet) return fail("empty recv_udp_gro should return has_packet=false");

            if (::sendto(tfd, "", 0, 0, reinterpret_cast<sockaddr const*>(&bind_addr), addr_len) != 0) {
                return fail("sendto 0-byte gro datagram");
            }
            platform::UdpGroDatagram z{};
            for (int tries = 0; tries < 20 && !z.has_packet; ++tries) {
                auto r = platform::recv_udp_gro(rfd, slab);
                if (!r) return fail("recv_udp_gro 0-byte error");
                z = *r;
            }
            if (!z.has_packet || z.received != 0 || z.truncated) return fail("recv_udp_gro 0-byte mismatch");

            platform::UdpGsoSender gso_tx(true);
            auto tx_res = gso_tx.send_segments(tfd, reinterpret_cast<sockaddr const*>(&bind_addr), addr_len,
                burst_payload, 1200);
            if (!tx_res || *tx_res != burst_payload.size()) return fail("GRO GSO send_segments failed");

            std::vector<std::uint8_t> rx_all;
            for (int tries = 0; tries < 40 && rx_all.size() < burst_payload.size(); ++tries) {
                auto r = platform::recv_udp_gro(rfd, slab);
                if (!r) return fail("recv_udp_gro burst error");
                if (!r->has_packet) continue;
                if (r->truncated || r->peer.ss_family != family) return fail("recv_udp_gro unexpected truncation/family");
                if (!platform::split_udp_gro({r->data,r->received},r->segment_size,[&](auto part) {
                    rx_all.insert(rx_all.end(),part.begin(),part.end());
                    return true;
                })) return fail("GRO delivery failed");
            }
            if (rx_all != burst_payload) return fail("GRO loopback reassembled payload mismatch");

            std::array<std::uint8_t, 256> big{};
            big.fill(0x7e);
            if (::sendto(tfd, big.data(), big.size(), 0, reinterpret_cast<sockaddr const*>(&bind_addr), addr_len) != 256) {
                return fail("sendto MSG_TRUNC probe");
            }
            std::array<std::uint8_t, 64> tiny{};
            platform::UdpGroDatagram tr{};
            for (int tries = 0; tries < 20 && !tr.has_packet; ++tries) {
                auto r = platform::recv_udp_gro(rfd, tiny);
                if (!r) return fail("recv_udp_gro MSG_TRUNC error");
                tr = *r;
            }
            if (!tr.has_packet || !tr.truncated || tr.received != 256) return fail("recv_udp_gro MSG_TRUNC not flagged");
            return 0;
        };
        if (int rc = test_gro_family(AF_INET); rc != 0) return rc;
        if (int rc = test_gro_family(AF_INET6); rc != 0) return rc;
    }

#endif
    std::println("UDP segment boundaries and platform socket tests passed");
    return 0;
}
