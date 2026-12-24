export module relay.wireguard_udp;
import std;
import capy;
import corosio;
import net.datagram_driver;
import net.udp_socket;
import platform.udp_batch;
import wireguard.crypto;
import wireguard.multi_peer_outbound;

export namespace relay::wg_detail {
    namespace io = ::corosio;

    inline auto to_io_endpoint(net::UdpEndpoint const& ep) noexcept -> io::endpoint {
        if (ep.family == 6) return io::endpoint(io::ipv6_address(ep.address), ep.port);
        io::ipv4_address::bytes_type b{};
        std::copy_n(ep.address.begin(), 4, b.begin());
        return io::endpoint(io::ipv4_address(b), ep.port);
    }

    inline auto to_udp_endpoint(io::endpoint const& ep) noexcept -> net::UdpEndpoint {
        net::UdpEndpoint out{};
        out.port = ep.port();
        if (ep.is_v6()) {
            out.family = 6;
            out.address = ep.address().to_v6().to_bytes();
        } else {
            out.family = 4;
            auto b = ep.address().to_v4().to_bytes();
            std::ranges::copy(b, out.address.begin());
        }
        return out;
    }

    inline constexpr std::size_t receive_capacity = 4096;

    inline auto batch_fd(auto& socket) noexcept -> int {
        if constexpr (requires { { socket.native_handle() } -> std::same_as<int>; })
            if (net::datagram_detail::supports_sync_udp_batch()) return socket.native_handle();
        return -1;
    }

    // Only consume already queued packets. Never hold a thread-local lease across suspension.
    inline auto drain_ready(io::udp_socket& socket, wireguard::MultiPeerOutbound& peers) -> void {
        auto fd = batch_fd(socket);
        if (fd < 0) return;
        auto slab = net::datagram_detail::recv_batch_slab(platform::kUdpBatchMax * receive_capacity);
        if (!slab) return;
        std::array<platform::UdpRecvSlot, platform::kUdpBatchMax> slots;
        for (std::size_t i = 0; i < slots.size(); ++i) {
            slots[i].data = slab.data + i * receive_capacity;
            slots[i].capacity = receive_capacity;
        }
        auto received = platform::recv_udp_batch(fd, slots).value_or(0);
        if (!received) return;
        auto now = wireguard::Clock::now();
        for (auto const& slot : std::span(slots).first(received)) {
            if (slot.truncated || !slot.received || slot.received > slot.capacity) continue;
            auto src = net::datagram_detail::decode_udp_peer(&slot.peer, slot.peer_len);
            if (src) (void)peers.receive_udp({slot.data, slot.received}, to_udp_endpoint(*src), now);
        }
    }

    inline auto send_ready(int fd, wireguard::MultiPeerOutbound const& peers,
                           std::span<wireguard::OutboundDatagram const> batch) -> std::size_t {
        auto const& first = batch.front();
        if (batch.size() == 1 || batch[1].destination.family != first.destination.family)
            return net::datagram_detail::send_udp_single_sync(fd, to_io_endpoint(first.destination),
                                                              first.bytes).value_or(0);

        std::array<net::datagram_detail::SockAddrStorage, platform::kUdpBatchMax> addresses;
        std::array<platform::UdpSendSlot, platform::kUdpBatchMax> slots;
        std::size_t count = 0;
        for (auto const& dg : batch) {
            if (count == slots.size() || dg.destination.family != first.destination.family ||
                !peers.output_valid(dg)) break;
            auto& addr = addresses[count];
            auto len = net::datagram_detail::endpoint_to_sockaddr(to_io_endpoint(dg.destination), addr);
            if (!len) break;
            auto& slot = slots[count++];
            slot = {reinterpret_cast<decltype(slot.peer)>(&addr), len, dg.bytes.data(), dg.bytes.size()};
        }
        return platform::send_udp_batch(fd, std::span(slots).first(count)).value_or(0);
    }

    // The kernel commits a prefix. Only an unsent packet may use the async fallback.
    inline auto flush_ready(auto& host, std::span<wireguard::OutboundDatagram const>& batch) -> void {
        auto& peers = *host.multi;
        while (!batch.empty()) {
            auto const& dg = batch.front();
            if (!peers.output_valid(dg)) {
                batch = batch.subspan(1);
                continue;
            }
            auto& socket = dg.destination.family == 6 ? host.multi_udp_v6 : host.multi_udp_v4;
            if (!socket || !socket->is_open()) {
                (void)peers.complete_send(dg, false, wireguard::Clock::now());
                batch = batch.subspan(1);
                continue;
            }
            auto fd = batch_fd(*socket);
            if (fd < 0) return;
            auto sent = send_ready(fd, peers, batch);
            if (!sent) return;
            auto now = wireguard::Clock::now();
            for (auto const& item : batch.first(sent)) (void)peers.complete_send(item, true, now);
            batch = batch.subspan(sent);
        }
    }

    inline auto send_one(auto& host, wireguard::OutboundDatagram const& dg) -> capy::task<> {
        auto& socket = dg.destination.family == 6 ? host.multi_udp_v6 : host.multi_udp_v4;
        auto [ec, n] = co_await socket->send_to(capy::const_buffer(dg.bytes.data(), dg.bytes.size()),
                                               to_io_endpoint(dg.destination));
        if (!host.stopped && !host.stop_src.stop_requested())
            (void)host.multi->complete_send(dg, !ec && n == dg.bytes.size(), wireguard::Clock::now());
    }

    inline auto is_transient_udp_error(std::error_code ec) noexcept -> bool {
        return net::is_message_size_error(ec) || ec == std::errc::resource_unavailable_try_again || ec == std::errc::interrupted ||
               ec == std::errc::connection_reset || ec == std::errc::connection_refused ||
               ec == std::errc::network_unreachable ||
               ec == std::errc::host_unreachable || ec == std::errc::no_buffer_space;
    }

    // After enabling GRO, every read must consume the segment-size control message.
    // Finish a whole super-datagram even if it crosses the per-turn packet budget.
    inline auto drain_gro(int fd, wireguard::MultiPeerOutbound& peers) -> std::expected<std::size_t, std::error_code> {
        auto slab = net::datagram_detail::recv_batch_slab(platform::kUdpGroBufferSize);
        if (!slab) return std::unexpected(std::make_error_code(std::errc::not_enough_memory));
        std::size_t packets = 0;
        for (std::size_t i = 0; i < platform::kUdpBatchMax && packets < 512; ++i) {
            auto rx = platform::recv_udp_gro(fd, {slab.data, platform::kUdpGroBufferSize});
            if (!rx) {
                if (is_transient_udp_error(rx.error())) continue;
                return std::unexpected(rx.error());
            }
            if (!rx->has_packet) break;
            if (rx->truncated || !rx->received) continue;
            auto src = net::datagram_detail::decode_udp_peer(&rx->peer, rx->peer_len);
            if (!src) continue;
            auto peer = to_udp_endpoint(*src);
            auto now = wireguard::Clock::now();
            (void)platform::split_udp_gro({rx->data, rx->received}, rx->segment_size, [&](auto packet) {
                if (!packet.empty() && packet.size() <= receive_capacity) {
                    (void)peers.receive_udp(packet, peer, now);
                    ++packets;
                }
                return true;
            });
        }
        return packets;
    }

    inline auto gro_rx_loop(auto* h, auto* sock, int fd) -> capy::task<capy::results<>> {
        while (!h->stopped && !h->stop_src.stop_requested() && h->multi) {
            auto [ec] = co_await sock->wait(io::wait_type::read);
            if (h->stopped || h->stop_src.stop_requested() || !h->multi || sock->native_handle() != fd) break;
            if (ec) { if (is_transient_udp_error(ec)) continue; break; }
            auto received = drain_gro(fd, *h->multi);
            if (!received) break;
            if (*received) h->wake_event.set();
        }
        h->stop();
        co_return capy::results<>{};
    }

    inline auto packet_rx_loop(auto* h, io::udp_socket* sock) -> capy::task<capy::results<>> {
        if (!sock) co_return capy::results<>{};
        std::array<std::uint8_t, wg_detail::receive_capacity> buf;
        while (!h->stopped && !h->stop_src.stop_requested() && h->multi) {
            io::endpoint src{};
            auto [ec, n] = co_await sock->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src);
            if (h->stopped || h->stop_src.stop_requested() || !h->multi) break;
            if (ec) { if (is_transient_udp_error(ec)) continue; break; }
            if (n && n <= buf.size()) (void)h->multi->receive_udp(std::span(buf).first(n), to_udp_endpoint(src), wireguard::Clock::now());
            wg_detail::drain_ready(*sock, *h->multi);
            h->wake_event.set();
        }
        h->stop(); co_return capy::results<>{};
    }

    inline auto multi_rx_loop(auto* h, auto* sock) -> capy::task<capy::results<>> {
        if constexpr (requires { { sock->native_handle() } -> std::same_as<int>; sock->wait(io::wait_type::read); }) {
            if (sock && net::datagram_detail::supports_udp_gro()) {
                auto fd = sock->native_handle();
                if (fd >= 0 && net::datagram_detail::recv_batch_slab(platform::kUdpGroBufferSize) &&
                    platform::enable_udp_gro(fd)) return gro_rx_loop(h, sock, fd);
            }
        }
        return packet_rx_loop(h, sock);
    }
}
