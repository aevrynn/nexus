module;
#include "../../../include/nexus/protocol_ip.h"
module relay;
import std;
import capy;
import corosio;
import proxy.v4;
import net.datagram_driver;
import net.packet_stream_socket;
import net.udp_socket;
import platform.udp_batch;
import :types;
import :tunnel_facade;
import :session_interface;
import :route_interface;
import :internal_decls;
import :vpn_protection;
import :ip_datagram_detour;
import :ip_datagrams;

namespace relay::endpoints {
    namespace {
        namespace wire = net::datagram_detail;
        using Batch = std::span<nx_ip_datagram const>;

        auto now_ns() noexcept -> std::uint64_t {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                Clock::now().time_since_epoch()).count());
        }

        auto address(io::endpoint const& ep) noexcept -> nx_socket_address {
            nx_socket_address result{};
            result.port = ep.port();
            if (ep.is_v6()) {
                result.ip.family = 6;
                auto ip = ep.address().to_v6();
                std::ranges::copy(ip.to_bytes(), result.ip.bytes);
                result.scope_id = static_cast<std::uint32_t>(ip.scope_id());
            } else {
                result.ip.family = 4;
                std::ranges::copy(ep.address().to_v4().to_bytes(), result.ip.bytes);
            }
            return result;
        }

        auto physical(nx_socket_address const& ep) noexcept -> net::UdpEndpoint {
            net::UdpEndpoint result{.family = ep.ip.family, .port = ep.port};
            std::ranges::copy(ep.ip.bytes, result.address.begin());
            return result;
        }

        auto target(nx_socket_address const& ep) noexcept -> io::endpoint {
            if (ep.ip.family == 4) {
                io::ipv4_address::bytes_type ip;
                std::copy_n(ep.ip.bytes, ip.size(), ip.begin());
                return {io::ipv4_address(ip), ep.port};
            }
            io::ipv6_address::bytes_type ip;
            std::ranges::copy(ep.ip.bytes, ip.begin());
            return {io::ipv6_address(ip, ep.scope_id), ep.port};
        }

        auto transient(std::error_code ec) noexcept -> bool {
            return net::is_message_size_error(ec) || ec == std::errc::resource_unavailable_try_again ||
                ec == std::errc::interrupted || ec == std::errc::connection_reset ||
                ec == std::errc::connection_refused || ec == std::errc::network_unreachable ||
                ec == std::errc::host_unreachable || ec == std::errc::no_buffer_space;
        }

        auto batch_fd(auto& socket) noexcept -> int {
            if constexpr (requires { { socket.native_handle() } -> std::same_as<int>; })
                if (wire::supports_sync_udp_batch()) return socket.native_handle();
            return -1;
        }

        // Consume a ready prefix synchronously. The thread-local receive lease
        // is always released before the next socket wait or executor yield.
        auto drain_ready(int fd, nx_ip_udp_v1 const& udp, void* worker) -> bool {
            auto size = static_cast<std::size_t>(udp.receive_capacity);
            auto slab = wire::recv_batch_slab(platform::kUdpBatchMax * size);
            if (!slab) return true;
            std::array<platform::UdpRecvSlot, platform::kUdpBatchMax> slots;
            for (std::size_t i = 0; i < slots.size(); ++i) {
                slots[i].data = slab.data + i * size;
                slots[i].capacity = size;
            }
            auto received = platform::recv_udp_batch(fd, slots);
            if (!received) return transient(received.error());
            std::array<nx_ip_datagram, platform::kUdpBatchMax> batch;
            std::size_t count = 0;
            for (auto const& slot : std::span(slots).first(*received)) {
                if (slot.truncated || slot.received > size) continue;
                auto src = wire::decode_udp_peer(&slot.peer, slot.peer_len);
                if (src) batch[count++] = {address(*src), slot.data, slot.received};
            }
            return !count || udp.receive(worker, batch.data(), count, now_ns()) == 0;
        }

        // Once GRO is enabled, every read must consume the control message.
        // Finish all segments of this datagram before relinquishing the slab.
        auto drain_gro(int fd, nx_ip_udp_v1 const& udp, void* worker) -> std::expected<std::size_t, std::error_code> {
            auto slab = wire::recv_batch_slab(platform::kUdpGroBufferSize);
            if (!slab) return std::unexpected(std::make_error_code(std::errc::not_enough_memory));
            std::array<nx_ip_datagram, platform::kUdpBatchMax> batch;
            std::size_t total = 0;
            for (std::size_t i = 0; i < platform::kUdpBatchMax && total < 512; ++i) {
                auto rx = platform::recv_udp_gro(fd, {slab.data, platform::kUdpGroBufferSize});
                if (!rx) {
                    if (transient(rx.error())) continue;
                    return std::unexpected(rx.error());
                }
                if (!rx->has_packet) break;
                if (rx->truncated) continue;
                auto src = wire::decode_udp_peer(&rx->peer, rx->peer_len);
                if (!src) continue;
                auto peer = address(*src);
                std::size_t count = 0;
                auto flush = [&] {
                    if (!count) return true;
                    auto n = std::exchange(count, 0);
                    total += n;
                    return udp.receive(worker, batch.data(), n, now_ns()) == 0;
                };
                auto deliver = [&](std::span<std::uint8_t> packet) {
                    if (packet.size() <= udp.receive_capacity)
                        batch[count++] = {peer, packet.data(), packet.size()};
                    return count < batch.size() || flush();
                };
                if (!platform::split_udp_gro({rx->data, rx->received}, rx->segment_size, deliver) || !flush())
                    return std::unexpected(std::make_error_code(std::errc::protocol_error));
            }
            return total;
        }

        auto valid_packet(nx_ip_datagram const& item) noexcept -> bool {
            auto family = item.peer.ip.family;
            return (item.data || !item.length) && item.peer.port &&
                ((family == 4 && !item.peer.scope_id && item.length <= 65507) ||
                 (family == 6 && item.length <= 65527));
        }

        auto send_ready(int fd, nx_ip_udp_v1 const& udp, void* worker, Batch items, std::size_t first)
            -> std::expected<std::size_t, std::error_code> {
            auto const& head = items.front();
            if (items.size() == 1 || items[1].peer.ip.family != head.peer.ip.family)
                return wire::send_udp_single_sync(fd, target(head.peer), {head.data, head.length});
            std::array<wire::SockAddrStorage, platform::kUdpBatchMax> peers;
            std::array<platform::UdpSendSlot, platform::kUdpBatchMax> slots;
            std::size_t count = 0;
            for (auto const& item : items) {
                if (count == slots.size() || item.peer.ip.family != head.peer.ip.family ||
                    (count && (!valid_packet(item) || !udp.valid(worker, first + count)))) break;
                auto& addr = peers[count];
                auto length = wire::endpoint_to_sockaddr(target(item.peer), addr);
                if (!length) break;
                auto& slot = slots[count++];
                slot = {reinterpret_cast<decltype(slot.peer)>(&addr), length, item.data, item.length};
            }
            if (!count) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            return platform::send_udp_batch(fd, std::span(slots).first(count));
        }
    }

    auto IpDatagrams::connect(this IpDatagrams& self, Session& session, DnsSlot& dns, Clock::time_point deadline,
                              std::optional<std::size_t> bootstrap, std::span<nx_destination const> destinations)
        -> capy::task<bool> {
        if (self.stopped() || destinations.empty() || (self.via_ && destinations.size() != 1)) co_return false;
        VpnDial dial{session, dns, self.stop_, self.binding_, deadline};
        self.resolved_.reserve(destinations.size());
        self.physical_.reserve(destinations.size());
        for (auto const& d : destinations) {
            if (dial.expired() || !d.port || !d.length || d.network != NX_UDP) co_return false;
            std::optional<std::vector<io::endpoint>> candidates;
            if (!d.family) {
                std::string host(reinterpret_cast<char const*>(d.host), d.length);
                if (host.contains('\0')) co_return false;
                candidates = bootstrap
                    ? co_await resolve_bootstrap_owned(session, self.context_, dns, *bootstrap, std::move(host), d.port, deadline)
                    : co_await resolve_local_owned(session, self.context_, dns, std::move(host), d.port, deadline);
                if (self.stopped() || dial.expired() || !candidates || candidates->empty()) co_return false;
            } else {
                if ((d.family != 4 || d.length != 4) && (d.family != 6 || d.length != 16)) co_return false;
                nx_socket_address ip{.ip = {.family = d.family}, .port = d.port};
                std::copy_n(d.host, d.length, ip.ip.bytes);
                auto peer = target(ip);
                if (!valid_bootstrap_endpoint(session, peer)) co_return false;
                candidates.emplace(1, peer);
            }
            if (self.via_) {
                auto& detour = *(self.detour_ = std::make_unique<IpDatagramDetour>(session, self.context_, candidates->front()));
                if (!co_await detour.connect(*self.via_, self.context_, deadline) || self.stopped() || dial.expired())
                    co_return false;
                self.resolved_.push_back(address(detour.peer));
                if (!detour.paths.empty()) self.physical_ = std::move(detour.paths);
                else if (detour.physical.port) self.physical_.push_back(detour.physical);
                continue;
            }
            bool selected = false;
            for (auto const& peer : *candidates) {
                auto& socket = peer.is_v6() ? self.v6_ : self.v4_;
                if (!socket) {
                    socket.emplace(self.context_);
                    auto ec = self.binding_.protect_path.empty() ? dial.prepare(*socket, peer)
                                                               : co_await dial.protect(*socket, peer);
                    if (self.stopped() || dial.expired() || ec == std::errc::operation_canceled) co_return false;
                    if (ec) { socket.reset(); continue; }
                }
                self.resolved_.push_back(address(peer));
                self.physical_.push_back(physical(self.resolved_.back()));
                for (auto const& other : *candidates)
                    if (other != peer) self.physical_.push_back(physical(address(other)));
                selected = true;
                break;
            }
            if (!selected) co_return false;
        }
        co_return true;
    }

    auto IpDatagrams::read_direct(this IpDatagrams& self, io::udp_socket& socket, nx_ip_udp_v1 const& udp, void* worker)
        -> capy::task<capy::results<>> {
        auto fd = batch_fd(socket);
        bool gro = fd >= 0 && wire::supports_udp_gro() && wire::recv_batch_slab(platform::kUdpGroBufferSize) &&
            platform::enable_udp_gro(fd);
        auto buffer = gro ? nullptr : std::make_unique_for_overwrite<std::uint8_t[]>(udp.receive_capacity);
        while (!self.stopped()) {
            if (gro) {
                auto [ec] = co_await socket.wait(io::wait_type::read);
                if (self.stopped() || batch_fd(socket) != fd) break;
                if (ec) { if (transient(ec)) continue; break; }
                auto received = drain_gro(fd, udp, worker);
                if (!received) break;
                if (*received) self.wake_.set();
                continue;
            }
            io::endpoint source;
            auto [ec, size] = co_await socket.recv_from(capy::mutable_buffer(buffer.get(), udp.receive_capacity), source);
            if (self.stopped()) break;
            if (ec) { if (transient(ec)) continue; break; }
            if (size > udp.receive_capacity) continue;
            nx_ip_datagram first{address(source), buffer.get(), size};
            if (udp.receive(worker, &first, 1, now_ns()) || (fd >= 0 && !drain_ready(fd, udp, worker))) break;
            self.wake_.set();
        }
        self.close();
        co_return capy::results<>{};
    }

    auto IpDatagrams::read_detour(this IpDatagrams& self, nx_ip_udp_v1 const& udp, void* worker)
        -> capy::task<capy::results<>> {
        auto buffer = std::make_unique_for_overwrite<std::uint8_t[]>(udp.receive_capacity);
        auto& detour = *self.detour_;
        while (!self.stopped()) {
            io::endpoint source;
            auto [ec, size] = co_await detour.socket.recv_from(capy::mutable_buffer(buffer.get(), udp.receive_capacity), source);
            if (self.stopped()) break;
            if (ec) { if (net::is_message_size_error(ec)) continue; break; }
            if (size > udp.receive_capacity) continue;
            nx_ip_datagram packet{address(source.port() ? source : detour.peer), buffer.get(), size};
            if (udp.receive(worker, &packet, 1, now_ns())) break;
            self.wake_.set();
        }
        self.close();
        co_return capy::results<>{};
    }

    auto IpDatagrams::run_rx(this IpDatagrams& self, nx_ip_port_v1 const& port, void* worker)
        -> capy::task<capy::results<>> {
        auto const& udp = *port.udp;
        if (self.detour_) {
            (void)co_await self.read_detour(udp, worker);
        } else if (self.v4_ && self.v6_) {
            (void)co_await capy::when_all(self.read_direct(*self.v4_, udp, worker), self.read_direct(*self.v6_, udp, worker));
        } else if (self.v4_ || self.v6_) {
            (void)co_await self.read_direct(self.v4_ ? *self.v4_ : *self.v6_, udp, worker);
        }
        co_return capy::results<>{};
    }

    auto IpDatagrams::flush_tx(this IpDatagrams& self, nx_ip_port_v1 const& port, void* worker) -> capy::task<bool> {
        auto const& udp = *port.udp;
        nx_ip_datagram const* output{};
        auto count = udp.output(worker, &output);
        if (!count) {
            self.burst_ = 0;
            co_return !self.stopped();
        }
        if (!output || count > std::numeric_limits<std::size_t>::max() / sizeof(*output)) co_return false;
        Batch items(output, count);
        std::size_t first = 0;
        bool accepted = true;
        auto finish = [&](std::size_t amount, int status) {
            auto begin = first;
            first += amount;
            accepted = udp.complete(worker, begin, amount, status, now_ns()) == 0;
            return accepted;
        };
        while (first < count && !self.stopped()) {
            auto const& item = items[first];
            if (!udp.valid(worker, first)) {
                if (!finish(1, NX_TASK_STALE)) break;
                continue;
            }
            if (!valid_packet(item)) break;
            if (self.detour_) {
                auto [ec, sent] = co_await self.detour_->socket.send_to(
                    capy::const_buffer(item.data, item.length), target(item.peer));
                bool ok = !ec && sent == item.length;
                if (!finish(1, ok ? NX_TASK_OK : NX_TASK_FAILED) || !ok) {
                    self.close();
                    break;
                }
                continue;
            }
            auto& socket = item.peer.ip.family == 6 ? self.v6_ : self.v4_;
            if (!socket || !socket->is_open()) {
                if (!finish(1, NX_TASK_FAILED)) break;
                continue;
            }
            if (int fd = batch_fd(*socket); fd >= 0) {
                auto sent = send_ready(fd, udp, worker, items.subspan(first), first);
                if (sent && *sent) {
                    if (!finish(*sent, NX_TASK_OK)) break;
                    continue;
                }
            }
            // Only a zero-length completed prefix reaches this fallback.
            auto [ec, sent] = co_await socket->send_to(capy::const_buffer(item.data, item.length), target(item.peer));
            if (!finish(1, !ec && sent == item.length ? NX_TASK_OK : NX_TASK_FAILED)) break;
        }
        if (first < count) {
            (void)finish(count - first, NX_TASK_CANCELLED);
            co_return false;
        }
        if (!accepted || self.stopped()) co_return false;
        self.wake_.set();
        self.burst_ += count;
        if (self.burst_ >= 128) {
            self.burst_ = 0;
            co_await capy::yield_to_executor();
        }
        co_return !self.stopped();
    }

    auto IpDatagrams::close(this IpDatagrams& self) noexcept -> void {
        if (std::exchange(self.closed_, true)) return;
        if (self.detour_) self.detour_->close();
        if (self.v4_) self.v4_->close();
        if (self.v6_) self.v6_->close();
        self.wake_.set();
    }
}
