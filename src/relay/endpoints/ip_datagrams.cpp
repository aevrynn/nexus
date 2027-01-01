module;
#include "../../../include/nexus/protocol_ip.h"
module relay;
import std;
import capy;
import corosio;
import proxy.v5;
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
        auto family_failed(std::error_code ec) noexcept -> bool {
            return ec==std::errc::address_family_not_supported || ec==std::errc::network_down ||
                ec==std::errc::bad_file_descriptor || ec==std::errc::not_a_socket;
        }

        auto batch_fd(auto& socket) noexcept -> int {
            if constexpr (requires { { socket.native_handle() } -> std::same_as<int>; })
                if (wire::supports_sync_udp_batch()) return socket.native_handle();
            return -1;
        }

        // Consume a ready prefix synchronously. The thread-local receive lease
        // is always released before the next socket wait or executor yield.
        auto drain_ready(int fd, nx_ip_udp_v2 const& udp, void* worker) -> std::expected<bool,std::error_code> {
            auto size = static_cast<std::size_t>(udp.receive_capacity);
            auto slab = wire::recv_batch_slab(platform::kUdpBatchMax * size);
            if (!slab) return true;
            std::array<platform::UdpRecvSlot, platform::kUdpBatchMax> slots;
            for (std::size_t i = 0; i < slots.size(); ++i) {
                slots[i].data = slab.data + i * size;
                slots[i].capacity = size;
            }
            auto received = platform::recv_udp_batch(fd, slots);
            if (!received) {
                if (transient(received.error())) return true;
                return std::unexpected(received.error());
            }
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
        auto drain_gro(int fd, nx_ip_udp_v2 const& udp, void* worker) -> std::expected<std::size_t, std::error_code> {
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

        auto send_ready(int fd, nx_ip_udp_v2 const& udp, void* worker, Batch items, std::size_t first)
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

    auto IpDatagrams::resolve(this IpDatagrams& self, Session& session, DnsSlot& dns, Clock::time_point deadline,
                              std::optional<std::size_t> bootstrap, nx_destination const& d)
        -> capy::task<std::optional<std::vector<io::endpoint>>> {
        if (self.stopped() || Clock::now() >= deadline) co_return std::nullopt;
        if (!d.family) {
            std::string host(reinterpret_cast<char const*>(d.host), d.length);
            if (host.contains('\0')) co_return std::nullopt;
            if (bootstrap)
                co_return co_await resolve_bootstrap_owned(session, self.context_, dns, *bootstrap, std::move(host), d.port, deadline);
            co_return co_await resolve_local_owned(session, self.context_, dns, std::move(host), d.port, deadline);
        }
        nx_socket_address ip{.ip = {.family = d.family}, .port = d.port};
        std::copy_n(d.host, d.length, ip.ip.bytes);
        auto peer = target(ip);
        if (!valid_bootstrap_endpoint(session, peer)) co_return std::nullopt;
        co_return std::vector{peer};
    }

    auto IpDatagrams::select(this IpDatagrams& self, Session& session, DnsSlot& dns, Clock::time_point deadline,
                             std::size_t index,std::span<io::endpoint const> candidates) -> capy::task<nx_socket_address> {
        VpnDial dial{session, dns, self.stop_, self.binding_, deadline};
        for (auto const& peer : candidates) {
            if (dial.expired()) break;
            auto& family=self.families_[peer.is_v6()];
            if (family.retiring) continue;
            auto& socket=family.socket;
            if (!socket) {
                io::udp_socket candidate(self.context_);
                auto ec = self.binding_.protect_path.empty() ? dial.prepare(candidate, peer)
                                                           : co_await dial.protect(candidate, peer);
                if (ec || dial.expired()) {
                    if (ec == std::errc::operation_canceled) break;
                    continue;
                }
                socket.emplace(std::move(candidate));
            }
            auto chosen = address(peer);
            auto& paths=self.peer_paths_[index];
            paths.clear();
            paths.push_back(physical(chosen));
            for (auto const& other : candidates)
                if (other != peer) paths.push_back(physical(address(other)));
            co_return chosen;
        }
        co_return nx_socket_address{};
    }

    auto IpDatagrams::connect(this IpDatagrams& self, Session& session, DnsSlot& dns, Clock::time_point deadline,
                              std::optional<std::size_t> bootstrap, std::span<nx_destination const> destinations)
        -> capy::task<bool> {
        if (self.stopped() || destinations.empty() || (self.via_ && destinations.size() != 1)) co_return false;
        self.resolved_.resize(destinations.size());
        self.physical_.reserve(destinations.size());
        if (self.direct()) self.peer_paths_.resize(destinations.size());
        for (std::size_t i = 0; i < destinations.size(); ++i) {
            auto const& destination = destinations[i];
            // Slow DNS for a peer must not delay publication of numeric
            // peers. The retained retry job resolves the names independently.
            if (destinations.size() > 1 && !destination.family) {
                self.pending_.push_back(i);
                continue;
            }
            auto candidates = co_await self.resolve(session, dns, deadline, bootstrap, destination);
            if (self.stopped()) co_return false;
            if (self.via_) {
                if (!candidates || candidates->empty()) co_return false;
                auto& detour = *(self.detour_ = std::make_unique<IpDatagramDetour>(session, self.context_, candidates->front()));
                if (!co_await detour.connect(*self.via_, self.context_, deadline) || self.stopped() || Clock::now() >= deadline)
                    co_return false;
                self.resolved_[i] = address(detour.peer);
                if (!detour.paths.empty()) self.physical_ = std::move(detour.paths);
                else if (detour.physical.port) self.physical_.push_back(detour.physical);
            } else {
                if (candidates) self.resolved_[i] = co_await self.select(session, dns, deadline, i, *candidates);
                if (!self.resolved_[i].ip.family) self.pending_.push_back(i);
            }
        }
        co_return !self.stopped();
    }

    auto IpDatagrams::retry(this IpDatagrams& self, Session& session, DnsSlot& dns, Clock::time_point deadline,
                            std::optional<std::size_t> bootstrap, std::span<nx_destination const> destinations)
        -> capy::task<bool> {
        for (auto remaining = self.pending_.size(); remaining; --remaining) {
            if (self.stopped()) co_return false;
            auto index = self.pending_.front();
            auto attempt = std::min(deadline, Clock::now() + std::chrono::seconds(2));
            auto candidates = co_await self.resolve(session, dns, attempt, bootstrap, destinations[index]);
            if (candidates) self.resolved_[index] = co_await self.select(session, dns, attempt, index, *candidates);
            if (self.stopped()) co_return false;
            self.pending_.pop_front();
            if (self.resolved_[index].ip.family) co_return true;
            self.pending_.push_back(index);
            if (self.lost_) co_return false;
        }
        co_return false;
    }

    auto IpDatagrams::retire(this IpDatagrams& self,bool ipv6) -> void {
        auto& family=self.families_[ipv6];
        family.retiring=true;
        family.active=false;
        family.ready.clear();
        family.socket->close();
        for (std::size_t i=0;i<self.resolved_.size();++i) {
            if (self.resolved_[i].ip.family!=(ipv6 ? 6 : 4)) continue;
            self.resolved_[i]={};
            self.peer_paths_[i].clear();
            self.pending_.push_back(i);
        }
        self.lost_=true;
        self.release_retired(family);
        self.retry_ready_.set();
    }

    auto IpDatagrams::release_retired(this IpDatagrams& self,Family& family) noexcept -> void {
        if (!family.retiring || family.reading || family.writing) return;
        family.socket.reset();
        family.retiring=false;
        self.retry_ready_.set();
    }

    auto IpDatagrams::await_retry(this IpDatagrams& self,Clock::time_point until) -> capy::task<bool> {
        self.retry_ready_.clear();
        if (self.stopped() || self.lost_ || until<=Clock::now()) co_return !self.stopped();
        if (until==Clock::time_point::max()) {
            auto [error]=co_await self.retry_ready_.wait();
            co_return !error && !self.stopped();
        }
        auto [error]=co_await io::timeout(self.retry_ready_.wait(),until);
        co_return (!error || capy::is_timeout(error)) && !self.stopped();
    }

    auto IpDatagrams::read_socket(this IpDatagrams& self,io::udp_socket& socket,nx_ip_udp_v2 const& udp,void* worker)
        -> capy::task<bool> {
        auto fd=batch_fd(socket);
        bool gro = fd >= 0 && wire::supports_udp_gro() && wire::recv_batch_slab(platform::kUdpGroBufferSize) &&
            platform::enable_udp_gro(fd);
        auto buffer = gro ? nullptr : std::make_unique_for_overwrite<std::uint8_t[]>(udp.receive_capacity);
        while (!self.stopped()) {
            if (gro) {
                auto [ec] = co_await socket.wait(io::wait_type::read);
                if (self.stopped() || batch_fd(socket) != fd) break;
                if (ec) { if (transient(ec)) continue; break; }
                auto received = drain_gro(fd, udp, worker);
                if (!received) co_return received.error()!=std::errc::protocol_error &&
                    received.error()!=std::errc::not_enough_memory;
                if (*received) self.wake_.set();
                continue;
            }
            io::endpoint source;
            auto [ec, size] = co_await socket.recv_from(capy::mutable_buffer(buffer.get(), udp.receive_capacity), source);
            if (self.stopped()) break;
            if (ec) { if (transient(ec)) continue; break; }
            if (size > udp.receive_capacity) continue;
            nx_ip_datagram first{address(source), buffer.get(), size};
            if (udp.receive(worker,&first,1,now_ns())) co_return false;
            if (fd>=0) {
                auto drained=drain_ready(fd,udp,worker);
                if (!drained) break;
                if (!*drained) co_return false;
            }
            self.wake_.set();
        }
        co_return true;
    }

    auto IpDatagrams::read_direct(this IpDatagrams& self, bool ipv6, nx_ip_udp_v2 const& udp, void* worker)
        -> capy::task<capy::results<>> {
        auto& family=self.families_[ipv6];
        try {
            while (!self.stopped()) {
                auto [error]=co_await family.ready.wait();
                if (error || self.stopped()) break;
                family.reading=true;
                auto socket_ok=co_await self.read_socket(*family.socket,udp,worker);
                family.reading=false;
                if (!socket_ok) break;
                if (!self.stopped() && family.active) self.retire(ipv6);
                self.release_retired(family);
            }
        } catch (...) {}
        self.close();
        co_return capy::results<>{};
    }

    auto IpDatagrams::read_detour(this IpDatagrams& self, nx_ip_udp_v2 const& udp, void* worker)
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
        } else {
            (void)co_await capy::when_all(self.read_direct(false, udp, worker), self.read_direct(true, udp, worker));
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
            auto& family=self.families_[item.peer.ip.family==6];
            if (!family.active) {
                if (!finish(1, NX_TASK_FAILED)) break;
                continue;
            }
            if (int fd = batch_fd(*family.socket); fd >= 0) {
                auto sent = send_ready(fd, udp, worker, items.subspan(first), first);
                if (sent && *sent) {
                    if (!finish(*sent, NX_TASK_OK)) break;
                    continue;
                }
            }
            // Only a zero-length completed prefix reaches this fallback.
            family.writing=true;
            auto [ec, sent] = co_await family.socket->send_to(capy::const_buffer(item.data, item.length), target(item.peer));
            family.writing=false;
            if (!finish(1, !ec && sent == item.length ? NX_TASK_OK : NX_TASK_FAILED)) break;
            if (!self.stopped() && family.active && family_failed(ec))
                self.retire(item.peer.ip.family==6);
            self.release_retired(family);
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
        for (auto& family:self.families_) {
            if (family.socket) family.socket->close();
            family.ready.set();
        }
        self.retry_ready_.set();
        self.wake_.set();
    }
}
