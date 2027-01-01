// Direct, executor-owned UDP for the public protocol runtime.
export module relay.plugin_udp;
import std;
import capy;
import corosio;
import platform.udp_batch;
import platform.socket_options;
import net.datagram_driver;
import net.udp_connect;
import relay.plugin;
import relay.session_quota;

export namespace relay::plugin::udp {
    namespace wire = net::datagram_detail;
    using Deadline = std::chrono::steady_clock::time_point;
    static_assert(udp_batch_max <= platform::kUdpBatchMax);

    struct Channel {
        SessionQuota::Lease quota;
        corosio::udp_socket socket;
        platform::UdpGsoSender gso;
        std::optional<corosio::endpoint> peer;
        std::uint64_t reader = 0, writer = 0;
        std::vector<UdpPacket> read_cache, write_cache;
        std::uint8_t family;
        bool gro = false;

        Channel(corosio::io_context& io, SessionQuota::Lease lease, std::uint8_t family)
            : quota(std::move(lease)), socket(io), family(family) {}

        auto wildcard() const noexcept -> corosio::endpoint {
            return family == 4 ? corosio::endpoint(corosio::ipv4_address{}, 0)
                               : corosio::endpoint(corosio::ipv6_address{}, 0);
        }
        auto select(platform::SocketBinding& binding, SocketAddress const& addr) const -> bool {
            if (addr.scope_id || binding.uses_prefix() ||
                (binding.udp_bind_port.value_or(0) && binding.udp_bind_port != addr.port)) return false;
            auto bind = [&](auto& option) {
                typename std::decay_t<decltype(option)>::value_type bytes;
                std::copy_n(addr.ip.bytes, bytes.size(), bytes.begin());
                if (option && *option != bytes) return false;
                option = bytes;
                return true;
            };
            binding.udp_bind_port = addr.port;
            return family == 4 ? bind(binding.inet4_bind_address) : bind(binding.inet6_bind_address);
        }
        auto enable_gro(bool coalesce) -> void {
            gro = coalesce && wire::supports_udp_gro() && platform::enable_udp_gro(fd());
        }
        auto open_bound(platform::SocketBinding const& binding, bool coalesce, SocketAddress const* addr) -> bool {
            if (!binding.protect_path.empty()) return false;
            if (addr) {
                auto local = binding;
                if (!select(local, *addr) || net::prepare_udp_socket(socket, wildcard(), &local)) return false;
            } else if (net::prepare_udp_socket(socket, wildcard(), &binding)) return false;
            enable_gro(coalesce);
            return true;
        }

        auto fd() const noexcept -> int {
            if constexpr (std::same_as<decltype(socket.native_handle()), int>)
                return static_cast<int>(socket.native_handle());
            return -1;
        }

        auto cache(bool sending) noexcept -> std::vector<UdpPacket>& { return sending ? write_cache : read_cache; }
        auto pending(bool sending) noexcept -> std::uint64_t& { return sending ? writer : reader; }
    };

    struct Opening {
        std::shared_ptr<Channel> channel;
        std::optional<SocketAddress> local;
        UdpOpenDone done = nullptr;
        bool coalesce = false;

        auto run(platform::SocketBinding const& binding, Deadline deadline) -> capy::task<int> {
            if (std::chrono::steady_clock::now() >= deadline) co_return task_timeout;
            if (binding.protect_path.empty()) {
                if (!channel->open_bound(binding, coalesce, local ? &*local : nullptr)) co_return task_failed;
            } else {
                auto options = binding;
                if (local && !channel->select(options, *local)) co_return task_failed;
                auto target = channel->peer.value_or(channel->wildcard());
                if (auto ec = co_await net::prepare_protected_udp(channel->socket, target, std::move(options), deadline))
                    co_return capy::is_timeout(ec) || ec == std::errc::timed_out ? task_timeout : task_failed;
                channel->enable_gro(coalesce);
            }
            if (channel->peer) {
                if (std::chrono::steady_clock::now() >= deadline) co_return task_timeout;
                auto [ec] = co_await corosio::timeout(channel->socket.connect(*channel->peer), deadline);
                if (ec) co_return capy::is_timeout(ec) ? task_timeout : task_failed;
            }
            co_return task_ok;
        }
    };

    inline auto target(UdpPacket const& p) noexcept -> corosio::endpoint {
        if (p.peer.family == 4) {
            corosio::ipv4_address::bytes_type bytes;
            std::copy_n(p.peer.bytes, 4, bytes.begin());
            return {corosio::ipv4_address(bytes), p.port};
        }
        corosio::ipv6_address::bytes_type bytes;
        std::copy_n(p.peer.bytes, 16, bytes.begin());
        return {corosio::ipv6_address(bytes, p.scope_id), p.port};
    }

    inline auto set_peer(UdpPacket& p, corosio::endpoint const& peer) noexcept -> void {
        p.port = peer.port();
        p.scope_id = 0;
        p.peer = {};
        auto ip = peer.address();
        if (ip.is_v4()) {
            p.peer.family = 4;
            std::ranges::copy(ip.to_v4().to_bytes(), p.peer.bytes);
        } else {
            p.peer.family = 6;
            p.scope_id = static_cast<std::uint32_t>(ip.to_v6().scope_id());
            std::ranges::copy(ip.to_v6().to_bytes(), p.peer.bytes);
        }
    }

    class Pool {
        using Index = std::uint32_t;
        static constexpr Index none = std::numeric_limits<Index>::max();
        enum class State : std::uint8_t { free, borrowed, pinned };
        struct Block {
            std::unique_ptr<std::uint8_t[]> data;
            Index capacity = 0;
            Index generation = 0;
            Index next = none;
            State state = State::free;
        };
        // Lease IDs select a slot and incarnation, as for async task IDs.
        // Directory growth moves neither payloads nor the indices in Pins.
        std::vector<Block> slots_;
        Index free_ = none;
        std::array<Index, pool_batch_max> idle_{};
        std::size_t retained_ = 0;

        auto available(std::uint64_t id) noexcept -> Block* {
            auto i = static_cast<Index>(id);
            if (i >= slots_.size()) return nullptr;
            auto& b = slots_[i];
            return b.state == State::borrowed && b.generation == (id >> 32) ? &b : nullptr;
        }

        auto acquire(std::size_t capacity) -> Index {
            for (std::size_t n = 0; n < retained_; ++n) {
                auto i = idle_[n];
                if (slots_[i].capacity >= capacity) {
                    idle_[n] = idle_[--retained_];
                    return i;
                }
            }
            if (free_ == none && slots_.size() == none) return none;
            auto size = static_cast<Index>(std::bit_ceil(capacity));
            auto bytes = std::make_unique_for_overwrite<std::uint8_t[]>(size);
            auto i = free_;
            if (i == none) {
                i = static_cast<Index>(slots_.size());
                slots_.emplace_back();
            } else {
                free_ = std::exchange(slots_[i].next, none);
            }
            slots_[i].data = std::move(bytes);
            slots_[i].capacity = size;
            return i;
        }

        auto recycle(Index i, bool retain) noexcept -> void {
            auto& b = slots_[i];
            b.state = State::free;
            if (b.generation != std::numeric_limits<Index>::max() && retain && retained_ < idle_.size()) {
                idle_[retained_++] = i;
                return;
            }
            b.data.reset();
            // Never wrap an incarnation and revive an old lease.
            if (b.generation != std::numeric_limits<Index>::max()) b.next = std::exchange(free_, i);
        }
    public:
        template<class View>
        auto borrow(std::size_t capacity, View& out) -> bool {
            if (!capacity || capacity > 65536) return false;
            auto i = acquire(capacity);
            if (i == none) return false;
            auto& b = slots_[i];
            b.state = State::borrowed;
            out = {};
            out.lease = (std::uint64_t{++b.generation} << 32) | i;
            out.buffer = {b.data.get(), b.capacity, 0, 0};
            return true;
        }

        auto borrow_batch(std::span<std::size_t const> sizes, BlockLease* out) noexcept -> bool {
            std::size_t count = 0;
            try {
                for (; count < sizes.size(); ++count)
                    if (!borrow(sizes[count], out[count])) break;
            } catch (...) {}
            if (count == sizes.size()) return true;
            while (count) release(out[--count].lease, true);
            return false;
        }

        auto release(std::uint64_t id, bool retain) noexcept -> bool {
            if (!available(id)) return false;
            recycle(static_cast<Index>(id), retain);
            return true;
        }

        auto release_batch(std::span<std::uint64_t const> ids, bool retain) noexcept -> bool {
            if (ids.size() > pool_batch_max) return false;
            // The ID array itself may live inside a released block.
            std::array<Index, pool_batch_max> indices;
            std::size_t n = 0;
            for (auto id : ids) {
                auto* b = available(id);
                if (!b) {
                    while (n) slots_[indices[--n]].state = State::borrowed;
                    return false;
                }
                // Mark before the next lookup so duplicates fail atomically.
                b->state = State::pinned;
                indices[n++] = static_cast<Index>(id);
            }
            while (n) recycle(indices[--n], retain);
            return true;
        }

        auto clear_idle() noexcept -> void {
            while (retained_) recycle(idle_[--retained_], false);
        }

        // Operations are executor-owned. The pool is drained only after
        // every task has unpinned its buffers, including failed submissions.
        struct Pins {
            Pool* owner = nullptr;
            Index head = none;
            Pins() = default;
            Pins(Pins const&) = delete;
            ~Pins() { clear(); }
            auto clear() noexcept -> void {
                while (head != none) {
                    auto& b = owner->slots_[head];
                    b.state = State::borrowed;
                    head = std::exchange(b.next, none);
                }
            }
        };

        template<class Packet>
        auto pin(std::span<Packet> packets, Channel const* channel, bool sending, Pins& pins) noexcept -> bool {
            pins.owner = this;
            for (auto& p : packets) {
                auto* block = available(p.lease);
                auto const& b = p.buffer;
                if (!block || block->data.get() != b.base ||
                    block->capacity != b.capacity || b.offset > b.capacity || b.length > b.capacity - b.offset) return false;
                if constexpr (std::same_as<std::remove_const_t<Packet>, BlockLease>) {
                    if (sending ? !b.length : b.length == b.capacity - b.offset) return false;
                } else if (sending) {
                    if (channel->peer && !p.port && !p.peer.family && !p.scope_id) set_peer(p, *channel->peer);
                    else if (!p.port || p.peer.family != channel->family || (p.peer.family == 4 && p.scope_id) ||
                             (channel->peer && target(p) != *channel->peer)) return false;
                    if (p.segment_size && (p.segment_size >= b.length || b.length > 64u * p.segment_size)) return false;
                    auto max_size = channel->family == 4 ? 65507u : 65527u;
                    if ((p.segment_size ? p.segment_size : b.length) > max_size) return false;
                } else if (b.capacity == b.offset || (channel->gro && b.capacity - b.offset < platform::kUdpGroBufferSize)) return false;
                block->state = State::pinned;
                block->next = std::exchange(pins.head, static_cast<Index>(p.lease));
            }
            return true;
        }
    };

    struct Operation {
        Pool::Pins pins;
        std::shared_ptr<Channel> channel;
        std::vector<UdpPacket> packets;
        UdpDone done;
        bool sending;
        std::size_t completed = 0;

        Operation(std::shared_ptr<Channel> const& ch, std::span<UdpPacket const> batch, UdpDone done, bool sending)
            : channel(ch), packets(std::move(ch->cache(sending))), done(done), sending(sending) {
            packets.assign(batch.begin(), batch.end());
        }

        ~Operation() {
            // Descriptor memory can be recycled only after the callback,
            // since a callback may already have submitted the next batch.
            auto& cache = channel->cache(sending);
            if (packets.capacity() > cache.capacity()) cache = std::move(packets);
        }

        auto received(corosio::endpoint const& peer, std::size_t size, std::uint16_t segment = 0) noexcept -> void {
            auto& p = packets[completed++];
            set_peer(p, peer);
            p.segment_size = size > segment ? segment : 0;
            p.buffer.length = size;
        }

        // Synchronous helpers use only nonblocking syscalls. Keep the native
        // slot arrays on the stack instead of in suspended coroutine frames.
        auto try_send(int fd) noexcept -> bool {
            std::array<wire::SockAddrStorage, udp_batch_max> peers;
            std::array<platform::UdpSendSlot, udp_batch_max> slots;
            while (completed < packets.size()) {
                auto& first = packets[completed];
                if (first.segment_size) {
                    auto& b = first.buffer;
                    std::span<std::uint8_t const> payload{b.base + b.offset, b.length};
                    auto result = channel->peer
                        ? channel->gso.send_segments(fd, nullptr, 0, payload, first.segment_size)
                        : wire::send_udp_gso_sync(channel->gso, fd, target(first), payload, first.segment_size);
                    if (!result) return false;
                    if (!*result) break;
                    ++completed;
                    b.length = *result;
                    if (*result < payload.size()) break;
                    continue;
                }

                // A connected socket needs no per-message sockaddr. Group
                // contiguous plain datagrams into a single sendmmsg call.
                std::size_t n = 0;
                for (auto const& p : std::span(packets).subspan(completed)) {
                    if (p.segment_size) break;
                    auto& slot = slots[n];
                    if (!channel->peer) {
                        slot.peer_len = wire::endpoint_to_sockaddr(target(p), peers[n]);
                        if (!slot.peer_len) return false;
                        slot.peer = reinterpret_cast<decltype(slot.peer)>(&peers[n]);
                    }
                    slot.data = p.buffer.base + p.buffer.offset;
                    slot.size = p.buffer.length;
                    ++n;
                }
                auto result = platform::send_udp_batch(fd, std::span(slots).first(n));
                if (!result) return false;
                completed += *result;
                if (*result < n) break;
            }
            return true;
        }

        auto try_receive(int fd) noexcept -> bool {
            if (channel->gro) {
                for (auto const& p : packets) {
                    auto const& b = p.buffer;
                    auto rx = platform::recv_udp_gro(fd, {b.base + b.offset, b.capacity - b.offset});
                    if (!rx || rx->truncated) return false;
                    if (!rx->has_packet) break;
                    auto peer = channel->peer ? channel->peer : wire::decode_udp_peer(&rx->peer, rx->peer_len);
                    if (!peer) return false;
                    received(*peer, rx->received, rx->segment_size);
                }
                return true;
            }
            std::array<platform::UdpRecvSlot, udp_batch_max> slots;
            for (std::size_t i = 0; i < packets.size(); ++i) {
                auto const& b = packets[i].buffer;
                slots[i].data = b.base + b.offset;
                slots[i].capacity = b.capacity - b.offset;
            }
            auto result = platform::recv_udp_batch(fd, std::span(slots).first(packets.size()));
            if (!result) return false;
            for (auto const& slot : std::span(slots).first(*result)) {
                auto peer = channel->peer ? channel->peer : wire::decode_udp_peer(&slot.peer, slot.peer_len);
                if (!peer || slot.truncated) return false;
                received(*peer, slot.received);
            }
            return true;
        }

        auto run(Deadline deadline, std::stop_token stop) -> capy::task<int> {
            auto& socket = channel->socket;
            int fd = channel->fd();
            if (fd >= 0 && wire::supports_sync_udp_batch()) {
                while (!stop.stop_requested() && socket.is_open()) {
                    if (std::chrono::steady_clock::now() >= deadline) co_return task_timeout;
                    if (!(sending ? try_send(fd) : try_receive(fd))) co_return task_failed;
                    if (completed) co_return task_ok;
                    auto interest = sending ? corosio::wait_type::write : corosio::wait_type::read;
                    auto [ec] = co_await corosio::timeout(socket.wait(interest), deadline);
                    if (ec) co_return capy::is_timeout(ec) ? task_timeout : task_failed;
                }
                co_return task_failed;
            }
            // IOCP sockets must use the full native handle. Return a ready
            // prefix immediately, including a single segment on GSO fallback.
            auto& p = packets.front();
            auto& b = p.buffer;
            if (sending) {
                auto size = p.segment_size ? p.segment_size : b.length;
                auto data = capy::const_buffer(b.base + b.offset, size);
                auto [ec, n] = channel->peer ? co_await corosio::timeout(socket.send(data), deadline)
                                            : co_await corosio::timeout(socket.send_to(data, target(p)), deadline);
                if (ec) co_return capy::is_timeout(ec) ? task_timeout : task_failed;
                if (n != size) co_return task_failed;
                b.length = n;
                completed = 1;
            } else {
                corosio::endpoint source;
                auto data = capy::mutable_buffer(b.base + b.offset, b.capacity - b.offset);
                auto [ec, n] = channel->peer ? co_await corosio::timeout(socket.recv(data), deadline)
                                            : co_await corosio::timeout(socket.recv_from(data, source), deadline);
                if (ec) co_return capy::is_timeout(ec) ? task_timeout : task_failed;
                if (n > b.capacity - b.offset) co_return task_failed;
                received(channel->peer ? *channel->peer : source, n);
            }
            co_return task_ok;
        }
    };
}
