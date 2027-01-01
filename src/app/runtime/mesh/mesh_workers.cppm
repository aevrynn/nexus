module;
#include "../../../../include/nexus/protocol_ip.h"
export module cli.mesh_workers;
import std;
import relay;
import relay.l3_mux;
import containers.flat_hash_map;

export namespace cli::mesh_endpoint {
    // Several L3 muxes can share a device and its named exits. Remember
    // reverse flows and use the shared port owner on a cache miss.
    struct MultiWorkerMeshHubOptions {
        static constexpr std::size_t default_outbound_cap = 2048;
        static constexpr std::size_t default_worker_rx_cap = 1024;
        static constexpr std::size_t default_max_tracked_flows = 65536;
        std::size_t outbound_cap = default_outbound_cap;
        std::size_t worker_rx_cap = default_worker_rx_cap;
        std::size_t max_flows = default_max_tracked_flows;
    };

    class MultiWorkerMeshHub {
    public:
        using Options = MultiWorkerMeshHubOptions;
        using Network = relay::MeshNetwork;
        using Packet = relay::MeshPacket;

        struct PortRange {
            std::uint16_t begin = 1024;
            std::uint16_t end = 65535;
        };

        struct FlowKey {
            std::uint8_t family = 0;
            std::uint8_t protocol = 0;
            std::array<std::uint8_t, 16> remote_ip{};
            std::uint16_t local_port = 0;
            std::uint16_t remote_port = 0;
            auto operator==(FlowKey const&) const -> bool = default;
        };

        struct FlowKeyHash {
            auto operator()(FlowKey const& k) const noexcept -> std::size_t {
                std::size_t h = (std::size_t(k.family) << 24) ^ (std::size_t(k.protocol) << 16) ^
                                (std::size_t(k.local_port) << 1) ^ std::size_t(k.remote_port);
                for (std::size_t i = 0; i < (k.family == 4 ? 4u : 16u); ++i)
                    h = (h * 1315423911u) ^ k.remote_ip[i];
                return h;
            }
        };

        static constexpr std::size_t default_outbound_cap = Options::default_outbound_cap;
        static constexpr std::size_t default_worker_rx_cap = Options::default_worker_rx_cap;
        static constexpr std::size_t default_max_tracked_flows = Options::default_max_tracked_flows;
        static constexpr std::size_t max_queue_cap = 1u << 16;

        // Preserve the binding across queued and backpressured packets. A new
        // registration in the same slot always gets a distinct owner.
        class Binding {
            std::atomic_bool active_{true};
            friend class MultiWorkerMeshHub;
        public:
            std::size_t const exit_node;
            explicit Binding(std::size_t exit) : exit_node(exit) {}
            [[nodiscard]] auto active() const noexcept -> bool { return active_.load(std::memory_order_acquire); }
        };
        struct OutboundPacket {
            std::vector<std::uint8_t> bytes;
            std::shared_ptr<Binding const> owner;

            auto clear() noexcept -> void {
                bytes.clear();
                owner.reset();
            }
        };

        template<class Slot>
        class PacketRing {
            std::vector<Slot> slots_;
            std::size_t limit_ = 0, mask_ = 0, head_ = 0, count_ = 0;
        public:
            explicit PacketRing(std::size_t cap = 0) noexcept : limit_(cap) {}
            auto set_limit(std::size_t cap) noexcept -> void { slots_.clear(); limit_ = cap; mask_ = head_ = count_ = 0; }
            [[nodiscard]] auto empty() const noexcept -> bool { return count_ == 0; }
            auto clear() noexcept -> void {
                for (std::size_t i = 0; i < count_; ++i) slots_[(head_ + i) & mask_].clear();
                head_ = count_ = 0;
            }
            auto push(auto&& fill) -> bool {
                if (count_ >= limit_) return false;
                if (slots_.empty()) {
                    auto sz = std::bit_ceil(std::max<std::size_t>(limit_, 2));
                    slots_.resize(sz);
                    mask_ = sz - 1;
                }
                fill(slots_[(head_ + count_) & mask_]);
                ++count_;
                return true;
            }
            // Swap the drained TX buffer back into the ring on the next
            // pop. Steady-state bursts can reuse capacity across rotations.
            auto pop(std::span<Slot> out) -> std::size_t {
                auto n = std::min(count_, out.size());
                for (std::size_t i = 0; i < n; ++i) {
                    std::swap(out[i], slots_[head_]);
                    head_ = (head_ + 1) & mask_;
                }
                count_ -= n;
                return n;
            }
        };

        using InboundBatch = std::array<std::vector<std::uint8_t>, relay::mesh_receive_budget>;
        struct WorkerQueue {
            PacketRing<std::vector<std::uint8_t>> inbound;
            std::shared_ptr<InboundBatch> batch;
            void (*wake_fn)(void*) noexcept = nullptr;
            void* wake_ctx = nullptr;
            std::shared_ptr<Binding> binding;
            std::uint32_t id = 0;
        };

    private:
        // Shared source-port ownership stores a uint32_t worker identifier.
        // Keep its low bits for O(1) slot lookup and retire slots before wrap.
        static constexpr std::uint32_t id_stride = 1u << 16;
        static constexpr auto invalid_id = std::numeric_limits<std::uint32_t>::max();
        auto lookup(std::size_t worker_id) noexcept -> WorkerQueue* {
            auto index = worker_id % id_stride;
            if (index >= workers_.size()) return nullptr;
            auto& w = workers_[index];
            return w.binding && w.id == worker_id ? &w : nullptr;
        }

        mutable std::mutex mutex_;
        std::size_t worker_count_ = 1;
        std::size_t outbound_cap_ = default_outbound_cap;
        std::size_t worker_rx_cap_ = default_worker_rx_cap;
        std::size_t max_tracked_flows_ = default_max_tracked_flows;
        std::vector<WorkerQueue> workers_;
        std::optional<Network> network_;
        relay::L3Endpoint local_{};
        std::optional<std::uint64_t> device_generation_;
        std::uint64_t revision_ = 0;
        std::atomic<std::uint64_t> live_revision_{0};
        PacketRing<OutboundPacket> outbound_;
        containers::FlatHashMap<FlowKey, std::size_t, FlowKeyHash> flow_owner_;
        std::deque<FlowKey> flow_order_;

        std::atomic_bool failed_{false};
        void (*tx_wake_fn_)(void*) noexcept = nullptr;
        void* tx_wake_ctx_ = nullptr;
        relay::L3PortPool const* port_pool_;

        static auto parse_flow(std::span<std::uint8_t const> packet, bool outbound) noexcept
            -> std::optional<FlowKey> {
            if (packet.size() < 20) return std::nullopt;
            std::uint8_t ver = packet[0] >> 4;
            FlowKey key{};
            std::size_t l4_off = 0;
            if (ver == 4) {
                std::size_t ihl = static_cast<std::size_t>(packet[0] & 0x0f) * 4u;
                if (ihl < 20 || packet.size() < ihl + 8) return std::nullopt;
                if ((packet[6] & 0x1fu) != 0 || packet[7] != 0) return std::nullopt;
                key.family = 4;
                key.protocol = packet[9];
                auto ip_off = outbound ? 16u : 12u;
                std::copy_n(packet.begin() + ip_off, 4, key.remote_ip.begin());
                l4_off = ihl;
            } else if (ver == 6) {
                if (packet.size() < 48) return std::nullopt;
                key.family = 6;
                key.protocol = packet[6];
                auto ip_off = outbound ? 24u : 8u;
                std::copy_n(packet.begin() + ip_off, 16, key.remote_ip.begin());
                l4_off = 40;
            } else {
                return std::nullopt;
            }
            if (key.protocol != 6 && key.protocol != 17) return std::nullopt;
            auto sport = static_cast<std::uint16_t>((std::uint16_t(packet[l4_off]) << 8) | packet[l4_off + 1]);
            auto dport = static_cast<std::uint16_t>((std::uint16_t(packet[l4_off + 2]) << 8) | packet[l4_off + 3]);
            if (!sport || !dport) return std::nullopt;
            key.local_port = outbound ? sport : dport;
            key.remote_port = outbound ? dport : sport;
            return key;
        }

        auto record_flow_locked(FlowKey const& key, std::size_t worker_id) -> void {
            auto [it, inserted] = flow_owner_.insert_or_assign(key, worker_id);
            if (!inserted) return;
            flow_order_.push_back(key);
            while (flow_order_.size() > max_tracked_flows_) {
                flow_owner_.erase(flow_order_.front());
                flow_order_.pop_front();
            }
        }

    public:
        explicit MultiWorkerMeshHub(std::size_t worker_count = 1, Options options = {},
                                    relay::L3PortPool const* pool = nullptr)
            : worker_count_(std::max<std::size_t>(1, worker_count)),
              outbound_cap_(std::clamp<std::size_t>(options.outbound_cap, 1, max_queue_cap)),
              worker_rx_cap_(std::clamp<std::size_t>(options.worker_rx_cap, 1, max_queue_cap)),
              max_tracked_flows_(std::clamp<std::size_t>(options.max_flows, 1, 1u << 20)),
              outbound_(outbound_cap_), port_pool_(pool) {}

        [[nodiscard]] auto worker_count() const noexcept -> std::size_t { return worker_count_; }
        [[nodiscard]] auto outbound_cap() const noexcept -> std::size_t { return outbound_cap_; }
        [[nodiscard]] auto worker_rx_cap() const noexcept -> std::size_t { return worker_rx_cap_; }
        [[nodiscard]] auto max_tracked_flows() const noexcept -> std::size_t { return max_tracked_flows_; }

        // Standalone hubs can partition ports instead of sharing an allocator.
        [[nodiscard]] static auto port_range_for(std::size_t worker_id, std::size_t worker_count) noexcept
            -> PortRange {
            constexpr std::uint32_t base = relay::L3PortPool::kBegin;
            constexpr std::uint32_t span = relay::L3PortPool::kEnd - base + 1;
            auto n = std::max<std::size_t>(1, worker_count);
            auto idx = worker_id % n;
            auto stride = std::max<std::uint32_t>(1, span / static_cast<std::uint32_t>(n));
            auto start = base + static_cast<std::uint32_t>(idx) * stride;
            auto stop = (idx + 1 == n) ? (base + span - 1) : (start + stride - 1);
            return {static_cast<std::uint16_t>(start), static_cast<std::uint16_t>(stop)};
        }

        [[nodiscard]] auto owner_of_local_port(std::uint16_t local_port) const noexcept
            -> std::optional<std::size_t> {
            constexpr std::uint32_t base = relay::L3PortPool::kBegin;
            constexpr std::uint32_t span = relay::L3PortPool::kEnd - base + 1;
            if (local_port < base || local_port >= base + span) return std::nullopt;
            auto stride = std::max<std::uint32_t>(1, span / static_cast<std::uint32_t>(worker_count_));
            auto idx = static_cast<std::size_t>((local_port - base) / stride);
            return std::min(idx, worker_count_ - 1);
        }

        [[nodiscard]] auto bind_worker(void (*wake_fn)(void*) noexcept = nullptr,
                                       void* wake_ctx = nullptr, std::size_t exit_node = 0)
            -> std::optional<std::size_t> {
            auto binding = std::make_shared<Binding>(exit_node);
            std::lock_guard lock(mutex_);
            auto it = std::ranges::find_if(workers_, [](auto const& w) { return !w.binding && w.id != invalid_id; });
            if (it == workers_.end()) {
                if (workers_.size() >= id_stride) return {};
                auto id = static_cast<std::uint32_t>(workers_.size());
                workers_.emplace_back();
                it = std::prev(workers_.end());
                it->id = id;
                it->inbound.set_limit(worker_rx_cap_);
            }
            it->wake_fn = wake_fn;
            it->wake_ctx = wake_ctx;
            it->binding = std::move(binding);
            return it->id;
        }

        auto unregister_worker(std::size_t worker_id) noexcept -> void {
            std::lock_guard lock(mutex_);
            auto* w = lookup(worker_id);
            if (!w) return;
            w->binding->active_.store(false, std::memory_order_release);
            w->binding.reset();
            w->id = w->id >= invalid_id - id_stride ? invalid_id : w->id + id_stride;
            w->wake_fn = nullptr;
            w->wake_ctx = nullptr;
            w->inbound.clear();
            w->batch.reset();
            if (tx_wake_fn_) tx_wake_fn_(tx_wake_ctx_);
        }

        auto set_tx_wake(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
            std::lock_guard lock(mutex_);
            tx_wake_fn_ = fn;
            tx_wake_ctx_ = ctx;
            if (fn && !outbound_.empty()) fn(ctx);
        }

        auto wake_all_workers_locked() noexcept -> void {
            for (auto& w : workers_) if (w.binding && w.wake_fn) w.wake_fn(w.wake_ctx);
        }

        auto mark_failed() noexcept -> void {
            std::lock_guard lock(mutex_);
            live_revision_.store(0, std::memory_order_release);
            failed_.store(true, std::memory_order_release);
            wake_all_workers_locked();
        }
        [[nodiscard]] auto failed() const noexcept -> bool { return failed_.load(std::memory_order_acquire); }

        auto update_network(std::optional<Network> const& device_net) noexcept -> void {
            std::lock_guard lock(mutex_);
            if (device_net && device_generation_ == device_net->revision) return;
            live_revision_.store(0, std::memory_order_release);
            outbound_.clear();
            flow_owner_.clear();
            flow_order_.clear();
            for (auto& w : workers_) w.inbound.clear();
            network_ = device_net;
            device_generation_.reset();
            if (network_) {
                local_ = relay::endpoints::ip_detail::local_address(*network_, 65535);
                device_generation_ = network_->revision;
                network_->revision = ++revision_;
                if (!failed()) live_revision_.store(revision_, std::memory_order_release);
            }
            wake_all_workers_locked();
        }

        auto withdraw() noexcept -> void { update_network(std::nullopt); }

        [[nodiscard]] auto network() const -> std::optional<Network> {
            std::lock_guard lock(mutex_);
            return network_;
        }

        // The mux submits one ready prefix. Take the queue lock and notify
        // the device at most once per batch, including for a single packet.
        [[nodiscard]] auto send_batch(std::size_t worker_id, std::uint64_t revision,
                                      std::span<Packet const> packets) -> std::size_t {
            std::lock_guard lock(mutex_);
            auto* w = lookup(worker_id);
            if (!w || !network_ || network_->revision != revision) return 0;
            bool const notify = outbound_.empty();
            std::size_t accepted=0;
            for (auto packet:packets) {
                if (!outbound_.push([&](OutboundPacket& slot) {
                    slot.bytes.assign(packet.begin(),packet.end());
                    slot.owner=w->binding;
                })) break;
                if (auto flow=parse_flow(packet,true)) record_flow_locked(*flow,worker_id);
                ++accepted;
            }
            if (accepted && notify && tx_wake_fn_) tx_wake_fn_(tx_wake_ctx_);
            return accepted;
        }
        [[nodiscard]] auto send_from_worker(std::size_t worker_id,std::uint64_t revision,Packet packet) -> bool {
            return send_batch(worker_id,revision,{&packet,1})==1;
        }

        [[nodiscard]] auto pop_outbound(std::span<OutboundPacket> out) -> std::size_t {
            std::lock_guard lock(mutex_);
            return outbound_.pop(out);
        }

        // An authenticated batch is routed to its worker queues under
        // one lock. Full per-worker queues drop only that worker's traffic.
        auto dispatch_inbound(std::span<nx_ip_packet const> packets) -> std::size_t {
            std::lock_guard lock(mutex_);
            if (!network_) return 0;
            std::size_t delivered=0;
            for (auto const& packet:packets) {
                if (!relay::endpoints::ip_detail::valid_packet(packet, local_.mtu, &local_)) continue;
                delivered+=dispatch_packet(std::span(packet.data,packet.length));
            }
            return delivered;
        }

    private:
        auto dispatch_packet(std::span<std::uint8_t const> packet) -> bool {
            std::optional<std::size_t> target;
            if (auto flow = parse_flow(packet, false)) {
                if (auto it = flow_owner_.find(*flow); it != flow_owner_.end()) {
                    target = it->second;
                } else {
                    if (port_pool_) target = port_pool_->owner_of(flow->protocol, flow->local_port);
                    else target = owner_of_local_port(flow->local_port);
                }
            }
            if (!target && !port_pool_ && worker_count_ == 1) target = 0;
            auto* q = target ? lookup(*target) : nullptr;
            if (!q) return false;
            bool const notify = q->inbound.empty();
            if (!q->inbound.push([&](auto& slot) {
                slot.assign(packet.begin(), packet.end());
            })) return false;
            if (notify && q->wake_fn) q->wake_fn(q->wake_ctx);
            return true;
        }

    public:
        auto live_revision() const noexcept -> std::atomic<std::uint64_t> const& { return live_revision_; }

        // Pop a FIFO prefix under one lock. Never call back into the mux while
        // holding the hub lock: processing a packet can synchronously send.
        auto drain_worker(std::size_t worker_id, std::uint64_t revision,
                          std::span<std::vector<std::uint8_t>> slots) -> std::size_t {
            std::lock_guard lock(mutex_);
            auto* w = lookup(worker_id);
            if (!w || !network_ || network_->revision != revision) return 0;
            return w->inbound.pop(slots);
        }

        auto drain(std::size_t worker_id, std::uint64_t revision, relay::MeshPacketSink deliver) -> std::size_t {
            // Each worker has a single receive loop. An in-progress delivery
            // keeps its storage alive even if the worker unbinds synchronously.
            std::shared_ptr<InboundBatch> batch;
            std::size_t count;
            {
                std::lock_guard lock(mutex_);
                auto* w = lookup(worker_id);
                if (!w || !network_ || network_->revision != revision || w->inbound.empty()) return 0;
                if (!w->batch) w->batch = std::make_shared<InboundBatch>();
                batch = w->batch;
                count = w->inbound.pop(*batch);
            }
            std::array<Packet, relay::mesh_receive_budget> packets;
            for (std::size_t i = 0; i < count; ++i) packets[i] = (*batch)[i];
            return deliver(std::span(packets).first(count), &live_revision_);
        }

        [[nodiscard]] auto receive_for_worker(std::size_t worker_id, std::uint64_t revision)
            -> std::optional<std::vector<std::uint8_t>> {
            std::vector<std::uint8_t> result;
            if (!drain_worker(worker_id, revision, {&result, 1})) return std::nullopt;
            return result;
        }
    };
}
