// Host worker fanout and generation leases for IP ports with named views.
module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.tailscale_mesh_link;
import std;
import relay;
import platform.socket_options;
import cli.tailscale_registry;
import cli.tailscale_workers;

export namespace cli::tailscale_endpoint {
    // All aliases of a physical endpoint share this gate. A routing worker
    // may deliver the same network change through several named exits.
    class NetworkGeneration {
        std::mutex mutex_;
        std::uint64_t current_{},generation_=1;
        void (*cancel_)(void*) noexcept {};
        void* worker_{};
    public:
        auto request(std::uint64_t previous,std::uint64_t current) noexcept -> void {
            if (!current || current==previous) return;
            std::lock_guard lock(mutex_);
            if (current<=current_) return;
            current_=current;
            ++generation_;
            if (cancel_) cancel_(worker_);
        }
        auto generation() -> std::uint64_t {
            std::lock_guard lock(mutex_);
            return generation_;
        }
        class Lease {
            NetworkGeneration& owner_;
        public:
            Lease(NetworkGeneration& owner,std::uint64_t generation,auto& runtime) : owner_(owner) {
                using Runtime=std::remove_reference_t<decltype(runtime)>;
                std::lock_guard lock(owner.mutex_);
                owner.cancel_=[](void* p) noexcept {static_cast<Runtime*>(p)->request_change();};
                owner.worker_=&runtime;
                if (owner.generation_!=generation) runtime.request_change();
            }
            Lease(Lease const&)=delete;
            auto operator=(Lease const&) -> Lease& = delete;
            ~Lease() {
                std::lock_guard lock(owner_.mutex_);
                owner_.cancel_=nullptr;
                owner_.worker_=nullptr;
            }
        };
    };

    class UserspaceLink {
        using Network = relay::MeshNetwork;
        using Hub = MultiWorkerMeshHub;
        static constexpr std::size_t port_buckets = 512;

        Hub hub_{port_buckets};
        // Retain the unaccepted suffix across polls. Returning empty slots
        // to the hub recycles their byte capacity on the next rotation.
        using Batch=std::array<Hub::OutboundPacket,32>;
        std::unique_ptr<Batch> batch_;
        std::size_t first_{},end_{};
        auto discard_pending() noexcept -> void {
            while (first_!=end_) (*batch_)[first_++].clear();
        }
        std::optional<std::uint64_t> device_revision_;
        std::shared_ptr<relay::L3PortPool> port_pool_ = std::make_shared<relay::L3PortPool>();
    public:
        NetworkGeneration changes;
        UserspaceLink() noexcept {
            hub_.set_port_owner_lookup([](void* ctx, std::uint8_t proto, std::uint16_t port) noexcept {
                return static_cast<relay::L3PortPool const*>(ctx)->owner_of(proto, port);
            }, port_pool_.get());
        }
        ~UserspaceLink() noexcept { hub_.set_port_owner_lookup(nullptr, nullptr); }
        auto set_wake(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
            hub_.set_tx_wake(fn, ctx);
        }
        auto network() const -> std::optional<Network> {
            auto n = hub_.network();
            if (!n) return std::nullopt;
            return Network{n->ipv4, n->ipv6, n->revision};
        }
        auto failed() const noexcept -> bool { return hub_.failed(); }
        auto failure() noexcept -> void { hub_.mark_failed(); }
        auto withdraw() noexcept -> void {
            discard_pending();
            device_revision_.reset();
            hub_.withdraw();
        }

        auto bind_worker(void (*wake_fn)(void*) noexcept = nullptr, void* wake_ctx = nullptr,
                         std::size_t exit = 0) -> std::optional<relay::MeshWorkerBinding> {
            auto id = hub_.bind_worker(wake_fn, wake_ctx, exit);
            if (!id) return {};
            return relay::MeshWorkerBinding{
                *id,relay::L3PortPool::kBegin,relay::L3PortPool::kEnd,port_pool_,&hub_,
                [](void* p,std::size_t worker,std::uint64_t revision,std::span<relay::MeshPacket const> batch) {
                    return static_cast<Hub*>(p)->send_batch(worker,revision,batch);
                }
            };
        }

        auto unbind_worker(std::size_t worker_id) noexcept -> void { hub_.unregister_worker(worker_id); }

        auto publish(nx_ip_network const& network) -> bool {
            if (network.flags&NX_IP_WITHDRAWN) { withdraw(); return true; }
            Hub::Network next{.revision=network.revision};
            for (auto const& address:std::span(network.addresses,network.address_count)) {
                if (address.address.family==4 && !next.ipv4) {
                    next.ipv4.emplace();
                    std::copy_n(address.address.bytes,4,next.ipv4->begin());
                } else if (address.address.family==6 && !next.ipv6) next.ipv6=std::to_array(address.address.bytes);
                else return false;
            }
            if (!next.ipv4 && !next.ipv6) return false;
            discard_pending();
            device_revision_=network.revision;
            hub_.update_network(next);
            return true;
        }
        auto pump(Binding const& binding,void* worker,std::uint64_t now) -> int {
            if (!device_revision_) return 0;
            if (!batch_) batch_=std::make_unique<Batch>();
            auto& packets_out=*batch_;
            if (first_==end_) {
                first_=0;
                end_=hub_.pop_outbound(packets_out);
            }
            std::array<nx_ip_packet,32> packets;
            int sent=0;
            while (first_<end_) {
                auto const& head=packets_out[first_];
                auto const& owner=*head.owner;
                if (!owner.active() || head.bytes.empty()) {
                    packets_out[first_++].clear();
                    ++sent;
                    continue;
                }
                std::size_t count=0;
                for (auto i=first_;i<end_;++i) {
                    auto const& packet=packets_out[i];
                    if (packet.bytes.empty() || (packet.owner!=head.owner &&
                        (!packet.owner->active() || packet.owner->exit_node!=owner.exit_node))) break;
                    auto const& data=packet.bytes;
                    packets[count++]={data.data(),data.size(),static_cast<std::uint8_t>(data[0]>>4)};
                }
                auto result=!owner.exit_node ?
                    binding.ip->send_ip(worker,*device_revision_,packets.data(),count,now) :
                    binding.mesh->send_view(worker,owner.exit_node,*device_revision_,packets.data(),count,now);
                if (result<0 || std::size_t(result)>count) return -1;
                for (int i=0;i<result;++i) packets_out[first_++].clear();
                sent+=result;
                if (std::size_t(result)<count) break;
            }
            return sent;
        }
        auto receive(std::uint64_t revision,std::span<nx_ip_packet const> packets) -> int {
            if (device_revision_!=revision) return 0;
            hub_.dispatch_inbound(packets);
            return static_cast<int>(packets.size());
        }
        auto send(std::size_t worker_id, std::uint64_t revision, std::span<std::uint8_t const> packet) -> bool {
            return hub_.send_from_worker(worker_id, revision, packet);
        }
        auto live_revision() const noexcept -> std::atomic<std::uint64_t> const& { return hub_.live_revision(); }
        auto drain_worker(std::size_t worker_id, std::uint64_t revision,
                          std::span<std::vector<std::uint8_t>> slots) -> std::size_t {
            return hub_.drain_worker(worker_id, revision, slots);
        }
    };

    class OutboundLink {
        using Network = relay::MeshNetwork;
        UserspaceLink link_;
        std::jthread thread_;
    public:
        explicit OutboundLink(auto run) : thread_([this, run = std::move(run)](std::stop_token stop) mutable {
            try { if (run(stop, link_) != 0) link_.failure(); }
            catch (...) { link_.failure(); }
        }) {}
        auto stop() noexcept -> void {
            thread_.request_stop();
            if (thread_.joinable()) thread_.join();
        }
        auto network() const -> std::optional<Network> { return link_.network(); }
        auto failed() const noexcept -> bool { return link_.failed(); }
        auto request_network_change(std::uint64_t previous,std::uint64_t current) noexcept -> void {
            link_.changes.request(previous,current);
        }
        auto bind_worker(void (*wake_fn)(void*) noexcept = nullptr, void* wake_ctx = nullptr, std::size_t exit = 0)
            -> std::optional<relay::MeshWorkerBinding> { return link_.bind_worker(wake_fn, wake_ctx, exit); }
        auto unbind_worker(std::size_t worker_id) noexcept -> void { link_.unbind_worker(worker_id); }
        auto send(std::size_t worker_id, std::uint64_t generation, std::span<std::uint8_t const> packet) -> bool {
            return link_.send(worker_id, generation, packet);
        }
        auto live_revision() const noexcept -> std::atomic<std::uint64_t> const& { return link_.live_revision(); }
        auto drain_worker(std::size_t worker_id, std::uint64_t generation,
                          std::span<std::vector<std::uint8_t>> slots) -> std::size_t {
            return link_.drain_worker(worker_id, generation, slots);
        }
    };

    class AliasedOutboundLink {
        using Network = relay::MeshNetwork;
        std::shared_ptr<OutboundLink> target_;
        EndpointRegistry::Registration alias_reg_;
        std::size_t exit_node_;
    public:
        AliasedOutboundLink(std::shared_ptr<OutboundLink> target, EndpointRegistry::Registration alias_reg = {}, std::size_t exit_node = 0) noexcept
            : target_(std::move(target)), alias_reg_(std::move(alias_reg)), exit_node_(exit_node) {}
        auto network() const -> std::optional<Network> { return target_->network(); }
        auto failed() const noexcept -> bool { return target_->failed(); }
        auto request_network_change(std::uint64_t previous,std::uint64_t current) noexcept -> void {
            target_->request_network_change(previous,current);
        }
        auto bind_worker(void (*wake_fn)(void*) noexcept = nullptr, void* wake_ctx = nullptr)
            -> std::optional<relay::MeshWorkerBinding> { return target_->bind_worker(wake_fn, wake_ctx, exit_node_); }
        auto unbind_worker(std::size_t worker_id) noexcept -> void { target_->unbind_worker(worker_id); }
        auto send(std::size_t worker_id, std::uint64_t generation, std::span<std::uint8_t const> packet) -> bool {
            return target_->send(worker_id, generation, packet);
        }
        auto drain(std::size_t worker_id, std::uint64_t generation, relay::MeshPacketSink deliver) -> std::size_t {
            std::array<std::vector<std::uint8_t>, relay::mesh_receive_budget> storage;
            auto count = target_->drain_worker(worker_id, generation, storage);
            if (!count) return 0;
            std::array<relay::MeshPacket, relay::mesh_receive_budget> packets;
            for (std::size_t i = 0; i < count; ++i) packets[i] = storage[i];
            return deliver(std::span(packets).first(count), &target_->live_revision());
        }
    };

    struct LiveUserspaceEntry {
        std::string fingerprint;
        platform::TcpSocketOptions options;
        std::weak_ptr<OutboundLink> link;
        std::weak_ptr<EndpointServices> services;
    };

    struct LiveUserspaceTable {
        std::mutex mu;
        std::map<std::string, std::vector<LiveUserspaceEntry>, std::less<>> entries;

        static auto instance() -> LiveUserspaceTable& {
            static LiveUserspaceTable table;
            return table;
        }
        auto find_reusable(std::string_view tag, std::string_view fp, platform::TcpSocketOptions const& options)
            -> std::pair<std::shared_ptr<OutboundLink>, std::shared_ptr<EndpointServices>> {
            std::shared_ptr<OutboundLink> link;
            std::shared_ptr<EndpointServices> svc;
            {
                std::lock_guard lk(mu);
                auto it = entries.find(tag);
                if (it == entries.end()) return {};
                std::erase_if(it->second, [](auto const& e) { return e.link.expired() || e.services.expired(); });
                for (auto cur = it->second.rbegin(); cur != it->second.rend(); ++cur) {
                    if (cur->fingerprint != fp || cur->options != options) continue;
                    auto l = cur->link.lock();
                    auto s = cur->services.lock();
                    if (!l || !s || l->failed()) continue;
                    link = std::move(l);
                    svc = std::move(s);
                    break;
                }
                if (it->second.empty()) entries.erase(it);
            }
            if (!link || !svc) return {};
            if (!svc->wait_startup_ready() || link->failed()) return {};
            return {std::move(link), std::move(svc)};
        }
        auto record(std::string tag, std::string fp, platform::TcpSocketOptions options,
                    std::shared_ptr<OutboundLink> const& link,
                    std::shared_ptr<EndpointServices> const& svc) -> void {
            std::lock_guard lk(mu);
            for (auto it = entries.begin(); it != entries.end();) {
                std::erase_if(it->second, [](auto const& e) { return e.link.expired() || e.services.expired(); });
                it = it->second.empty() ? entries.erase(it) : std::next(it);
            }
            entries[std::move(tag)].push_back(LiveUserspaceEntry{std::move(fp), std::move(options), link, svc});
        }
    };
}
