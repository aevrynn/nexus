// Userspace WireGuard-over-DERP multi-worker mesh link adapters for Tailscale endpoints.
export module cli.tailscale_mesh_link;
import std;
import relay;
import cli.tailscale_registry;
import tailscale.multi_worker;
import tailscale.wireguard_tun;

export namespace cli::tailscale_endpoint {
    class UserspaceLink {
        using Network = relay::MeshNetwork;
        using Device = tailscale::wireguard_tun::Device;
        using Hub = tailscale::MultiWorkerMeshHub;
        static constexpr std::size_t port_buckets = 512;

        Hub hub_{port_buckets};
        // Only the device executor accesses this packet. A full port retains
        // ownership here until it can accept the head of this generation.
        Hub::OutboundPacket pending_tx_;
        std::optional<std::uint64_t> device_revision_;
        std::shared_ptr<relay::L3PortPool> port_pool_ = std::make_shared<relay::L3PortPool>();
    public:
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
            pending_tx_.clear();
            device_revision_.reset();
            hub_.withdraw();
        }

        auto bind_worker(void (*wake_fn)(void*) noexcept = nullptr, void* wake_ctx = nullptr,
                         std::string_view exit = {}) -> std::optional<relay::MeshWorkerBinding> {
            auto id = hub_.bind_worker(wake_fn, wake_ctx, exit);
            if (!id) return {};
            return relay::MeshWorkerBinding{*id, relay::L3PortPool::kBegin, relay::L3PortPool::kEnd, port_pool_};
        }

        auto unbind_worker(std::size_t worker_id) noexcept -> void { hub_.unregister_worker(worker_id); }

        auto synchronize(auto& device) -> void {
            if (auto next = device.userspace_network()) {
                if (device_revision_ == next->revision) return;
                pending_tx_.clear();
                device_revision_ = next->revision;
                hub_.update_network(Hub::Network{next->ipv4, next->ipv6, next->revision});
            } else if (device_revision_) {
                pending_tx_.clear();
                device_revision_.reset();
                hub_.update_network(std::nullopt);
            }
        }
        auto pump(auto& device, Device::PacketProgress& progress) -> void {
            synchronize(device);
            if (!device_revision_) return;
            for (unsigned count = 0; !progress.blocked && count < 32; ++count) {
                if (!pending_tx_.owner && !hub_.pop_outbound(pending_tx_)) break;
                auto const& binding = *pending_tx_.owner;
                auto result = binding.active()
                    ? device.submit_ip(pending_tx_.bytes, binding.exit_node, *device_revision_)
                    : Device::SendResult::dropped;
                if (result == Device::SendResult::blocked) break;
                pending_tx_.clear();
                // A complete batch of rejected packets may have a valid tail.
                if (result == Device::SendResult::accepted || count + 1 == 32) progress.repoll = true;
            }
            for (unsigned count = 0; count < 32; ++count) {
                auto packet = device.receive_ip();
                if (!packet) break;
                (void)hub_.dispatch_inbound(std::move(*packet));
                if (count + 1 == 32) progress.repoll = true;
            }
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
        auto network() const -> std::optional<Network> { return link_.network(); }
        auto failed() const noexcept -> bool { return link_.failed(); }
        auto bind_worker(void (*wake_fn)(void*) noexcept = nullptr, void* wake_ctx = nullptr, std::string_view exit = {})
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
        std::string exit_node_;
    public:
        AliasedOutboundLink(std::shared_ptr<OutboundLink> target, EndpointRegistry::Registration alias_reg = {}, std::string exit_node = {}) noexcept
            : target_(std::move(target)), alias_reg_(std::move(alias_reg)), exit_node_(std::move(exit_node)) {}
        auto network() const -> std::optional<Network> { return target_->network(); }
        auto failed() const noexcept -> bool { return target_->failed(); }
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
        auto find_reusable(std::string_view tag, std::string_view fp)
            -> std::pair<std::shared_ptr<OutboundLink>, std::shared_ptr<EndpointServices>> {
            std::shared_ptr<OutboundLink> link;
            std::shared_ptr<EndpointServices> svc;
            {
                std::lock_guard lk(mu);
                auto it = entries.find(tag);
                if (it == entries.end()) return {};
                std::erase_if(it->second, [](auto const& e) { return e.link.expired() || e.services.expired(); });
                for (auto cur = it->second.rbegin(); cur != it->second.rend(); ++cur) {
                    if (cur->fingerprint != fp) continue;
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
            if (!svc->startup_ready()) (void)svc->wait_startup_ready(std::chrono::seconds(5));
            if (link->failed() || !svc->startup_ready()) return {};
            return {std::move(link), std::move(svc)};
        }
        auto record(std::string tag, std::string fp, std::shared_ptr<OutboundLink> const& link,
                    std::shared_ptr<EndpointServices> const& svc) -> void {
            std::lock_guard lk(mu);
            for (auto it = entries.begin(); it != entries.end();) {
                std::erase_if(it->second, [](auto const& e) { return e.link.expired() || e.services.expired(); });
                it = it->second.empty() ? entries.erase(it) : std::next(it);
            }
            entries[std::move(tag)].push_back(LiveUserspaceEntry{std::move(fp), link, svc});
        }
    };
}
