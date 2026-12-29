// Adapt a userspace IP endpoint to the existing L3 TCP/UDP mux.
export module cli.plugin_endpoint;
import std;
import config;
import proxy.v4;
import relay;
import relay.plugin;

namespace cli::plugin_endpoint {
    namespace {
        using Network = relay::plugin::EndpointNetwork;
        using Packet = std::span<std::uint8_t const>;

        auto valid_network(Network const& n) noexcept -> bool {
            if (!n.revision || n.has_ipv4 > 1 || n.has_ipv6 > 1 || (!n.has_ipv4 && !n.has_ipv6)) return false;
            if (n.has_ipv4 && (!n.ipv4[0] || n.ipv4[0] >= 224)) return false;
            if (n.has_ipv6 && (n.ipv6[0] == 0xff || std::ranges::all_of(n.ipv6, [](auto b) { return !b; })))
                return false;
            return true;
        }

        // L3Mux handles transport checksums and flow matching. The ABI carries
        // exactly one complete IP packet addressed to this endpoint.
        auto valid_packet(Packet p, relay::MeshNetwork const& network) noexcept -> bool {
            if (p.size() < 20) return false;
            auto size_at = [&](std::size_t offset) { return std::size_t{p[offset]} * 256 + p[offset + 1]; };
            if ((p[0] >> 4) == 4) {
                auto header = (p[0] & 15u) * 4;
                return network.ipv4 && header >= 20 && header <= p.size() && size_at(2) == p.size() &&
                    std::ranges::equal(p.subspan(16, 4), *network.ipv4);
            }
            return (p[0] >> 4) == 6 && network.ipv6 && p.size() >= 40 && size_at(4) + 40 == p.size() &&
                std::ranges::equal(p.subspan(24, 16), *network.ipv6);
        }

        class Link {
            struct Wake {
                void (*notify)(void*) noexcept;
                void* context;
            };
            // Profile owns configuration and library until the last worker has
            // detached. The worker's wake object remains live through unbind.
            relay::plugin::Handle profile_;
            relay::plugin::EndpointApi const& api_;
            void* cfg_;
            std::uint16_t mtu_;
            std::shared_ptr<relay::L3PortPool> ports_ = std::make_shared<relay::L3PortPool>();
            mutable std::atomic<bool> failed_{false};
            mutable std::mutex workers_mutex_;
            std::unordered_map<std::uint32_t, Wake> workers_;
            std::uint32_t next_worker_ = 0;
            mutable std::mutex network_mutex_;
            mutable relay::MeshNetwork snapshot_{};
            mutable std::atomic<std::uint64_t> revision_{0};

            auto fail() const noexcept -> void {
                if (failed_.exchange(true, std::memory_order_acq_rel)) return;
                std::lock_guard lock(workers_mutex_);
                for (auto const& [_, wake] : workers_) wake.notify(wake.context);
            }

        public:
            Link(relay::plugin::Handle profile, std::uint16_t mtu)
                : profile_(std::move(profile)), api_(*profile_->api->endpoint),
                  cfg_(profile_->configuration), mtu_(mtu) {}

            ~Link() {
                for (auto const& [id, _] : workers_) api_.unbind_worker(cfg_, id);
            }

            auto failed() const noexcept -> bool {
                if (!failed_.load(std::memory_order_acquire) && api_.failed(cfg_)) fail();
                return failed_.load(std::memory_order_acquire);
            }

            auto network() const -> std::optional<relay::MeshNetwork> {
                // Serialize status snapshots, not packet I/O. Concurrent workers
                // must never publish an older snapshot over a newer revision.
                std::lock_guard lock(network_mutex_);
                if (failed_.load(std::memory_order_acquire)) return {};
                Network n{};
                auto result = api_.network(cfg_, &n);
                if (!result) {
                    revision_.store(0, std::memory_order_release);
                    return {};
                }
                if (result != 1 || !valid_network(n) || n.revision < snapshot_.revision) {
                    fail();
                    return {};
                }
                relay::MeshNetwork next{};
                next.revision = n.revision;
                if (n.has_ipv4) next.ipv4 = std::to_array(n.ipv4);
                if (n.has_ipv6) next.ipv6 = std::to_array(n.ipv6);
                if (n.revision == snapshot_.revision) {
                    if (!revision_.load(std::memory_order_relaxed) || snapshot_.ipv4 != next.ipv4 || snapshot_.ipv6 != next.ipv6) {
                        fail();
                        return {};
                    }
                } else {
                    snapshot_ = next;
                    revision_.store(n.revision, std::memory_order_release);
                }
                return next;
            }

            auto bind_worker(void (*wake)(void*) noexcept, void* context)
                -> std::optional<relay::MeshWorkerBinding> {
                if (!wake || failed()) return {};
                std::uint32_t id;
                {
                    std::lock_guard lock(workers_mutex_);
                    if (next_worker_ == relay::L3PortPool::kUnowned) return {};
                    id = next_worker_++;
                    workers_.emplace(id, Wake{wake, context});
                }
                if (api_.bind_worker(cfg_, id, mtu_, wake, context) != 0) {
                    std::lock_guard lock(workers_mutex_);
                    workers_.erase(id);
                    return {};
                }
                return relay::MeshWorkerBinding{id, relay::L3PortPool::kBegin, relay::L3PortPool::kEnd, ports_};
            }

            auto unbind_worker(std::size_t worker) noexcept -> void {
                if (worker >= relay::L3PortPool::kUnowned) return;
                auto id = static_cast<std::uint32_t>(worker);
                {
                    std::lock_guard lock(workers_mutex_);
                    if (!workers_.erase(id)) return;
                }
                api_.unbind_worker(cfg_, id);
            }

            auto send(std::size_t worker, std::uint64_t revision, Packet packet) -> bool {
                if (worker >= relay::L3PortPool::kUnowned || failed_.load(std::memory_order_acquire) ||
                    packet.empty() || packet.size() > mtu_) return false;
                if (!revision || revision_.load(std::memory_order_acquire) != revision) return false;
                auto result = api_.send(cfg_, static_cast<std::uint32_t>(worker), revision, packet.data(), packet.size());
                if (result != 0 && result != 1) fail();
                return result == 1;
            }

            auto drain(std::size_t worker, std::uint64_t revision, relay::MeshPacketSink deliver) -> std::size_t {
                if (worker >= relay::L3PortPool::kUnowned || failed_.load(std::memory_order_acquire) ||
                    !revision || revision_.load(std::memory_order_acquire) != revision) return 0;
                // Keep borrowed packets on this synchronous stack frame. The
                // plugin has returned before the mux can call send() again.
                std::array<std::uint8_t, relay::mesh_receive_budget * 1500> data;
                std::array<std::uint16_t, relay::mesh_receive_budget> lengths{};
                int n = api_.receive_batch(cfg_, static_cast<std::uint32_t>(worker), revision,
                                           data.data(), mtu_, lengths.data(), lengths.size());
                if (!n) return 0;
                if (n < 0 || static_cast<std::size_t>(n) > lengths.size()) { fail(); return 0; }
                relay::MeshNetwork network;
                {
                    std::lock_guard lock(network_mutex_);
                    if (revision_.load(std::memory_order_relaxed) != revision) return 0;
                    network = snapshot_;
                }
                auto packet = [&](std::size_t i) { return Packet(data.data() + i * mtu_, lengths[i]); };
                auto count = static_cast<std::size_t>(n);
                for (std::size_t i = 0; i < count; ++i) {
                    if (lengths[i] > mtu_ || !valid_packet(packet(i), network)) { fail(); return 0; }
                }
                for (std::size_t i = 0; i < count; ++i) {
                    if (revision_.load(std::memory_order_acquire) != revision || failed_.load(std::memory_order_acquire))
                        return i;
                    deliver(packet(i));
                }
                return count;
            }
        };
    }
}

export namespace cli::plugin_endpoint {
    [[nodiscard]] auto prepare(relay::Server& server, config::PluginSpec const& spec, std::uint16_t mtu)
        -> std::expected<std::size_t, std::string> {
        if (mtu < 1280 || mtu > 1500) return std::unexpected("plugin endpoint MTU must be 1280..1500");
        auto profile = relay::plugin::load_endpoint(spec);
        if (!profile) return std::unexpected(std::move(profile.error()));
        auto link = pro::make_proxy_shared<relay::MeshLinkFacade, Link>(std::move(*profile), mtu);
        (void)link->network();
        if (link->failed()) return std::unexpected("plugin endpoint failed or returned an invalid network");
        return server.add_mesh(std::move(link), mtu);
    }
}
