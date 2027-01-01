// Adapt a userspace IP endpoint to the existing L3 TCP/UDP mux.
export module cli.plugin_endpoint;
import std;
import containers.flat_hash_map;
import config;
import proxy.v4;
import relay;
import relay.plugin;
import relay.l3_mux;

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
            containers::FlatHashMap<std::uint32_t, Wake> workers_;
            std::uint32_t next_worker_ = 0;
            mutable std::mutex network_mutex_;
            mutable relay::MeshNetwork snapshot_{};
            mutable std::atomic<std::uint64_t> revision_{0};

            auto fail() const noexcept -> void {
                if (failed_.exchange(true, std::memory_order_acq_rel)) return;
                revision_.store(0, std::memory_order_release);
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

            // The shared endpoint ABI receives resets through worker
            // unbind/rebind. Its control service owns its own network hooks.
            auto request_network_change(std::uint64_t, std::uint64_t) noexcept -> void {}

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
                    if (revision_.load(std::memory_order_relaxed)) revision_.store(0, std::memory_order_release);
                    return {};
                }
                // A repeated revision reuses the validated snapshot. Reject
                // address changes without a revision change, even after withdrawal.
                if (result == 1 && n.revision == snapshot_.revision) {
                    if (!revision_.load(std::memory_order_relaxed) ||
                        n.has_ipv4 != snapshot_.ipv4.has_value() || n.has_ipv6 != snapshot_.ipv6.has_value() ||
                        (n.has_ipv4 && !std::ranges::equal(n.ipv4, *snapshot_.ipv4)) ||
                        (n.has_ipv6 && !std::ranges::equal(n.ipv6, *snapshot_.ipv6))) {
                        fail();
                        return {};
                    }
                    return snapshot_;
                }
                if (result != 1 || n.revision < snapshot_.revision || !valid_network(n)) {
                    fail();
                    return {};
                }
                relay::MeshNetwork next{};
                next.revision = n.revision;
                if (n.has_ipv4) next.ipv4 = std::to_array(n.ipv4);
                if (n.has_ipv6) next.ipv6 = std::to_array(n.ipv6);
                snapshot_ = next;
                revision_.store(n.revision, std::memory_order_release);
                if (failed_.load(std::memory_order_acquire)) {
                    revision_.store(0, std::memory_order_release);
                    return {};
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
                relay::MeshWorkerBinding binding{id, relay::L3PortPool::kBegin, relay::L3PortPool::kEnd, ports_};
                if (profile_->datagram) {
                    binding.batch_context = this;
                    binding.send_batch = [](void* owner, std::size_t worker, std::uint64_t revision,
                                            std::span<relay::MeshPacket const> packets) {
                        return static_cast<Link*>(owner)->send_batch(worker, revision, packets);
                    };
                }
                return binding;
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

            auto send_batch(std::size_t worker, std::uint64_t revision, std::span<Packet const> packets)
                -> std::size_t {
                if (worker >= relay::L3PortPool::kUnowned || failed_.load(std::memory_order_acquire) ||
                    !revision || revision_.load(std::memory_order_acquire) != revision) return 0;
                std::array<relay::plugin::DatagramView, relay::L3Mux::send_batch_limit> views;
                if (packets.empty() || packets.size() > views.size()) return 0;
                for (std::size_t i = 0; i < packets.size(); ++i) {
                    auto packet = packets[i];
                    if (packet.empty() || packet.size() > mtu_) return 0;
                    views[i] = {packet.data(), packet.size()};
                }
                auto result = profile_->datagram->send_batch(cfg_, static_cast<std::uint32_t>(worker),
                                                             revision, views.data(), packets.size());
                if (result < 0 || static_cast<std::size_t>(result) > packets.size()) {
                    fail();
                    return 0;
                }
                return static_cast<std::size_t>(result);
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
                std::array<Packet, relay::mesh_receive_budget> packets;
                auto count = static_cast<std::size_t>(n);
                for (std::size_t i = 0; i < count; ++i) {
                    if (!lengths[i] || lengths[i] > mtu_) { fail(); return 0; }
                    packets[i] = Packet(data.data() + i * mtu_, lengths[i]);
                    if (!valid_packet(packets[i], network)) { fail(); return 0; }
                }
                return deliver(std::span(packets).first(count), &revision_);
            }
        };
    }
}

export namespace cli::plugin_endpoint {
    [[nodiscard]] auto prepare(relay::Server& server, std::string const& name, relay::plugin::EndpointProfiles& profiles, config::PluginEndpoint const& ep)
        -> std::expected<std::size_t, std::string> {
        auto mtu = ep.l3.mtu;
        if (mtu < 1280 || mtu > 1500) return std::unexpected("plugin endpoint MTU must be 1280..1500");
        auto profile = profiles.load(name, ep);
        if (!profile) return std::unexpected(std::move(profile.error()));
        auto link = pro::make_proxy_shared<relay::MeshLinkFacade, Link>(*profile, mtu);
        (void)link->network();
        if (link->failed()) return std::unexpected("plugin endpoint failed or returned an invalid network");
        auto const& api = *(*profile)->api->endpoint;
        auto status = api.size >= relay::plugin::status_size ? api.status : nullptr;
        auto exits = api.size >= relay::plugin::exits_size ? api.exits : nullptr;
        // The copied proxy owns the same Link (and therefore configuration).
        relay::EndpointMonitor monitor{name, [link, status, exits, cfg = (*profile)->configuration] {
            using namespace relay::plugin;
            relay::EndpointSnapshot result;
            if (!link->failed()) result.network = link->network();
            if (link->failed()) {
                result.network.reset();
                result.failed = true;
            } else if (status) {
                EndpointStatus data{status_abi, sizeof(EndpointStatus), 0, 0, 0};
                auto rc = status(cfg, result.network ? result.network->revision : 0, &data);
                if (rc == 1 && data.version == status_abi && data.size == sizeof(data)) {
                    if (data.flags & status_latency) result.latency_ms = data.latency_ms;
                    if (data.flags & status_peers) result.peers = data.peers;
                    result.pending = (data.flags & status_pending) != 0;
                    result.needs_login = (data.flags & status_login) != 0;
                } else result.reporting_error = rc != 0;
            }
            if (exits && !result.failed) {
                auto emit = [](void* ctx, char const* id, std::size_t size, int selected) noexcept -> int {
                    auto& row = *static_cast<relay::EndpointSnapshot*>(ctx);
                    try {
                        if (id && size && size <= 253 && config::valid_exit_node({id, size}) &&
                            (selected == 0 || (selected == 1 && row.selected_exit.empty()))) {
                            row.exits.emplace_back(id, size);
                            if (selected) row.selected_exit = row.exits.back();
                            return 0;
                        }
                    } catch (...) {}
                    row.reporting_error = true;
                    return -1;
                };
                int rc = exits(cfg, result.network ? result.network->revision : 0, emit, &result);
                if (rc != 1 || result.reporting_error) {
                    result.reporting_error |= rc != 0;
                    result.exits.clear();
                    result.selected_exit.clear();
                }
            }
            return result;
        }};
        using namespace relay::plugin;
        if (api.size >= command_size && api.actions) {
            for (auto [label, bit] : endpoint_actions)
                if (api.actions & bit) monitor.actions.emplace_back(label);
            monitor.command = [link, cfg = (*profile)->configuration, mask = api.actions, submit = api.command,
                               send_target = api.size >= target_size ? api.target_command : nullptr]
                (std::string_view action, std::uint64_t revision, std::string_view target) -> std::expected<void, std::string> {
                for (auto [label, bit] : endpoint_actions) {
                    if (!(bit & mask) || action != label) continue;
                    auto network = link->network();
                    if (link->failed()) return std::unexpected("endpoint-failed");
                    if (revision != (network ? network->revision : 0)) return std::unexpected("stale-network");
                    if ((bit & targeted) ? !config::valid_exit_node(target) : !target.empty())
                        return std::unexpected("invalid-target");
                    auto rc = (bit & targeted) ? send_target(cfg, bit, revision, target.data(), target.size())
                                               : submit(cfg, bit, revision);
                    switch (rc) {
                    case accepted: return {};
                    case busy: return std::unexpected("endpoint-busy");
                    case stale: return std::unexpected("stale-network");
                    case unavailable: return std::unexpected("action-unavailable");
                    default: return std::unexpected("endpoint-action-failed");
                    }
                }
                return std::unexpected("action-unavailable");
            };
        }
        auto const& runtime = (*profile)->parent ? (*profile)->parent : *profile;
        return server.add_mesh(std::move(link), mtu, std::move(monitor), runtime);
    }
}
