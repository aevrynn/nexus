module relay;
import std;
import relay.plugin;
import containers.flat_hash_map;
import containers.flat_hash_set;
import proxy.v4;
import capy;
import corosio;
import relay.l3_mux;
import :l3_tunnel;

namespace relay {
    namespace {
        using l3_detail::L3Tunnel;
        struct MeshHost : std::enable_shared_from_this<MeshHost> {
            MeshLink link;
            io::io_context& context;
            std::uint16_t mtu;
            std::shared_ptr<capy::BoundWake<io::io_context>> wake = std::make_shared<capy::BoundWake<io::io_context>>();
            capy::async_event ready_event;
            std::optional<MeshWorkerBinding> binding;
            std::optional<std::uint64_t> revision;
            L3Mux mux;
            bool stopped=false, loop_active=false, in_drive=false;
            std::stop_source stop_source;

            static auto on_mesh_wake(void* ctx) noexcept -> void {
                (void)static_cast<capy::BoundWake<io::io_context>*>(ctx)->notify();
            }

            MeshHost(MeshLink value, io::io_context& io, std::uint16_t limit)
                : link(std::move(value)), context(io), mtu(limit),
                  mux({false,{},false,{},mtu},
                    [](void* raw, std::span<std::uint8_t const> packet) {
                        auto& self=*static_cast<MeshHost*>(raw);
                        if (!self.binding || !self.revision || self.stopped) return false;
                        auto sent = self.link->send(self.binding->worker_id, *self.revision, packet);
                        // flush_tx records ACK/retry deadlines after the send
                        // callback. Re-evaluate them on the executor afterwards.
                        if (!self.in_drive && packet.size() >= 20 && !self.wake->event().is_set()) {
                            // L3Mux emits plain IPv4/IPv6 headers. UDP creates no
                            // TCP timer and needs no additional drain on send.
                            auto protocol = (packet[0] >> 4) == 4 ? packet[9] : packet[6];
                            if (protocol == 6) self.wake->event().set();
                        }
                        return sent;
                    },this) {
                wake->attach(context);
                binding = link->bind_worker(&MeshHost::on_mesh_wake, wake.get());
                if (!binding) { wake->close(); stopped = true; return; }
                mux.set_port_range(binding->port_begin, binding->port_end);
                mux.set_port_pool(binding->port_pool, binding->worker_id);
                if (binding->send_batch) mux.set_batch_sender(&MeshHost::send_batch);
            }

            static auto send_batch(void* raw, std::span<MeshPacket const> packets) -> std::size_t {
                auto& self = *static_cast<MeshHost*>(raw);
                if (!self.binding || !self.revision || self.stopped) return 0;
                auto const& binding = *self.binding;
                auto accepted = binding.send_batch(binding.batch_context, binding.worker_id, *self.revision, packets);
                if (!self.in_drive && !self.wake->event().is_set()) self.wake->event().set();
                return accepted;
            }
            ~MeshHost() {
                if (binding && link) { link->unbind_worker(binding->worker_id); binding.reset(); }
                wake->close();
            }

            [[nodiscard]] auto usable() const noexcept -> bool { return !stopped && binding.has_value(); }
            auto stop() noexcept -> void {
                stopped=true;
                stop_source.request_stop();
                mux.reset_flows();
                revision.reset();
                if (binding && link) { link->unbind_worker(binding->worker_id); binding.reset(); }
                wake->event().set();
                ready_event.set();
                wake->close();
            }
            auto refresh() -> void {
                auto next=link->network();
                if(!next) {
                    if (revision) {
                        mux.reset_flows();
                        ready_event.clear();
                    }
                    revision.reset();
                    return;
                }
                if(revision==next->revision)return;
                mux.reset_flows();
                revision=next->revision;
                mux.set_endpoint({next->ipv4.has_value(),next->ipv4.value_or(std::array<std::uint8_t,4>{}),
                    next->ipv6.has_value(),next->ipv6.value_or(std::array<std::uint8_t,16>{}),mtu});
                ready_event.set();
            }
            static auto drive(std::shared_ptr<MeshHost> self) -> capy::task<> {
                while(!self->stopped && !self->link->failed()) {
                    self->in_drive = true;
                    self->wake->event().clear();
                    self->refresh();
                    auto const started = Clock::now();
                    auto const now = static_cast<std::uint64_t>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(started.time_since_epoch()).count());
                    std::size_t drained = 0;
                    if(self->binding && self->revision) {
                        auto revision = *self->revision;
                        auto deliver = [&](std::span<MeshPacket const> packets, std::atomic<std::uint64_t> const* live) {
                            std::size_t count = 0;
                            for (auto packet : packets) {
                                if (self->stopped || live->load(std::memory_order_acquire) != revision) break;
                                self->mux.on_ip_packet(packet, now, L3Mux::ReceiveMode::batched);
                                ++count;
                            }
                            return count;
                        };
                        drained = self->link->drain(self->binding->worker_id, revision, deliver);
                        self->mux.tick(now);
                    }
                    if (drained == mesh_receive_budget) {
                        self->in_drive = false;
                        co_await capy::yield_to_executor();
                        continue;
                    }
                    auto next_ms = self->mux.next_tick_ms(now);
                    self->in_drive = false;
                    if (self->stopped || self->link->failed()) break;
                    if (next_ms) {
                        auto const wait_ms = *next_ms > now ? (*next_ms - now) : 1u;
                        auto [error]=co_await io::timeout(self->wake->event().wait(), started + std::chrono::milliseconds(wait_ms));
                        if(error && error != capy::cond::timeout)break;
                    } else {
                        auto [error]=co_await self->wake->event().wait();
                        if(error)break;
                    }
                }
                self->stop();
                self->loop_active=false;
            }
            auto ensure_started(Session& session,DnsSlot&,Clock::time_point deadline) -> capy::task<bool> {
                if (!loop_active && !stopped) {
                    loop_active=true;
                    auto self=shared_from_this();
                    try {
                        capy::run_async(context.get_executor(),stop_source.get_token(),[]() noexcept {},
                            [self](std::exception_ptr) noexcept {self->loop_active=false;self->stop();})(drive(self));
                    } catch(...) {loop_active=false;stop();co_return false;}
                }
                while(!stopped && !session.closed && !link->failed() && Clock::now()<deadline) {
                    refresh();
                    if(revision)co_return true;
                    ready_event.clear();
                    if (revision || stopped || link->failed()) continue;
                    auto [error]=co_await io::timeout(ready_event.wait(), deadline);
                    if(error)break;
                }
                co_return false;
            }
        };

        struct MeshProfile {
            MeshLink link;
            std::uint16_t mtu;
            WorkerEpoch hosts_epoch{};
            std::mutex mutex;
            containers::FlatHashMap<io::io_context*,std::shared_ptr<MeshHost>> hosts;
            std::vector<std::pair<io::io_context*,std::shared_ptr<MeshHost>>> retired;
            containers::FlatHashSet<io::io_context*> stopped_contexts;
            MeshProfile(MeshLink value,std::uint16_t limit):link(std::move(value)),mtu(limit) {}
        };
    }

    auto Server::add_mesh(MeshLink link, std::uint16_t mtu, EndpointMonitor monitor, plugin::Handle runtime) -> std::expected<std::size_t,std::string> {
        if(!link || mtu<1280 || mtu>1500 || !can_mutate_outbounds())
            return std::unexpected("invalid mesh endpoint or routing state");
        auto profile=std::make_shared<MeshProfile>(std::move(link),mtu);
        TunnelFactory factory{
            [profile](Session& session,io::io_context& context,bool relay,TcpSocketOptions const*) -> pro::proxy<TunnelFacade> {
                auto host = l3_detail::get_or_create_l3_host<MeshHost>(*profile, context, [&] {
                    return std::make_shared<MeshHost>(profile->link, context, profile->mtu);
                });
                return host ? pro::make_proxy<TunnelFacade,L3Tunnel>(session, std::move(host), 10000, relay) : pro::proxy<TunnelFacade>{};
            },
            10000
        };
        factory.plugin_profile = std::move(runtime);
        factory.self_detour = true;
        factory.network_change = [profile](std::uint64_t previous, std::uint64_t current) noexcept {
            profile->link->request_network_change(previous, current);
        };
        l3_detail::attach_l3_factory_lifecycle(factory, profile);
        auto index=outbounds.size()+2;
        if (monitor.snapshot) endpoint_monitors.push_back(std::move(monitor));
        outbounds.push_back(std::move(factory));
        return index;
    }
}
