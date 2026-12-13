module relay;
import std;
import containers.flat_hash_map;
import proxy.v4;
import packet;
import tcp.send;
import tcp.receive;
import net.datagram_frame;
import net.stream_relay;
import platform.linux_random;
import capy;
import corosio;
import relay.l3_mux;
import :l3_tunnel;

namespace relay {
    namespace {
        using l3_detail::L3Tunnel;
        auto now_ms() noexcept -> std::uint64_t {
            return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
        }

        struct MeshHost : std::enable_shared_from_this<MeshHost> {
            MeshLink link;
            io::io_context& context;
            std::uint16_t mtu;
            std::optional<MeshWorkerBinding> binding;
            std::optional<std::uint64_t> revision;
            L3Mux mux;
            bool stopped=false, active=false;
            std::stop_source stop_source;

            MeshHost(MeshLink value, io::io_context& io, std::uint16_t limit)
                : link(std::move(value)), context(io), mtu(limit), binding(link->bind_worker()),
                  mux({false,{},false,{},mtu},
                    [](void* raw, std::span<std::uint8_t const> packet) {
                        auto& self=*static_cast<MeshHost*>(raw);
                        return self.binding && self.revision && !self.stopped &&
                            self.link->send(self.binding->worker_id,*self.revision,packet);
                    },this) {
                if (binding) { mux.set_port_range(binding->port_begin, binding->port_end); mux.set_port_pool(binding->port_pool, binding->worker_id); }
                else stopped = true;
            }
            ~MeshHost() {
                if (binding && link) { link->unbind_worker(binding->worker_id); binding.reset(); }
            }

            [[nodiscard]] auto usable() const noexcept -> bool { return !stopped && binding.has_value(); }
            auto stop() noexcept -> void {
                stopped=true;
                stop_source.request_stop();
                mux.reset_flows();
                revision.reset();
                if (binding && link) { link->unbind_worker(binding->worker_id); binding.reset(); }
            }
            auto refresh() -> void {
                auto next=link->network();
                if(!next) {
                    if(revision)mux.reset_flows();
                    revision.reset();
                    return;
                }
                if(revision==next->revision)return;
                mux.reset_flows();
                revision=next->revision;
                mux.set_endpoint({next->ipv4.has_value(),next->ipv4.value_or(std::array<std::uint8_t,4>{}),
                    next->ipv6.has_value(),next->ipv6.value_or(std::array<std::uint8_t,16>{}),mtu});
            }
            static auto drive(std::shared_ptr<MeshHost> self) -> capy::task<> {
                while(!self->stopped && !self->link->failed()) {
                    self->refresh();
                    auto now=now_ms();
                    if(self->binding && self->revision) {
                        for(unsigned i=0;i<32;++i) {
                            auto packet=self->link->receive(self->binding->worker_id,*self->revision);
                            if(!packet)break;
                            self->mux.on_ip_packet(*packet,now);
                        }
                        self->mux.tick(now);
                    }
                    auto [error]=co_await io::delay(std::chrono::milliseconds(3));
                    if(error)break;
                }
                self->stop();
                self->active=false;
            }
            auto ensure_started(Session& session,DnsSlot&,Clock::time_point deadline) -> capy::task<bool> {
                if (!active && !stopped) {
                    active=true;
                    auto self=shared_from_this();
                    try {
                        capy::run_async(context.get_executor(),stop_source.get_token(),[]() noexcept {},
                            [self](std::exception_ptr) noexcept {self->active=false;self->stop();})(drive(self));
                    } catch(...) {active=false;stop();co_return false;}
                }
                while(!stopped && !session.closed && !link->failed() && Clock::now()<deadline) {
                    refresh();
                    if(revision)co_return true;
                    auto [error]=co_await io::delay(std::chrono::milliseconds(10));
                    if(error)break;
                }
                co_return false;
            }
        };

        struct MeshProfile {
            MeshLink link;
            std::uint16_t mtu;
            WorkerEpoch workers_epoch{};
            std::mutex mutex;
            containers::FlatHashMap<io::io_context*,std::shared_ptr<MeshHost>> hosts;
            MeshProfile(MeshLink value,std::uint16_t limit):link(std::move(value)),mtu(limit) {}
        };
    }

    auto Server::add_mesh(MeshLink link, std::uint16_t mtu) -> std::expected<std::size_t,std::string> {
        if(!link || mtu<1280 || mtu>1500 || outbounds.size()>=max_tunnel_outbounds || !can_mutate_outbounds())
            return std::unexpected("invalid Tailscale outbound or routing state");
        auto profile=std::make_shared<MeshProfile>(std::move(link),mtu);
        TunnelFactory factory{
            [profile](Session& session,io::io_context& context,bool relay,TcpSocketOptions const*) -> pro::proxy<TunnelFacade> {
                auto host = cached_worker_weak<MeshHost>(profile->workers_epoch, profile->mutex, &context, 0, [&]() {
                    std::shared_ptr<MeshHost> cur;
                    if (auto found = profile->hosts.find(&context); found != profile->hosts.end()) cur = found->second;
                    if (cur && cur->usable()) return std::pair{std::move(cur), profile->workers_epoch.load_locked()};
                    auto candidate = std::make_shared<MeshHost>(profile->link, context, profile->mtu);
                    if (!candidate->usable()) return std::pair{std::move(candidate), profile->workers_epoch.load_locked()};
                    profile->hosts.insert_or_assign(&context, candidate);
                    return std::pair{std::move(candidate), profile->workers_epoch.bump()};
                }, [](MeshHost const& h) noexcept { return h.usable(); });
                return pro::make_proxy<TunnelFacade,L3Tunnel<MeshHost>>(session, std::move(host), 10000, relay);
            },
            10000
        };
        factory.self_detour = true;
        factory.stop_context=[profile](io::io_context& context) noexcept {
            std::lock_guard lock(profile->mutex);
            if(auto found=profile->hosts.find(&context);found!=profile->hosts.end()&&found->second){found->second->stop();profile->workers_epoch.bump();}
        };
        factory.quiesced_context=[profile](io::io_context& context) noexcept {
            std::lock_guard lock(profile->mutex);
            auto found=profile->hosts.find(&context);
            return found==profile->hosts.end() || !found->second || !found->second->active;
        };
        factory.finish_context=[profile](io::io_context& context) noexcept {
            std::lock_guard lock(profile->mutex);
            profile->hosts.erase(&context);
            profile->workers_epoch.bump();
        };
        auto index=outbounds.size()+2;
        outbounds.push_back(std::move(factory));
        return index;
    }
}
