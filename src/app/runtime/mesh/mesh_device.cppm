module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.mesh_device;
import std;
import capy;
import config.endpoint_types;
import corosio;
import cli.mesh_bootstrap;
import cli.mesh_endpoint;
import cli.mesh_http;
import cli.mesh_link;
import cli.mesh_pkt_wait;
import cli.mesh_prepare;
import cli.mesh_registry;
import cli.mesh_state;
import cli.svc_json;
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
import cli.mesh_system_link;
#endif
import net.udp_socket;
import net.datagram_driver;
import platform.udp_batch;
import platform.socket_options;
import platform.platform_defaults;
import relay;
#ifdef MCPP_FEATURE_MESH_QUIC
import relay.plugin;
import tls.profiles;
#endif

export namespace cli::mesh_endpoint::driver {
    namespace io=::corosio;
    namespace ip=relay::endpoints::ip_detail;
    using Clock=std::chrono::steady_clock;
    using Time=Clock::time_point;
    using Wake=capy::BoundWake<io::io_context>;
    using Task=capy::task<capy::results<>>;
    using Prepared=prepare_detail::PreparedEndpoint;
    inline auto stamp(auto time) noexcept -> std::uint64_t {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(time.time_since_epoch()).count();
    }
    inline auto now() noexcept -> std::uint64_t { return stamp(Clock::now()); }
    inline auto time_point(std::uint64_t ns) noexcept -> Time {
        if (ns>std::uint64_t(std::numeric_limits<std::int64_t>::max())) return Time::max();
        return Time(std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(ns)));
    }
    inline auto address(net::UdpEndpoint const& ep) noexcept -> nx_socket_address {
        nx_socket_address result{.ip={.family=ep.family},.port=ep.port};
        std::ranges::copy(ep.address,result.ip.bytes);
        return result;
    }
    inline auto endpoint(nx_socket_address const& ep) noexcept -> net::UdpEndpoint {
        return {ep.ip.family,std::to_array(ep.ip.bytes),ep.port};
    }

    // Both address families use the same protected, dual-stack socket. Its
    // mapped IPv4 addresses must have the same representation as UdpSocket.
    namespace udp {
        namespace wire=net::datagram_detail;
        static_assert(platform::kUdpBatchMax>=NX_UDP_BATCH_MAX);
        struct Access {
            net::UdpSocket* socket{};
        };
        inline auto receive(void* context,nx_udp_received* out,std::uint8_t* data,
                            std::size_t stride,std::size_t count) noexcept -> int {
            if (!context || !out || !data || !stride || stride>65535 || !count || count>NX_UDP_BATCH_MAX) return -1;
            auto* socket=static_cast<Access*>(context)->socket;
            if (!socket) return 0;
            std::array<platform::UdpRecvSlot,NX_UDP_BATCH_MAX> slots;
            for (std::size_t i=0;i<count;++i) {
                slots[i].data=data+i*stride;
                slots[i].capacity=stride;
            }
            auto received=platform::recv_udp_batch(socket->native_handle(),std::span(slots).first(count));
            if (!received) return ip::transient(received.error()) ? 0 : -1;
            for (std::size_t i=0;i<*received;++i) {
                auto const& slot=slots[i];
                out[i]={{},stride+1};
                if (slot.truncated || slot.received>stride) continue;
                auto ep=wire::decode_udp_peer(&slot.peer,slot.peer_len);
                if (!ep || !ep->is_v6()) continue;
                auto v6=ep->address().to_v6();
                if (v6.scope_id()) continue;
                auto& peer=out[i].peer;
                peer.port=ep->port();
                if (v6.is_v4_mapped()) {
                    peer.ip.family=4;
                    std::ranges::copy(v6.to_v4().to_bytes(),peer.ip.bytes);
                } else {
                    peer.ip.family=6;
                    std::ranges::copy(v6.to_bytes(),peer.ip.bytes);
                }
                out[i].length=slot.received;
            }
            return static_cast<int>(*received);
        }

        inline auto send(void* context,nx_ip_datagram const* packets,std::size_t count) noexcept -> int {
            if (!context || !packets || !count || count>NX_UDP_BATCH_MAX) return -1;
            auto* socket=static_cast<Access*>(context)->socket;
            if (!socket) return 0;
            std::array<wire::SockAddrStorage,NX_UDP_BATCH_MAX> peers;
            std::array<platform::UdpSendSlot,NX_UDP_BATCH_MAX> slots;
            for (std::size_t i=0;i<count;++i) {
                auto const& item=packets[i];
                auto const& peer=item.peer;
                if (!peer.port || peer.scope_id || (!item.data && item.length)) return -1;
                auto bytes=std::to_array(peer.ip.bytes);
                if (peer.ip.family==4) {
                    if (item.length>65507 || std::ranges::any_of(std::span(bytes).subspan(4),[](auto b){return b!=0;}))
                        return -1;
                    std::copy_n(peer.ip.bytes,4,bytes.begin()+12);
                    std::fill_n(bytes.begin(),4,0);
                    bytes[10]=bytes[11]=255;
                } else if (peer.ip.family!=6 || item.length>65527) return -1;
                auto length=wire::endpoint_to_sockaddr({io::ipv6_address(bytes),peer.port},peers[i]);
                if (!length) return -1;
                auto& slot=slots[i];
                slot={reinterpret_cast<decltype(slot.peer)>(&peers[i]),length,item.data,item.length};
            }
            auto sent=platform::send_udp_batch(socket->native_handle(),std::span(slots).first(count));
            if (!sent) return ip::transient(sent.error()) ? 0 : -1;
            return static_cast<int>(*sent);
        }
    }

    // The endpoint owner supplies exactly one link for this generation.
    struct Link {
        UserspaceLink* userspace{};
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
        SystemLink* system{};
#endif
    };

    class DeviceHost {
        friend struct ip::Callbacks<DeviceHost>;
        std::uint64_t generation;
        Prepared& prepared_;
        EndpointServices& services_;
        Link link_;
        std::uint64_t last_revision{},revision{};
        bool submitting{},udp_paused_{},ready_logged_{};
        std::string login_url_;
#ifdef MCPP_FEATURE_MESH_QUIC
        struct QuicSlot {
            std::uint64_t id{};
            std::unique_ptr<relay::plugin::MeshQuicConnection> connection;
        };
        std::array<QuicSlot,4> quic_;
        std::uint64_t next_quic_=1;
        bool stepping_quic_=false;

        auto create_quic(std::size_t profile,nx_socket_address const* peer,nx_option_text name,nx_option_text alpn,
                         nx_option_text role,std::uint32_t handshake_ms,nx_quic_event event,void* user) -> std::uint64_t {
            if (stopped || stepping_quic_ || !access_.socket || !next_quic_ || !peer || !peer->port || !alpn.data ||
                !alpn.size || alpn.size>255 || view(alpn).contains('\0') || !handshake_ms || handshake_ms>60000)
                return 0;
            auto const& detours=prepared_.config->channel_detours;
            auto route=std::ranges::find(detours, view(role), [](auto const& item) -> std::string_view {
                return item.role;
            });
            if (route!=detours.end() && route->index.value_or(0)>=2) return 0;
            auto slot=std::ranges::find(quic_,std::uint64_t{0},&QuicSlot::id);
            if (slot==quic_.end()) return 0;
            auto local=mesh_.local;
            if (local.ip.family!=peer->ip.family) {
                if (peer->ip.family!=4 || local.ip.family!=6 ||
                    std::ranges::any_of(local.ip.bytes,[](auto octet){return octet!=0;})) return 0;
                local.ip.family=4;
            }
            if (profile!=SIZE_MAX && (profile>=prepared_.profiles.size() || name.size)) return 0;
            auto trust=prepared_.profiles[profile==SIZE_MAX ? 0 : profile];
            if (profile==SIZE_MAX) {
                if (!name.size || !name.data || name.size>253 || view(name).contains('\0')) return 0;
                trust.server_name=view(name);
            }
            trust.alpn.assign(1,std::string(view(alpn)));
            auto connection=relay::plugin::MeshQuicConnection::create(std::move(trust),local,*peer,handshake_ms,event,user);
            if (!connection) return 0;
            slot->connection=std::move(connection);
            return slot->id=next_quic_++;
        }

        auto install_quic() noexcept -> void {
            if (binding.flags&NX_IP_DETOUR) return;
            static constexpr nx_mesh_quic_v1 api{
                NX_MESH_QUIC_ABI,sizeof(nx_mesh_quic_v1),
                [](void* c,std::size_t profile,nx_socket_address const* peer,nx_option_text name,nx_option_text alpn,
                   nx_option_text role,std::uint32_t handshake_ms,nx_quic_event event,void* user) noexcept -> std::uint64_t {
                    try { return owner(c).create_quic(profile,peer,name,alpn,role,handshake_ms,event,user); }
                    catch (...) { return 0; }
                },
                [](void* c,std::uint64_t id,nx_quic_op* ops,std::size_t count,std::uint32_t* delay) noexcept -> int {
                    auto& self=owner(c);
                    if (!id || self.stopped || self.stepping_quic_ || !delay || (count && !ops)) return 0;
                    auto slot=std::ranges::find(self.quic_,id,&QuicSlot::id);
                    if (slot==self.quic_.end()) return 0;
                    self.stepping_quic_=true;
                    auto ok=slot->connection->step({ops,count},*delay);
                    self.stepping_quic_=false;
                    return ok;
                },
                [](void* c,std::uint64_t id) noexcept -> int {
                    auto& self=owner(c);
                    if (!id || self.stepping_quic_) return 0;
                    auto slot=std::ranges::find(self.quic_,id,&QuicSlot::id);
                    if (slot==self.quic_.end()) return 0;
                    *slot={};
                    return 1;
                },
            };
            mesh_.quic=&api;
        }
#endif
        auto report_ready(std::string_view device) -> void {
            if (std::exchange(ready_logged_,true)) return;
            std::cerr << std::format("Mesh endpoint {} ready on {} port {}\n",
                services_.tag(),device,prepared_.bound.port);
        }
        auto login(std::string_view url) -> void {
            if (url==login_url_ || std::ranges::any_of(url,[](unsigned char c){return c<32 || c==127;})) return;
            login_url_=url;
            if (url.empty()) return;
            if constexpr (platform::host_os_name() == "android")
                std::cerr << std::format("Mesh endpoint {} requires login\n",services_.tag());
            else
                std::cerr << std::format("Mesh endpoint {} requires login at {}\n",services_.tag(),url);
        }
        nx_mesh_host_v1 mesh_{};
        udp::Access access_{};
        nx_udp_batch_v1 udp_batch_{};
        nx_extension extension_{};
        nx_ip_host_v1 host_{};

        static auto owner(void* p) noexcept -> DeviceHost& { return *static_cast<DeviceHost*>(p); }
        auto live(std::uint64_t epoch,bool withdrawing=false) const noexcept -> bool {
            // stop() may publish a final withdrawal before releasing its workers.
            return generation==epoch && (withdrawing || (!failed && !stopped));
        }
        auto notify() noexcept -> void { waiter.notify(); }
        auto fail() noexcept -> void { failed=true; notify(); }
        auto withdraw() noexcept -> void {
            revision=0;
            ready_logged_=false;
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (link_.system) return link_.system->withdraw();
#endif
            link_.userspace->withdraw();
        }
        auto publish(nx_ip_network const& network) -> int {
            if (network.flags&NX_IP_WITHDRAWN) {
                withdraw();
                return 0;
            }
            ip::Lease lease;
            if (!lease.assign(network,prepared_.config->system,prepared_.config->mtu)) return -1;
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (link_.system) {
                if (!link_.system->publish(std::move(lease.network),prepared_.config->interface)) return -1;
            } else
#endif
            {
                auto next=lease.snapshot();
                if (network.address_count!=std::size_t(next.ipv4.has_value())+next.ipv6.has_value()) return -1;
                link_.userspace->publish(next);
                report_ready("userspace");
            }
            revision=network.revision;
            return 0;
        }
        auto receive(std::span<nx_ip_packet const> packets) -> int {
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (link_.system) return link_.system->receive(packets);
#endif
            return link_.userspace->receive(revision,packets);
        }
        auto pump(std::uint64_t current) -> int {
            struct Guard {
                bool& active;
                ~Guard() { active=false; }
            } guard{submitting};
            submitting=true;
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (link_.system) return link_.system->pump(binding,worker,revision,current);
#endif
            return link_.userspace->pump(binding,worker,current);
        }
        auto initialize_host() -> void {
            mesh_={
                .version=NX_MESH_HOST_ABI,.size=sizeof(nx_mesh_host_v1),.local=address(prepared_.bound),
                .http=&http_client::api,
                .send_udp=[](void* c,nx_ip_datagram const* packet) -> int {
                    auto* socket=owner(c).access_.socket;
                    if (!socket) return 0;
                    auto result=socket->send(endpoint(packet->peer),{packet->data,packet->length});
                    return result ? 1 : ip::transient(result.error()) ? 0 : -1;
                },
                .receive_udp=[](void* c,nx_socket_address* ep,std::uint8_t* data,std::size_t n,std::size_t* size) -> int {
                    auto* socket=owner(c).access_.socket;
                    if (!socket) return 0;
                    auto result=socket->receive({data,n});
                    if (!result) return ip::transient(result.error()) ? 0 : -1;
                    if (!*result) return 0;
                    *ep=address((*result)->source);
                    *size=(*result)->valid ? (*result)->size : n+1;
                    return 1;
                },
                .signal=[](void* c,std::size_t index) {
                    auto& wakes=owner(c).wakes;
                    if (index<wakes.size()) (void)wakes[index]->notify();
                },
                .metadata_changed=[](void*) {
                    registry_epoch_detail::bump_metadata_epoch_only();
                    registry_epoch_detail::notify_metadata_change();
                },
                .pause_udp=[](void* c,int paused) { owner(c).udp_paused_=paused!=0; },
                .login=[](void* c,nx_option_text url) noexcept {
                    try { owner(c).login(view(url)); } catch (...) { owner(c).fail(); }
                },
                .capabilities=NX_MESH_HOST_TLS_H2|NX_MESH_HOST_WEBSOCKET,
                .json=cli::service_json::json_fields,
            };
#ifdef MCPP_FEATURE_MESH_QUIC
            install_quic();
#endif
            if constexpr (platform::host_os_name()=="linux" || platform::host_os_name()=="android") {
                udp_batch_={NX_UDP_BATCH_ABI,sizeof(nx_udp_batch_v1),&access_,udp::send,udp::receive};
                mesh_.udp_batch=&udp_batch_;
            }
            if (prepared_.state) {
                static constexpr nx_mesh_state_host_v1 state{
                    NX_MESH_STATE_ABI,sizeof(nx_mesh_state_host_v1),
                    [](void* c,nx_key_view bytes) noexcept {
                        auto& host=owner(c);
                        return host.stopped ? std::uint64_t{} : host.prepared_.state->submit(bytes);
                    },
                    [](void* c,std::uint64_t ticket) noexcept { return owner(c).prepared_.state->result(ticket); },
                };
                mesh_.state=&state;
            }
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (link_.system) {
                mesh_.reachable=[](void* c,nx_ip_address const* ip) noexcept {
                    return ip ? owner(c).link_.system->reachable(*ip) : -1;
                };
                mesh_.underlay_revision=[](void* c) noexcept { return owner(c).link_.system->underlay_version(); };
                mesh_.extra_routes=[](void* c,nx_ip_prefix const* optional,std::size_t n,
                                      nx_ip_prefix const* lan,std::size_t m) noexcept {
                    auto& d=owner(c);
                    try { return d.link_.system->stage_routes(optional,n,lan,m); }
                    catch (...) { d.fail(); return -1; }
                };
            }
#endif
            extension_={NX_MESH_HOST_EXTENSION,&mesh_};
            host_=ip::Callbacks<DeviceHost>::bind({
                .flags=binding.flags,.context=this,.deadline_ms=UINT64_MAX,
                .mtu=prepared_.config->mtu,.extensions=&extension_,.extension_count=1});
        }
    public:
        Binding& binding;
        void* worker{};
        bool failed=false,stopped=false;
        PktWaiter waiter;
        std::vector<std::shared_ptr<Wake>> wakes;
        DeviceHost(Prepared& prepared,EndpointServices& svc,Link link,std::uint64_t gen)
            : generation(gen),prepared_(prepared),services_(svc),link_(link),binding(*prepared.binding) {}
        ~DeviceHost() {
            if (prepared_.state) prepared_.state->set_wake(nullptr,nullptr);
            if (link_.userspace) link_.userspace->set_wake(nullptr,nullptr);
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (link_.system) link_.system->detach();
#endif
            if (worker) {
                if (!stopped) stop();
                binding.ip->destroy(worker);
            }
            for (auto& wake:wakes) wake->close();
            waiter.close();
        }
        auto start(io::io_context& context) -> bool {
            if (!prepared_.config->system && !link_.userspace) return false;
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (prepared_.config->system != (link_.system != nullptr) || (link_.system && link_.userspace))
                return false;
#else
            if (prepared_.config->system) return false;
#endif
            waiter.init(context);
            if (prepared_.state) prepared_.state->set_wake([](void* p) noexcept {owner(p).waiter.notify();},this);
            wakes.reserve(binding.mesh->channel_count);
            for (std::size_t i=0;i<binding.mesh->channel_count;++i) {
                auto& wake=wakes.emplace_back(std::make_shared<Wake>());
                wake->attach(context);
            }
            initialize_host();
            if (prepared_.config->tcp_options.binding.protect_path.empty()) enable_udp();
            worker=binding.ip->create(binding.configuration,&host_,generation);
            if (!worker) return false;
            services_.bind(prepared_.binding);
            services_.set_packet_wake(this,[](void* c) noexcept {owner(c).waiter.notify();});
            if (link_.userspace)
                link_.userspace->set_wake([](void* p) noexcept {owner(p).waiter.notify();},this);
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            else link_.system->attach(context,wakes.size(),[](void* p) noexcept {
                auto& d=owner(p);
                d.waiter.notify();
                d.link_.system->notify();
            },this);
#endif
            return true;
        }
        // The socket becomes reachable only after the asynchronous VPN
        // protection step. A replacement worker starts with a fresh gate.
        auto enable_udp() noexcept -> void { access_.socket=&prepared_.socket; }
        auto stop() noexcept -> void {
            if (std::exchange(stopped,true)) return;
            services_.set_packet_wake(nullptr,nullptr);
            if (worker) binding.ip->stop(worker);
#ifdef MCPP_FEATURE_MESH_QUIC
            for (auto& slot:quic_) slot={};
#endif
            access_.socket=nullptr;
            // A retiring plugin need not publish a final withdrawal. Do not
            // let its queued traffic or leases escape into the next worker.
            if (revision) withdraw();
            waiter.cancel();
            for (auto& wake:wakes) (void)wake->notify();
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (link_.system) link_.system->notify(true);
#endif
        }
        auto protect(std::size_t slot,std::vector<io::endpoint>& eps,Time deadline) -> capy::task<bool> {
            if (stopped || failed) co_return false;
            std::vector<nx_socket_address> addresses;
            addresses.reserve(eps.size());
            for (auto const& ep:eps) addresses.push_back(address(bootstrap_detail::from_corosio_endpoint(ep)));
            if (binding.mesh->protect(worker,addresses.data(),addresses.size())) co_return false;
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
            if (link_.system) co_return co_await link_.system->protect(slot,eps,deadline,stopped,failed);
#else
            (void)slot;
            (void)deadline;
#endif
            co_return !eps.empty();
        }
        auto packets(io::io_context& context) -> Task {
            unsigned turns=0;
            while (!stopped && !failed) {
                std::uint64_t next{};
                auto current=now();
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
                if (auto* system=link_.system) {
                    if (!system->sync()) { failed=true; break; }
                    if (revision && system->device().empty()) {
                        if (!co_await waiter.wait(context,platform::kInvalidSocketHandle,-1,system->deadline())) break;
                        continue;
                    }
                    if (revision) report_ready(system->device());
                }
#endif
                if (binding.ip->poll(worker,current,stamp(std::chrono::system_clock::now()),&next)) {
                    failed=true;
                    break;
                }
                auto sent=pump(current);
                if (sent<0) { failed=true; break; }
                if (sent || next<=current) {
                    if (++turns==32) { turns=0; co_await capy::yield_to_executor(); }
                    continue;
                }
                turns=0;
                auto socket=revision && !udp_paused_ ? prepared_.socket.socket_handle() : platform::kInvalidSocketHandle;
                auto until=time_point(next);
                int fd=-1;
                std::uint64_t tun_generation=0;
#ifdef MCPP_FEATURE_MESH_SYSTEM_TUN
                if (auto* system=link_.system) {
                    std::tie(fd,tun_generation)=system->descriptor();
                    until=std::min(until,system->deadline());
                }
#endif
                if (!co_await waiter.wait(context,socket,fd,until,tun_generation)) break;
            }
            co_return capy::results<>{};
        }
    };
}
