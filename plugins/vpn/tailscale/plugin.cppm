module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.tailscale;
import std;
import plugin.tailscale.config;
import plugin.tailscale.connection;
import plugin.tailscale.control;
import plugin.tailscale.derp;
import plugin.tailscale.device;
import plugin.tailscale.http;
import plugin.tailscale.management;
import plugin.tailscale.map_session;
import plugin.tailscale.paths;
import plugin.tailscale.services;

namespace tailscale {
    inline constexpr nx_option_text dial_roles[]{{"control",7},{"relay",5}};
    class Worker {
        struct Reservation {
            Config& owner;
            ~Reservation() { owner.in_use.clear(std::memory_order_release); }
        } reservation_;
        Config& config_;
        Channel control_;
        Device device_;
        Paths paths_;
        ControlAuthority authority_{};
        std::optional<control::ControlPublic> discovered_;
        std::optional<ControlConnection> connection_;
        std::uint64_t retry_at_{};
        bool stopped_{},failed_{},closing_{};

        auto release_control(std::uint64_t now) -> void {
            control_.active=false;
            if (connection_) {
                failed_|=connection_->failed();
                if (connection_->discovered) {
                    discovered_=connection_->discovered;
                    connection_.reset();
                    return;
                }
            }
            // Revoke every view before freeing the Map stream it borrows.
            if (!closing_) paths_.revoke();
            connection_.reset();
            discovered_.reset();
            retry_at_=now+std::uint64_t(wire::retry(&authority_.recovery,0))*1'000'000;
            if (failed_) control_.ip.fail(control_.ip.context,generation);
        }
    public:
        std::uint64_t generation;
        Worker(Config& config,nx_ip_host_v1 const& host,nx_mesh_host_v1 const& mesh,std::uint64_t gen)
            : reservation_{config},config_(config),control_{host,mesh,control_slot},
              device_(config.services,host,mesh,gen,config.device,config.identity->device.view(),&config.paths),
              paths_(config,device_,host,mesh),generation(gen) {}
        ~Worker() { stop(); }
        Worker(Worker const&)=delete;
        auto operator=(Worker const&) -> Worker& = delete;
        auto open() -> bool { return device_.open(); }
        auto stop() -> void {
            if (std::exchange(stopped_,true)) return;
            control_.cancel();
            paths_.revoke();
            connection_.reset();
        }
        auto plan(std::size_t slot,std::uint64_t now,Plan& plan) -> int {
            if (slot>=channel_count || stopped_ || failed_) return -1;
            ParseScope parse(config_.services.keys);
            plan={.deadline_ns=never};
            if (slot!=control_slot) {
                auto result=paths_.plan(slot,now,plan);
                if (result>0 && slot==relay_slot) plan.dial_role=dial_roles[1];
                return result;
            }
            if (now<retry_at_) { plan.deadline_ns=retry_at_; return 0; }
            closing_=false;
            control_.start(discovered_ ? control_.deadline : now+10*second);
            plan={.generation=control_.generation,.deadline_ns=control_.deadline,
                  .flags=config_.url.use_tls ? NX_MESH_TLS : NX_MESH_STREAM,
                  .host=text(config_.host),.server_name=text(config_.server_name),.port=config_.port,
                  .output_capacity=4096,.dial_role=dial_roles[0]};
            if (auto ip=address(config_.host,config_.port)) plan.first=to_socket(*ip);
            return 1;
        }
        auto event(Event& event) -> int {
            if (event.slot>=channel_count || stopped_ || failed_) return NX_MESH_CLOSE;
            ParseScope parse(config_.services.keys);
            if (event.slot!=control_slot) return paths_.event(event);
            if (event.generation!=control_.generation || !control_.active) return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_RELEASED) {
                release_control(event.now_ns);
                return NX_MESH_IDLE;
            }
            if (closing_) return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_CONNECTED) {
                connection_.emplace(config_,device_,control_,authority_,config_.pin ? config_.pin : discovered_,event.now_ns);
                return NX_MESH_IDLE;
            }
            if (!connection_) return NX_MESH_CLOSE;
            auto result=connection_->event(event,[&](map_session::State const& state,std::uint64_t installed) {
                auto ok=paths_.install(state,installed);
                if (ok) control_.ip.wake(control_.ip.context,generation);
                return ok;
            });
            event.deadline_ns=connection_->deadline();
            if (result==NX_MESH_CLOSE && !connection_->discovered) {
                // Deny stale traffic immediately, including while the host
                // is cancelling the other half of the encrypted channel.
                closing_=true;
                paths_.revoke();
            }
            return result;
        }
        auto protect(std::span<nx_socket_address const> addresses) -> int {
            ParseScope parse(config_.services.keys);
            if (stopped_ || failed_) return -1;
            return device_.protect(addresses) ? 0 : -1;
        }
        auto send(std::size_t index,std::uint64_t revision,nx_ip_packet const* packets,std::size_t count,
                  std::uint64_t now) -> int {
            if (stopped_ || failed_ || (count && !packets) || count>std::numeric_limits<int>::max()) return -1;
            for (std::size_t i=0;i<count;++i) {
                auto const& packet=packets[i];
                if (!packet.data || !packet.length || (packet.data[0]>>4)!=packet.family)
                    return i ? static_cast<int>(i) : -1;
                auto result=device_.send({packet.data,packet.length},index,revision,point(now));
                if (result==Device::SendResult::blocked) return static_cast<int>(i);
            }
            return static_cast<int>(count);
        }
        auto poll(std::uint64_t now,std::uint64_t unix_ns,std::uint64_t& next) -> int {
            ParseScope parse(config_.services.keys);
            auto mapping=device_.mapping();
            if (stopped_ || failed_ || !device_.poll(now,unix_ns,next)) return -1;
            paths_.update();
            if (connection_ && mapping!=device_.mapping()) control_.wake();
            return 0;
        }
    };

    auto descriptor() noexcept -> nx_protocol_v4 const*;
    auto prepare(Keys const* keys,nx_options_v1 const* options,std::uint32_t flags) -> void* {
        if (!nx_key_services_valid(keys) || !nx_options_valid(options) ||
            (flags&~(NX_IP_SYSTEM|NX_IP_DETOUR|NX_IP_HAS_TLS)) ||
            keys->host->size<offsetof(nx_host_v1,dependency)+sizeof(keys->host->dependency) ||
            !keys->host->dependency) return nullptr;
        auto* dependency=keys->host->dependency(descriptor(),"wireguard",NX_ENDPOINT);
        auto* api=static_cast<PortApi const*>(nx_protocol_extension(dependency,NX_WIREGUARD_EXTENSION,NX_WIREGUARD_PORT_ABI));
        if (!nx_wireguard_valid(api)) return nullptr;
        auto* batch=static_cast<nx_wireguard_batch_v1 const*>(
            nx_protocol_extension(dependency,NX_WIREGUARD_BATCH_EXTENSION,NX_WIREGUARD_BATCH_ABI));
        ParseScope scope(*keys);
        auto config=std::make_unique<Config>(Services{*keys,*api,nx_wireguard_batch_valid(batch) ? batch : nullptr},flags);
        if (!config->read(*options)) return nullptr;
        return config.release();
    }
    auto mesh_host(nx_ip_host_v1 const& host) -> nx_mesh_host_v1 const* {
        if (!host.extensions) return nullptr;
        for (auto const& entry:std::span(host.extensions,host.extension_count)) {
            if (!entry.name || !entry.table || std::strcmp(entry.name,NX_MESH_HOST_EXTENSION)) continue;
            auto* p=static_cast<nx_mesh_host_v1 const*>(entry.table);
            if (p->version!=NX_MESH_HOST_ABI || p->size<offsetof(nx_mesh_host_v1,udp_batch) ||
                !p->send_udp || !p->receive_udp ||
                !p->signal || !p->pause_udp || !p->login || !p->metadata_changed || ((host.flags&NX_IP_SYSTEM) &&
                (!p->underlay_revision || !p->reachable || !p->extra_routes))) return nullptr;
            auto* h=p->http;
            if (!h || h->version!=NX_MESH_HTTP_ABI || h->size<sizeof(*h) || !h->create || !h->destroy ||
                !h->submit || !h->response || !h->consume || !h->release || !h->input || !h->output ||
                !h->reply || !h->discard || !h->parse) return nullptr;
            return p;
        }
        return nullptr;
    }
    auto create(void* cfg,nx_ip_host_v1 const* ip,std::uint64_t generation) -> void* {
        if (!cfg || !ip || !generation || ip->version!=NX_IP_HOST_ABI || ip->size<sizeof(*ip) ||
            !ip->publish || !ip->emit_ip || !ip->wake || !ip->fail) return nullptr;
        auto& config=management::owner(cfg);
        auto* mesh=mesh_host(*ip);
        if (!mesh || !config.identity || ip->flags!=config.flags ||
            config.in_use.test_and_set(std::memory_order_acquire)) return nullptr;
        auto worker=std::make_unique<Worker>(config,*ip,*mesh,generation);
        return worker->open() ? worker.release() : nullptr;
    }
    auto get(void* p) noexcept -> Worker& { return *static_cast<Worker*>(p); }
    auto send_view(void* p,std::size_t id,std::uint64_t rev,nx_ip_packet const* packets,
                   std::size_t count,std::uint64_t now) -> int {
        return id ? get(p).send(id,rev,packets,count,now) : -1;
    }
    auto descriptor() noexcept -> nx_protocol_v4 const* {
        static constexpr nx_ip_port_v1 port{
            .version=NX_IP_PORT_ABI,.size=sizeof(nx_ip_port_v1),.prepare=prepare,.create=create,
            .stop=[](void* p){ get(p).stop(); },.destroy=[](void* p){ delete static_cast<Worker*>(p); },
            .send_ip=[](void* p,std::uint64_t r,nx_ip_packet const* b,std::size_t n,std::uint64_t now){
                return get(p).send({},r,b,n,now);
            },
            .poll=[](void* p,std::uint64_t now,std::uint64_t epoch,std::uint64_t* next){
                return get(p).poll(now,epoch,*next);
            },
        };
        static constexpr nx_mesh_v2 mesh{
            .version=NX_MESH_PORT_ABI,.size=sizeof(nx_mesh_v2),
            .identify=management::identify,
            .profile_count=[](void* cfg){return 1+management::owner(cfg).relays.size();},
            .server_name=management::server_name,.channel_count=channel_count,
            .channel=[](void* p,std::size_t slot,std::uint64_t now,Plan* out){return get(p).plan(slot,now,*out);},
            .event=[](void* p,Event* event){return get(p).event(*event);},
            .protect=[](void* p,nx_socket_address const* peers,std::size_t count){return get(p).protect({peers,count});},
            .send_view=send_view,.query=management::query,.metadata=management::metadata,.status=management::status,
            .known_key=management::known_key,.cert_get=management::cert_get,.cert_store=management::cert_store,
            .set_txt=management::set_txt,
        };
        static constexpr nx_mesh_activity_v1 activity{
            .version=NX_MESH_ACTIVITY_ABI,.size=sizeof(nx_mesh_activity_v1),
            .keep_active=[](void const* cfg) noexcept -> int {
                return !static_cast<Config const*>(cfg)->device.advertised.empty();
            },
        };
        static constexpr nx_mesh_paths_v1 paths{
            .version=NX_MESH_PATHS_ABI,.size=sizeof(nx_mesh_paths_v1),
            .snapshot=[](void const* cfg,nx_mesh_path_counts* out) noexcept {
                *out=static_cast<Config const*>(cfg)->paths.report();
            },
        };
        static constexpr nx_mesh_dial_roles_v1 roles{
            NX_MESH_DIAL_ROLES_ABI,sizeof(nx_mesh_dial_roles_v1),dial_roles,std::size(dial_roles)};
        static constexpr nx_extension extensions[]{
            {NX_IP_EXTENSION,&port},{NX_MESH_EXTENSION,&mesh},{NX_MESH_ACTIVITY_EXTENSION,&activity},
            {NX_MESH_PATHS_EXTENSION,&paths},{NX_MESH_DIAL_ROLES_EXTENSION,&roles}};
        static constexpr nx_requirement dependencies[]={{"wireguard",NX_ENDPOINT}};
        static constexpr nx_protocol_v4 api{
            .version=NX_PROTOCOL_ABI,.size=sizeof(nx_protocol_v4),.capabilities=NX_ENDPOINT,
            .release=management::release,.extensions=extensions,.extension_count=std::size(extensions),
            .name="tailscale",.requires_modules=dependencies,.requirement_count=std::size(dependencies),
        };
        return &api;
    }
}

NX_PLUGIN_ENTRY(tailscale) { return tailscale::descriptor(); }
