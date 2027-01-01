module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.netbird;
import std;
import plugin.netbird.config;
import plugin.netbird.dns;
import plugin.netbird.protocol;
import plugin.netbird.worker;

namespace netbird {
    auto descriptor() noexcept -> nx_protocol_v4 const*;
    auto prepare(nx_key_services_v1 const* keys,nx_options_v1 const* options,std::uint32_t flags) noexcept -> void* {
        try {
            if (!nx_key_services_valid(keys) || !nx_options_valid(options) ||
                keys->host->size<offsetof(nx_host_v1,dependency)+sizeof(keys->host->dependency) || !keys->host->dependency ||
                flags&~(NX_IP_SYSTEM|NX_IP_DETOUR)) return nullptr;
            auto* signing=nx_key_signing(keys);
            auto* dependency=keys->host->dependency(descriptor(),"wireguard",NX_ENDPOINT);
            auto* wg=static_cast<nx_wireguard_port_v1 const*>(
                nx_protocol_extension(dependency,NX_WIREGUARD_EXTENSION,NX_WIREGUARD_PORT_ABI));
            auto* batch=static_cast<nx_wireguard_batch_v1 const*>(
                nx_protocol_extension(dependency,NX_WIREGUARD_BATCH_EXTENSION,NX_WIREGUARD_BATCH_ABI));
            if (!signing || !nx_wireguard_valid(wg)) return nullptr;
            std::unique_ptr<Config> cfg(new Config{*keys,*wg,nx_wireguard_batch_valid(batch) ? batch : nullptr,*signing});
            return cfg->read(*options) ? cfg.release() : nullptr;
        } catch (...) { return nullptr; }
    }
    auto create(void* configuration,nx_ip_host_v1 const* ip,std::uint64_t generation) noexcept -> void* {
        auto& cfg=*static_cast<Config*>(configuration);
        if (!cfg.identified || !ip || !ip->extensions || !generation) return nullptr;
        nx_mesh_host_v1 const* host=nullptr;
        for (auto const& ext:std::span(ip->extensions,ip->extension_count))
            if (ext.name && std::string_view(ext.name)==NX_MESH_HOST_EXTENSION)
                host=static_cast<nx_mesh_host_v1 const*>(ext.table);
        if (!host || host->version!=NX_MESH_HOST_ABI || host->size<sizeof(*host) ||
            (host->capabilities&(NX_MESH_HOST_TLS_H2|NX_MESH_HOST_WEBSOCKET))!=(NX_MESH_HOST_TLS_H2|NX_MESH_HOST_WEBSOCKET) ||
            !host->http || host->http->version!=NX_MESH_HTTP_ABI || host->http->size<sizeof(*host->http) ||
            !host->send_udp || !host->receive_udp || !host->pause_udp || !host->signal || !host->metadata_changed ||
            !host->json || !host->http->reply || !host->http->discard || !host->http->parse ||
            (host->quic && (host->quic->version!=NX_MESH_QUIC_ABI || host->quic->size<sizeof(*host->quic) ||
                            !host->quic->create || !host->quic->step || !host->quic->close)) ||
            cfg.in_use.test_and_set(std::memory_order_acquire)) return nullptr;
        auto* worker=new (std::nothrow) Worker(cfg,*ip,*host,generation);
        if (!worker) cfg.in_use.clear(std::memory_order_release);
        return worker;
    }
    auto descriptor() noexcept -> nx_protocol_v4 const* {
        static constexpr nx_ip_port_v1 ip{
            .version=NX_IP_PORT_ABI,.size=sizeof(nx_ip_port_v1),.prepare=prepare,.create=create,
            .stop=[](void* value) noexcept { static_cast<Worker*>(value)->stop(); },
            .destroy=[](void* value) noexcept { delete static_cast<Worker*>(value); },
            .send_ip=[](void* value,std::uint64_t revision,nx_ip_packet const* packets,std::size_t count,std::uint64_t now) noexcept {
                try { return static_cast<Worker*>(value)->send(0,revision,{packets,count},now); }
                catch (...) { return -1; }
            },
            .poll=[](void* value,std::uint64_t now,std::uint64_t wall,std::uint64_t* next) noexcept {
                try { return static_cast<Worker*>(value)->poll(now,wall,*next); }
                catch (...) { return -1; }
            },
        };
        static constexpr nx_mesh_v2 mesh{
            .version=NX_MESH_PORT_ABI,.size=sizeof(nx_mesh_v2),
            .identify=[](void* value,nx_mesh_identity const* id) noexcept -> int {
                try {return static_cast<Config*>(value)->identify(*id) ? 0 : -1;}
                catch (...) {return -1;}
            },
            .profile_count=[](void*) noexcept -> std::size_t { return 1; },
            .server_name=[](void* value,std::size_t index) noexcept {
                return index ? nx_option_text{} : text(static_cast<Config*>(value)->management.host);
            },
            .channel_count=channel_count,
            .channel=[](void* value,std::size_t slot,std::uint64_t now,nx_mesh_channel* plan) noexcept {
                try { return static_cast<Worker*>(value)->channel(slot,now,*plan); }
                catch (...) { return -1; }
            },
            .event=[](void* value,nx_mesh_event* event) noexcept {
                try { return static_cast<Worker*>(value)->event(*event); }
                catch (...) { return NX_MESH_CLOSE; }
            },
            .protect=[](void* value,nx_socket_address const* addresses,std::size_t count) noexcept {
                try { return static_cast<Worker*>(value)->protect({addresses,count}); }
                catch (...) { return -1; }
            },
            .send_view=[](void* value,std::size_t index,std::uint64_t revision,nx_ip_packet const* packets,
                          std::size_t count,std::uint64_t now) noexcept {
                try { return static_cast<Worker*>(value)->send(index,revision,{packets,count},now); }
                catch (...) { return -1; }
            },
            .query=[](void* value,nx_option_text name,std::uint16_t type,std::uint32_t flags,std::uint32_t* ttl,
                       nx_mesh_emit emit,void* context) noexcept {
                try { return dns_query(*static_cast<Config*>(value),name,type,flags,*ttl,emit,context); }
                catch (...) { return 0; }
            },
            .metadata=[](void* value,nx_mesh_emit emit,void* context) noexcept {
                try { dns_metadata(*static_cast<Config*>(value),emit,context); } catch (...) {}
            },
            .status=[](void* value,nx_mesh_status* status,nx_mesh_emit emit,void* context) noexcept {
                auto& cfg=*static_cast<Config*>(value);
                *status={};
                try {
                    {
                        std::lock_guard lock(cfg.status_lock);
                        status->connected=cfg.registered;
                        status->needs_login=cfg.needs_login;
                        if (emit && !cfg.login_url.empty()) emit_dns(emit,context,NX_MESH_LOGIN_URL,cfg.login_url);
                    }
                    if (emit) emit_dns(emit,context,NX_MESH_DEFAULT_CONTROL_URL,default_management);
                } catch (...) {}
            },
            .known_key=[](void* value,nx_key_view key) noexcept -> int {
                if (!key.data || key.size!=32) return 0;
                Key query;
                std::copy_n(key.data,query.size(),query.begin());
                auto& cfg=*static_cast<Config*>(value);
                std::lock_guard lock(cfg.status_lock);
                return std::ranges::binary_search(cfg.known,query);
            },
        };
        static constexpr nx_mesh_activity_v1 activity{
            NX_MESH_ACTIVITY_ABI,sizeof(nx_mesh_activity_v1),[](void const*) noexcept -> int {return 0;}};
        static constexpr nx_mesh_paths_v1 paths{
            NX_MESH_PATHS_ABI,sizeof(nx_mesh_paths_v1),[](void const* value,nx_mesh_path_counts* out) noexcept {
                auto& cfg=*const_cast<Config*>(static_cast<Config const*>(value));
                std::lock_guard lock(cfg.status_lock);
                *out=cfg.paths;
            }};
        static constexpr nx_mesh_dial_roles_v1 roles{
            NX_MESH_DIAL_ROLES_ABI,sizeof(nx_mesh_dial_roles_v1),dial_roles,std::size(dial_roles)};
        static constexpr nx_mesh_dns_routes_v1 dns_routes{
            .version=NX_MESH_DNS_ROUTES_ABI,.size=sizeof(nx_mesh_dns_routes_v1),
            .match=[](void* value,nx_option_text name) noexcept -> std::uint64_t {
                auto& config=*static_cast<Config*>(value);
                try {
                    auto normalized=domain(view(name));
                    if (!normalized) return 0;
                    std::lock_guard lock(config.status_lock);
                    return config.routes_name(*normalized) ? config.route_policy : 0;
                } catch (...) { return 0; }
            },
            .submit=[](void* value,std::uint64_t policy,nx_option_text name,
                       nx_mesh_dns_route_answer const* answers,std::size_t count) noexcept -> std::uint64_t {
                auto& config=*static_cast<Config*>(value);
                try {
                    if (!answers || !count || count>64) return 0;
                    auto normalized=domain(view(name));
                    if (!normalized) return 0;
                    std::lock_guard lock(config.status_lock);
                    if (config.route_requests.size()==32 || !config.next_route_ticket ||
                        policy!=config.route_policy || !config.routes_name(*normalized)) return 0;
                    auto ticket=config.next_route_ticket++;
                    config.route_requests.emplace(ticket,DnsRouteRequest{std::move(*normalized),{answers,answers+count}});
                    config.route_pending.store(true,std::memory_order_release);
                    return ticket;
                } catch (...) { return 0; }
            },
            .result=[](void* value,std::uint64_t ticket) noexcept -> int {
                auto& config=*static_cast<Config*>(value);
                std::lock_guard lock(config.status_lock);
                auto request=config.route_requests.find(ticket);
                return request==config.route_requests.end() ? -1 : request->second.status;
            },
            .release=[](void* value,std::uint64_t ticket) noexcept {
                auto& config=*static_cast<Config*>(value);
                std::lock_guard lock(config.status_lock);
                config.route_requests.erase(ticket);
            },
        };
        static constexpr nx_extension extensions[]{
            {NX_IP_EXTENSION,&ip},{NX_MESH_EXTENSION,&mesh},{NX_MESH_ACTIVITY_EXTENSION,&activity},
            {NX_MESH_PATHS_EXTENSION,&paths},{NX_MESH_DIAL_ROLES_EXTENSION,&roles},{NX_MESH_DNS_ROUTES_EXTENSION,&dns_routes},
        };
        static constexpr nx_requirement dependencies[]{{"wireguard",NX_ENDPOINT}};
        static constexpr nx_protocol_v4 api{
            .version=NX_PROTOCOL_ABI,.size=sizeof(nx_protocol_v4),.capabilities=NX_ENDPOINT,
            .release=[](void* value) noexcept { delete static_cast<Config*>(value); },
            .extensions=extensions,.extension_count=std::size(extensions),.name="netbird",
            .requires_modules=dependencies,.requirement_count=std::size(dependencies),
        };
        return &api;
    }
}
NX_PLUGIN_ENTRY(netbird) { return netbird::descriptor(); }
