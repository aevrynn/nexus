module;
#include <nexus/protocol_mesh.h>
export module plugin.netbird.dns;
import std;
import plugin.netbird.config;
import plugin.netbird.network_map;
import plugin.netbird.protocol;

export namespace netbird {
    inline auto emit_dns(nx_mesh_emit emit,void* context,std::uint32_t kind,std::string_view value) -> void {
        nx_mesh_value item{.kind=kind,.text=text(value)};
        emit(context,&item);
    }
    inline auto dns_query(Config& cfg,nx_option_text input,std::uint16_t type,std::uint32_t flags,
                          std::uint32_t& ttl,nx_mesh_emit emit,void* context) -> int {
        auto parsed=domain(view(input));
        if (!parsed || !emit) return NX_MESH_DNS_NXDOMAIN;
        std::lock_guard lock(cfg.status_lock);
        auto const& dns=cfg.dns;
        if (!cfg.registered) return 0;
        if (!dns.enabled) return NX_MESH_DNS_NO_DEFAULT;
        auto name=std::move(*parsed);
        auto find_zone=[&] {
            Zone const* chosen=nullptr;
            for (auto const& zone:dns.zones)
                if (match_domain(name,zone.name) && (!chosen || zone.name.size()>chosen->name.size())) chosen=&zone;
            return chosen;
        };
        auto zone=find_zone();
        if (!zone && (flags&NX_MESH_DNS_SEARCH) && !name.contains('.')) {
            auto try_name=[&](std::string_view suffix) {
                auto candidate=name+"."+std::string(suffix);
                for (auto const& zone:dns.zones) {
                    if (!match_domain(candidate,zone.name)) continue;
                    if (std::ranges::contains(zone.records, candidate, [](DnsRecord const& record) -> std::string const& {
                        return record.name;
                    })) { name=std::move(candidate); return true; }
                }
                return false;
            };
            for (auto const& current:dns.zones)
                if (current.search && try_name(current.name)) break;
            zone=find_zone();
            if (zone) emit_dns(emit,context,NX_MESH_DNS_CANONICAL,name);
        }
        if (zone) {
            std::string canonical=name;
            bool present=false,found=false;
            for (unsigned depth=0;depth<8;++depth) {
                DnsRecord const* alias=nullptr;
                for (auto const& record:zone->records) {
                    if (record.name!=canonical) continue;
                    present=true;
                    if (record.type==5) alias=&record;
                    if (record.type!=type) continue;
                    if (type==1 || type==28) {
                        nx_mesh_value out{.kind=NX_MESH_DNS_ADDRESS,.address={.ip=record.address}};
                        emit(context,&out);
                    } else if (type==12) emit_dns(emit,context,NX_MESH_DNS_PTR,record.target);
                    else continue;
                    ttl=found ? std::min(ttl,record.ttl) : record.ttl;
                    found=true;
                }
                if (found || !alias || alias->target==canonical || !match_domain(alias->target,zone->name)) break;
                canonical=alias->target;
            }
            if (found) {
                if (canonical!=name) emit_dns(emit,context,NX_MESH_DNS_CANONICAL,canonical);
                return NX_MESH_DNS_LOCAL;
            }
            if (zone->authoritative) return present ? NX_MESH_DNS_LOCAL : NX_MESH_DNS_NXDOMAIN;
        }
        auto best=std::size_t{};
        for (auto const& group:dns.groups)
            for (auto const& suffix:group.domains)
                if (match_domain(name,suffix)) best=std::max(best,suffix.size());
        std::size_t emitted=0;
        for (auto const& group:dns.groups) {
            auto match=best && std::ranges::any_of(group.domains,[&](auto const& suffix) {
                return suffix.size()==best && match_domain(name,suffix);
            });
            auto fallback=!best && group.primary && (flags&NX_MESH_DNS_DEFAULTS);
            if ((!match && !fallback) || group.servers.empty()) continue;
            for (auto const& server:group.servers) {
                nx_mesh_value out{.kind=NX_MESH_DNS_UPSTREAM,.text=text(name),.address=server,.group=emitted,
                                 .fallback=static_cast<std::uint8_t>(fallback)};
                emit(context,&out);
            }
            ++emitted;
        }
        return emitted ? NX_MESH_DNS_FORWARD : NX_MESH_DNS_NO_DEFAULT;
    }
    inline auto dns_metadata(Config& cfg,nx_mesh_emit emit,void* context) -> void {
        if (!emit) return;
        std::lock_guard lock(cfg.status_lock);
        if (!cfg.dns.enabled) return;
        for (auto const& zone:cfg.dns.zones)
            if (zone.search) emit_dns(emit,context,NX_MESH_DNS_SUFFIX,zone.name);
        for (auto const& group:cfg.dns.groups) {
            if (group.search)
                for (auto const& domain:group.domains) emit_dns(emit,context,NX_MESH_DNS_SUFFIX,domain);
            if (!group.primary) continue;
            for (auto const& server:group.servers) {
                std::array<char,64> name;
                auto size=cfg.keys.format_ip(server.ip.family,server.ip.bytes,name.data(),name.size());
                if (size>0) emit_dns(emit,context,NX_MESH_DNS_SERVER,{name.data(),static_cast<std::size_t>(size)});
            }
        }
    }
}
