module;
#include <nexus/protocol_mesh.h>
export module plugin.tailscale.management;
import std;
import plugin.tailscale.application;
import plugin.tailscale.cert_client;
import plugin.tailscale.config;
import plugin.tailscale.control_key_fetch;
import plugin.tailscale.dns_transport;
import plugin.tailscale.magic_dns;
import plugin.tailscale.services;

export namespace tailscale::management {
    inline auto owner(void* c) noexcept -> Config& { return *static_cast<Config*>(c); }
    inline auto release(void* c) noexcept -> void { delete static_cast<Config*>(c); }
    inline auto identify(void* c,nx_mesh_identity const* id) -> int {
        return c && id && owner(c).identify(*id) ? 0 : -1;
    }
    inline auto server_name(void* c,std::size_t profile) -> nx_option_text {
        auto const& cfg=owner(c);
        if (!profile) return text(cfg.server_name);
        return profile<=cfg.relays.size() ? text(cfg.relays[profile-1].server_name) : nx_option_text{};
    }
    inline auto send(nx_mesh_emit emit,void* context,std::uint32_t kind,std::string_view value) -> void {
        nx_mesh_value item{.kind=kind,.text=text(value)};
        emit(context,&item);
    }
    inline auto query(void* c,nx_option_text name,std::uint16_t type,std::uint32_t flags,
                      std::uint32_t* ttl,nx_mesh_emit emit,void* context) -> int {
        if (!c || !name.data || !ttl || !emit) return -1;
        auto& cfg=owner(c);
        ParseScope parse(cfg.services.keys);
        auto answer=cfg.dns.resolve(view(name),type,flags&NX_MESH_DNS_DEFAULTS,flags&NX_MESH_DNS_SEARCH);
        *ttl=answer.ttl_s;
        if (!answer.canonical_qname.empty()) send(emit,context,NX_MESH_DNS_CANONICAL,answer.canonical_qname);
        auto add=[&](auto const& ip) {
            nx_mesh_value item{.kind=NX_MESH_DNS_ADDRESS};
            item.address.ip.family=ip.size()==4 ? 4 : 6;
            std::ranges::copy(ip,item.address.ip.bytes);
            emit(context,&item);
        };
        for (auto const& ip:answer.ipv4) add(ip);
        for (auto const& ip:answer.ipv6) add(ip);
        for (auto const& ptr:answer.ptr_targets) send(emit,context,NX_MESH_DNS_PTR,ptr);
        for (std::size_t i=0;i<answer.forwards.size();++i) {
            auto const& step=answer.forwards[i];
            for (auto const& resolver:step.upstreams) {
                auto peer=address(resolver.addr,resolver.port ? resolver.port : 53);
                if (!peer) continue;
                nx_mesh_value item{.kind=NX_MESH_DNS_UPSTREAM,.text=text(step.query_name),
                                   .address=to_socket(*peer),.group=i,.fallback=step.is_default_resolver};
                emit(context,&item);
            }
        }
        return static_cast<int>(answer.action);
    }
    inline auto metadata(void* c,nx_mesh_emit emit,void* context) -> void {
        auto& cfg=owner(c);
        for (auto const& server:cfg.dns.server_addresses()) send(emit,context,NX_MESH_DNS_SERVER,server);
        for (auto const& domain:cfg.dns.search_domains()) send(emit,context,NX_MESH_DNS_SUFFIX,domain);
        for (auto const& domain:cfg.cert.cert_domains()) send(emit,context,NX_MESH_CERT_DOMAIN,domain);
    }
    inline auto status(void* c,nx_mesh_status* out,nx_mesh_emit emit,void* context) -> void {
        auto const& cfg=owner(c);
        std::string url;
        {
            std::lock_guard lock(cfg.mutex);
            *out={cfg.connected.load(),cfg.needs_login,cfg.region.load()};
            if (emit) url=cfg.login;
        }
        if (!url.empty()) send(emit,context,NX_MESH_LOGIN_URL,url);
        if (emit) send(emit,context,NX_MESH_DEFAULT_CONTROL_URL,control_key_fetch::default_control_url);
    }
    inline auto known_key(void* c,nx_key_view key) -> int {
        if (!key.data || key.size!=32) return 0;
        Key value;
        std::copy_n(key.data,32,value.begin());
        auto const& cfg=owner(c);
        std::lock_guard lock(cfg.mutex);
        return std::ranges::binary_search(cfg.known,value);
    }
    inline auto cert_get(void* c,nx_option_text domain,std::int64_t now,std::int64_t valid,
                         nx_mesh_cert_emit emit,void* context) -> int {
        if (!domain.data) return 0;
        auto cert=owner(c).cert.get_certificate(view(domain),now,valid);
        if (!cert) return 0;
        if (emit) {
            std::vector<nx_option_text> domains;
            domains.reserve(cert->domains.size());
            for (auto const& name:cert->domains) domains.push_back(text(name));
            nx_mesh_certificate out{text(cert->cert_pem),text(cert->key_pem),cert->not_before_epoch,
                                    cert->not_after_epoch,domains.data(),domains.size()};
            emit(context,&out);
        }
        return 1;
    }
    inline auto cert_store(void* c,nx_option_text domain,nx_mesh_certificate const* cert) -> int {
        if (!domain.data || !cert || !cert->certificate.data || !cert->private_key.data ||
            (cert->count && !cert->domains)) return NX_MESH_BAD_REQUEST;
        cc::CachedCertificate cached;
        cached.cert_pem=view(cert->certificate);
        cached.key_pem=view(cert->private_key);
        cached.not_before_epoch=cert->not_before;
        cached.not_after_epoch=cert->not_after;
        for (auto const& entry:std::span(cert->domains,cert->count)) {
            if (!entry.data) return NX_MESH_BAD_REQUEST;
            cached.domains.emplace_back(view(entry));
        }
        auto result=owner(c).cert.store_certificate(view(domain),std::move(cached));
        return result ? NX_MESH_OK : certificate_status(result.error().error);
    }
    inline auto set_txt(void* c,nx_option_text domain,nx_option_text value,std::uint64_t deadline,
                        nx_mesh_done done,void* context) -> int {
        if (!domain.data || !value.data || !done) return -1;
        return owner(c).requests.submit({std::string(view(domain)),std::string(view(value)),deadline,done,context});
    }
}
