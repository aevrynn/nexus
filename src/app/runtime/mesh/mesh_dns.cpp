module;
#include "../../../../include/nexus/protocol_mesh.h"
module cli.mesh_outbound;
import std;
import cli.mesh_endpoint;
import cli.mesh_registry;
import cli.mesh_management;
import platform.ip_address;

namespace cli::mesh_outbound {
    using mesh_endpoint::view;
    using mesh_endpoint::text;
    using mesh_endpoint::management::lookup;
    struct DnsRouteObservation::State {
        std::shared_ptr<mesh_endpoint::EndpointServices> endpoint;
        std::shared_ptr<mesh_endpoint::Binding> binding;
        nx_mesh_dns_routes_v1 const& routes;
        std::string name;
        std::uint64_t policy;
    };
    namespace {
        auto finalize_dns_plan(DnsQueryPlan plan, std::shared_ptr<mesh_endpoint::EndpointServices> const& svc)
            -> DnsQueryPlan {
            if (!plan.system_mode || plan.action != DnsAction::forward) return plan;
            auto tun = svc->system_tun_state();
            if (!tun) return DnsQueryPlan{.action = DnsAction::not_ready, .system_mode = true};
            for (auto& step : plan.forwards) {
                std::erase_if(step.upstreams, [&](DnsUpstreamEndpoint const& u) {
                    return !tun->routes_ip(u.address);
                });
            }
            std::erase_if(plan.forwards, [](DnsForwardStep const& s) { return s.upstreams.empty(); });
            if (plan.forwards.empty()) return DnsQueryPlan{.action = DnsAction::not_ready, .system_mode = true};
            plan.system_tun_interface = tun->device_name;
            return plan;
        }
    }

    auto resolve_dns_query(std::string_view endpoint_tag, std::string_view qname, std::uint16_t qtype,
                           bool accept_default_resolvers, bool accept_search_domain,
                           std::uint64_t config_generation) -> DnsQueryPlan {
        auto svc = mesh_endpoint::EndpointRegistry::instance().find(endpoint_tag, config_generation);
        if (!svc) return DnsQueryPlan{.action = DnsAction::not_ready};
        DnsQueryPlan plan;
        plan.system_mode=svc->is_system_mode();
        auto binding=svc->binding();
        if (!binding) return plan;
        auto flags=(accept_default_resolvers ? NX_MESH_DNS_DEFAULTS : 0u) |
            (accept_search_domain ? NX_MESH_DNS_SEARCH : 0u);
        struct Sink {
            DnsQueryPlan& plan;
            std::size_t last_group=std::size_t(-1);
        } sink{plan};
        auto emit=[](void* context,nx_mesh_value const* item) {
            auto& target=*static_cast<Sink*>(context);
            auto& plan=target.plan;
            auto const& address=item->address.ip;
            switch (item->kind) {
            case NX_MESH_DNS_CANONICAL: plan.canonical_qname=view(item->text); break;
            case NX_MESH_DNS_PTR: plan.ptr_targets.emplace_back(view(item->text)); break;
            case NX_MESH_DNS_ADDRESS:
                if (address.family==4) std::copy_n(address.bytes,4,plan.ipv4.emplace_back().begin());
                else if (address.family==6) plan.ipv6.push_back(std::to_array(address.bytes));
                break;
            case NX_MESH_DNS_UPSTREAM: {
                if (address.family!=4 && address.family!=6) break;
                if (plan.forwards.empty() || target.last_group!=item->group) {
                    target.last_group=item->group;
                    plan.forwards.push_back({std::string(view(item->text)),{},item->fallback!=0});
                }
                auto& peer=plan.forwards.back().upstreams.emplace_back();
                peer.address.size=address.family==4 ? 4 : 16;
                peer.address.bytes=std::to_array(address.bytes);
                peer.port=item->address.port;
                break;
            }
            }
        };
        auto rc=binding->mesh->query(binding->configuration,text(qname),qtype,flags,&plan.ttl_s,emit,&sink);
        if (rc>0 && rc<=NX_MESH_DNS_NO_DEFAULT) plan.action=static_cast<DnsAction>(rc);
        if (qtype==1 || qtype==28) {
            auto* routes=static_cast<nx_mesh_dns_routes_v1 const*>(nx_protocol_extension(
                binding->api,NX_MESH_DNS_ROUTES_EXTENSION,NX_MESH_DNS_ROUTES_ABI));
            if (routes && routes->size>=sizeof(*routes) && routes->match && routes->submit && routes->result && routes->release) {
                auto name=plan.canonical_qname.empty() ? qname : std::string_view(plan.canonical_qname);
                if (auto policy=routes->match(binding->configuration,text(name)))
                    plan.observation.emplace(DnsRouteObservation{std::make_shared<DnsRouteObservation::State const>(
                        DnsRouteObservation::State{svc,binding,*routes,std::string(name),policy})});
            }
        }
        return finalize_dns_plan(std::move(plan),svc);
    }

    auto DnsRouteObservation::submit(std::span<DnsRouteAnswer const> answers) const -> std::uint64_t {
        if (answers.empty() || answers.size()>64) return 0;
        std::array<nx_mesh_dns_route_answer,64> projected;
        for (std::size_t i=0;i<answers.size();++i) {
            auto const& answer=answers[i];
            projected[i]={{.family=static_cast<std::uint8_t>(answer.address.size==4 ? 4 : 6)},answer.ttl_seconds};
            std::ranges::copy(answer.address.bytes,projected[i].address.bytes);
        }
        auto ticket=state->routes.submit(state->binding->configuration,state->policy,text(state->name),
                                         projected.data(),answers.size());
        if (ticket) state->endpoint->wake_packets();
        return ticket;
    }
    auto DnsRouteObservation::result(std::uint64_t ticket,std::span<DnsRouteAnswer const> answers) const -> int {
        auto status=state->routes.result(state->binding->configuration,ticket);
        if (status!=1 || !state->endpoint->is_system_mode()) return status;
        auto tun=state->endpoint->system_tun_state();
        if (!tun) return 0;
        return std::ranges::all_of(answers,[&](auto const& answer){return tun->routes_ip(answer.address);}) ? 1 : 0;
    }
    auto DnsRouteObservation::release(std::uint64_t ticket) const noexcept -> void {
        state->routes.release(state->binding->configuration,ticket);
    }

    auto dns_metadata(std::string_view endpoint_tag, std::uint64_t config_generation) -> DnsMetadata {
        DnsMetadata out;
        auto binding=lookup(endpoint_tag,config_generation);
        if (binding) binding->mesh->metadata(binding->configuration,[](void* c,nx_mesh_value const* value) {
            auto& out=*static_cast<DnsMetadata*>(c);
            if (value->kind==NX_MESH_DNS_SERVER) out.server_addresses.emplace_back(view(value->text));
            if (value->kind==NX_MESH_DNS_SUFFIX) out.search_domains.emplace_back(view(value->text));
        },&out);
        return out;
    }

    auto dns_metadata_epoch() noexcept -> std::uint64_t {
        return mesh_endpoint::EndpointRegistry::metadata_epoch();
    }

    auto set_dns_metadata_change_hook(void(*fn)() noexcept) noexcept -> void {
        mesh_endpoint::set_metadata_change_hook(fn);
    }
}
