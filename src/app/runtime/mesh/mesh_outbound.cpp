module;
#include "../../../../include/nexus/protocol_mesh.h"
module cli.mesh_outbound;
import std;
import config;
import dns.corosio_query;
import functional;
import relay;
import cli.dns_transports;
import cli.mesh_endpoint;
import cli.mesh_registry;
import cli.mesh_prepare;
import platform.ip_address;
import platform.platform_defaults;
import net.udp_socket;
import cli.mesh_management;

namespace cli::mesh_outbound {
    using mesh_endpoint::view;
    using mesh_endpoint::text;
    using namespace mesh_endpoint::management;
    struct DnsRouteObservation::State {
        std::shared_ptr<mesh_endpoint::EndpointServices> endpoint;
        std::shared_ptr<mesh_endpoint::Binding> binding;
        nx_mesh_dns_routes_v1 const& routes;
        std::string name;
        std::uint64_t policy;
    };
    namespace {
        auto parse_ip_ep(std::string_view text, std::uint16_t port = 0) -> std::optional<net::UdpEndpoint> {
            auto ip = platform::parse_ip_address(text);
            if (!ip) return {};
            auto fam = static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6);
            return net::UdpEndpoint{fam, ip->bytes, port};
        }

        auto extract_bootstrap(config::MeshEndpoint const& cfg, config::DnsRouting const* dns)
            -> std::optional<mesh_endpoint::BootstrapDnsServer> {
            if (!dns || !cfg.bootstrap_index || *cfg.bootstrap_index >= dns->servers.size()) return std::nullopt;
            auto const& srv = dns->servers[*cfg.bootstrap_index];
            if (srv.kind != config::DnsServerKind::standard || !srv.upstream || !srv.upstream->host.empty() ||
                !srv.upstream->port || srv.upstream->tls || srv.upstream->detour || srv.upstream->detour_index ||
                srv.upstream->detour_group || srv.upstream->resolver || srv.upstream->binding.configured())
                return std::nullopt;
            return mesh_endpoint::BootstrapDnsServer{
                srv.upstream->address, srv.upstream->ipv6, srv.upstream->port, srv.upstream->tcp};
        }

        auto to_endpoint_config(config::MeshEndpoint const& cfg, std::string_view tag, config::DnsRouting const* dns)
            -> std::expected<mesh_endpoint::Config, std::string> {
            mesh_endpoint::Config out;
            out.spec = cfg.spec;
            out.tag = std::string(tag);
            out.name = cfg.hostname;
            out.interface = cfg.l3.interface_name;
            out.mtu = cfg.l3.mtu;
            out.system = cfg.l3.system;
            out.ephemeral = cfg.ephemeral;
            out.supplies_certificates = cfg.supplies_certificates;
            out.supplies_names = cfg.supplies_names;
            if (cfg.l3.on_demand) out.idle_timeout = std::chrono::seconds(cfg.l3.idle_timeout_s);
            out.exit_nodes = cfg.exit_nodes;
            out.profile_ca_files = cfg.profile_ca_files;
            if (cfg.ca_file) out.ca_file = *cfg.ca_file;
            out.auth_key_file = cfg.auth_key_file;
            out.state_dir = cfg.state_dir;
            out.detour_index = cfg.detour_index;
            out.channel_detours = cfg.channel_detours;
            out.tcp_options = cfg.tcp_options;
            out.bootstrap_server = extract_bootstrap(cfg, dns);

            auto listener = parse_ip_ep(cfg.listen_host, cfg.listen_port);
            if (!listener) return std::unexpected("invalid mesh listener");
            out.listen = *listener;
            return out;
        }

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

    namespace {
        inline auto active_detour_slot() noexcept -> std::shared_ptr<mesh_endpoint::DetourRelaySlot>& {
            static thread_local std::shared_ptr<mesh_endpoint::DetourRelaySlot> slot;
            return slot;
        }
    }

    ScopedDetourSlot::ScopedDetourSlot()
        : slot(std::make_shared<mesh_endpoint::DetourRelaySlot>()), prev(std::move(active_detour_slot())) {
        active_detour_slot() = slot;
    }
    ScopedDetourSlot::~ScopedDetourSlot() {
        if (slot && !published) slot->publish({});
        active_detour_slot() = std::move(prev);
    }
    auto ScopedDetourSlot::publish(relay::SharedOutboundsHandle& h) -> void {
        if (!slot || published) return;
        // Inner detour servers retain the factory table. External listeners
        // use a distinct generation owner so dropping the last listener can
        // still stop the workers whose own factories live inside that table.
        if (!slot->retire.empty()) {
            struct Generation {
                relay::SharedOutboundsHandle factories;
                std::vector<mesh_endpoint::DetourRelaySlot::Retire> retire;
                ~Generation() {
                    for (auto& stop : retire | std::views::reverse) stop();
                }
            };
            auto owner=std::make_shared<Generation>();
            owner->factories=h;
            owner->retire=std::move(slot->retire);
            slot->publish(h);
            h=relay::SharedOutboundsHandle(std::move(owner),h.get());
        } else slot->publish(h);
        published=true;
    }

    struct ScopedRegistryStaging::StagingState {
        mesh_endpoint::EndpointRegistry::ScopedStaging staging;
    };
    ScopedRegistryStaging::ScopedRegistryStaging() : state_(std::make_unique<StagingState>()) {}
    ScopedRegistryStaging::~ScopedRegistryStaging() = default;
    auto ScopedRegistryStaging::prepare_commit() -> std::expected<void, std::string> {
        return state_->staging.prepare_commit();
    }
    auto ScopedRegistryStaging::commit_prepared() noexcept -> void { state_->staging.commit_prepared(); }
    auto ScopedRegistryStaging::commit() -> void { state_->staging.commit(); }

    namespace {
        inline auto bypass_depth_guard() noexcept -> std::optional<mesh_endpoint::EndpointRegistry::ScopedBypass>& {
            static thread_local std::optional<mesh_endpoint::EndpointRegistry::ScopedBypass> guard;
            return guard;
        }
        inline auto bypass_refcount() noexcept -> std::size_t& {
            static thread_local std::size_t depth = 0;
            return depth;
        }
    }
    ScopedRegistryBypass::ScopedRegistryBypass() noexcept {
        if (bypass_refcount()++ == 0) bypass_depth_guard().emplace();
    }
    ScopedRegistryBypass::~ScopedRegistryBypass() {
        if (bypass_refcount() > 0 && --bypass_refcount() == 0) bypass_depth_guard().reset();
    }

    auto validate_endpoint(config::MeshEndpoint const& cfg, std::string_view tag)
        -> std::expected<void, std::string> {
        if (!cfg.exit_parent.empty()) return {};
        auto opts = to_endpoint_config(cfg, tag, nullptr);
        if (!opts) return std::unexpected(opts.error());
        auto prepared = mesh_endpoint::prepare_detail::prepare_endpoint(std::move(*opts), true);
        if (!prepared) return std::unexpected(prepared.error());
        return {};
    }

    auto prepare_one(relay::Server& server, config::MeshEndpoint const& cfg, std::string_view tag,
                     config::DnsRouting const* dns, std::uint64_t config_generation, ExitLinks* exits) -> std::expected<void, std::string> {
        if (cfg.l3.system)
            return std::unexpected("system-mode Mesh endpoint cannot be registered as a userspace mesh outbound");
        if (!exits && (!cfg.exit_parent.empty() || !cfg.exit_nodes.empty()))
            return std::unexpected("Mesh exit references require a shared outbound table");
        if (!cfg.exit_parent.empty()) {
            auto entry = exits->extract({cfg.exit_parent, cfg.exit_node});
            if (entry.empty()) return std::unexpected("unknown or duplicate mesh exit reference");
            auto added = server.add_mesh(std::move(entry.mapped()), cfg.l3.mtu);
            if (!added) return std::unexpected(added.error());
            return {};
        }
        auto opts = to_endpoint_config(cfg, tag, dns);
        if (!opts) return std::unexpected(opts.error());
        if (cfg.bootstrap_index && !opts->bootstrap_server) {
            if (!dns || *cfg.bootstrap_index >= dns->servers.size() ||
                dns->servers[*cfg.bootstrap_index].kind != config::DnsServerKind::local_bridge)
                return std::unexpected("userspace mesh bootstrap requires a direct IP DNS server or local DNS bridge");
            auto const& source = dns->servers[*cfg.bootstrap_index];
            // The shared endpoint starts before the full routing table. The
            // local resolver runs on the underlying network without a detour.
            auto query = prepare_local_bridge_dns_transport(source);
            if (!query) return std::unexpected(query.error());
            opts->bootstrap_bridge = source.bridge_socket;
            opts->bootstrap_transport = std::make_shared<::dns::detail::ProtectedQuery const>(std::move(*query));
        }
        // A detour carries stream channels only. The physical IP listener,
        // discovery and direct DNS sockets still require VPN protection.
        if (platform::host_os_name() == "android" && opts->tcp_options.binding.protect_path.empty())
            opts->tcp_options.binding.protect_path = server.direct_socket_options().binding.protect_path;
        if (opts->uses_detour()) {
            auto slot = active_detour_slot();
            if (!slot) return std::unexpected("userspace mesh detour requires shared outbound table");
            opts->detour_relay_slot = std::move(slot);
        }
        opts->config_generation = config_generation;
        auto mtu = opts->mtu;
        auto link = mesh_endpoint::make_userspace(std::move(*opts), exits);
        if (!link) return std::unexpected(std::move(link.error()));
        if (auto added = server.add_mesh(std::move(*link), mtu); !added)
            return std::unexpected(added.error());
        return {};
    }

    auto make_system_service(config::MeshEndpoint const& cfg, std::string_view tag,
                             config::DnsRouting const* dns, std::uint64_t config_generation,
                             std::shared_ptr<relay::Server> endpoint_server)
        -> std::expected<SystemService, std::string> {
        if (!cfg.l3.system) return std::unexpected("Mesh system service requires system = true");
        auto opts = to_endpoint_config(cfg, tag, dns);
        if (!opts) return std::unexpected(opts.error());
        if (cfg.bootstrap_index && !opts->bootstrap_server) {
            if (!endpoint_server)
                return std::unexpected("Mesh bootstrap resolver requires runtime DNS server");
            opts->bootstrap_relay_server = endpoint_server;
            opts->bootstrap_relay_index = *cfg.bootstrap_index;
        }
        if (opts->uses_detour()) {
            if (!endpoint_server)
                return std::unexpected("Mesh system detour requires runtime endpoint server");
            opts->detour_relay_server = std::move(endpoint_server);
        }
        opts->config_generation = config_generation;
        return mesh_endpoint::make_system_service(std::move(*opts));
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

    auto endpoint_status(std::string_view endpoint_tag, std::string* default_url) noexcept -> EndpointStatus {
        std::shared_ptr<mesh_endpoint::EndpointServices> svc;
        try {
            svc=mesh_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        } catch (...) {
            return {};
        }
        auto binding=svc ? svc->binding() : nullptr;
        if (!binding) return {};
        EndpointStatus out{.registered=true,.suspended=svc->suspended()};
        struct Sink { EndpointStatus& out; std::string* fallback; } sink{out,default_url};
        nx_mesh_status status{};
        binding->mesh->status(binding->configuration,&status,[](void* c,nx_mesh_value const* value) noexcept {
            if (!value || !value->text.data) return;
            auto& target=*static_cast<Sink*>(c);
            try {
                if (value->kind==NX_MESH_LOGIN_URL) target.out.auth_url=view(value->text);
                else if (value->kind==NX_MESH_DEFAULT_CONTROL_URL && target.fallback)
                    *target.fallback=view(value->text);
            } catch (...) { /* Reporting cannot interrupt the endpoint. */ }
        },&sink);
        out.control_connected=status.connected;
        out.needs_login=status.needs_login;
        out.home_derp=status.region;
        auto* paths=static_cast<nx_mesh_paths_v1 const*>(
            nx_protocol_extension(binding->api,NX_MESH_PATHS_EXTENSION,NX_MESH_PATHS_ABI));
        if (paths && paths->size>=sizeof(*paths) && paths->snapshot) {
            nx_mesh_path_counts current{};
            paths->snapshot(binding->configuration,&current);
            if (current.generation)
                out.paths=control_api::EndpointPaths{current.generation,current.direct,
                    current.peer_relay,current.infrastructure_relay,current.unavailable};
        }
        return out;
    }

    auto endpoint_generation(std::string_view endpoint_tag) noexcept -> std::uint64_t {
        try {
            return mesh_endpoint::EndpointRegistry::instance().find_generation(endpoint_tag);
        } catch (...) {
            return 0;
        }
    }
    auto pin_activity(std::string tag) -> ActivityPin {
        return mesh_endpoint::EndpointRegistry::instance().pin_activity(std::move(tag));
    }
    auto pin_selected(config::Config const& current) -> std::vector<ActivityPin> {
        std::set<std::string_view> tags;
        auto select=[&](std::string_view member) {
            if (member.empty()) return;
            auto endpoint=std::ranges::find(current.endpoints,member,&config::NamedEndpoint::name);
            if (endpoint==current.endpoints.end()) return;
            auto* mesh=std::get_if<config::MeshEndpoint>(&endpoint->config);
            if (!mesh) return;
            if (!mesh->exit_parent.empty()) {
                endpoint=std::ranges::find(current.endpoints,mesh->exit_parent,&config::NamedEndpoint::name);
                if (endpoint==current.endpoints.end()) return;
                mesh=std::get_if<config::MeshEndpoint>(&endpoint->config);
            }
            if (mesh && mesh->l3.on_demand) tags.emplace(endpoint->name);
        };
        for (auto const& group:current.selectors) {
            if (group.uses_balance) continue;
            select(group.selected_leaf);
            select(group.selected_udp_leaf);
        }
        std::vector<ActivityPin> pins;
        pins.reserve(tags.size());
        for (auto tag:tags) pins.push_back(pin_activity(std::string(tag)));
        return pins;
    }

    auto cert_state_dir(std::string_view endpoint_tag) -> std::string {
        auto svc = mesh_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        return svc ? std::string(svc->state_dir()) : std::string{};
    }

    auto cert_domains(std::string_view endpoint_tag) -> std::vector<std::string> {
        auto svc = mesh_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        std::vector<std::string> result;
        if (auto binding=svc ? svc->binding() : nullptr; binding && nx_mesh_has_certificates(binding->mesh))
            binding->mesh->metadata(
            binding->configuration,[](void* p,nx_mesh_value const* entry) {
                if (entry->kind==NX_MESH_CERT_DOMAIN)
                    static_cast<std::vector<std::string>*>(p)->emplace_back(view(entry->text));
            },&result);
        return result;
    }

    auto has_known_node_key(std::string_view endpoint_tag, std::array<std::uint8_t, 32> const& key) noexcept -> bool {
        auto svc = mesh_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        return svc && svc->has_known_node_key(key);
    }

    auto cert_get(std::string_view endpoint_tag, std::string_view sni,
                  std::int64_t now_epoch, std::int64_t min_validity_s) -> std::optional<CertPem> {
        auto svc = mesh_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        auto binding=svc ? svc->binding() : nullptr;
        if (!binding || !nx_mesh_has_certificates(binding->mesh)) return {};
        CertPem out;
        auto rc=binding->mesh->cert_get(binding->configuration,text(sni),now_epoch,min_validity_s,
            [](void* p,nx_mesh_certificate const* cert) {
                auto& dst=*static_cast<CertPem*>(p);
                dst.cert_pem=view(cert->certificate);
                dst.key_pem=view(cert->private_key);
                dst.not_before_epoch=cert->not_before;
                dst.not_after_epoch=cert->not_after;
                for (auto const& name:std::span(cert->domains,cert->count)) dst.domains.emplace_back(view(name));
            },&out);
        if (rc!=1) return {};
        return out;
    }

    auto cert_store_for_generation(std::string_view endpoint_tag, std::uint64_t expected_generation,
                                   std::string_view domain, CertPem cert, CertCommitFn on_authorized)
        -> std::expected<void, std::string> {
        return mesh_endpoint::EndpointRegistry::instance().with_authorized_slot(
            endpoint_tag, expected_generation,
            [&](std::uint64_t, std::shared_ptr<mesh_endpoint::EndpointServices> const& svc)
                -> std::expected<void, std::string> {
                auto binding=svc ? svc->binding() : nullptr;
                if (!binding)
                    return std::unexpected("Mesh endpoint '" + std::string(endpoint_tag) + "' is not active");
                if (!nx_mesh_has_certificates(binding->mesh))
                    return std::unexpected("Mesh endpoint does not provide certificate services");
                std::vector<nx_option_text> domains;
                domains.reserve(cert.domains.size());
                for (auto const& name:cert.domains) domains.push_back(text(name));
                nx_mesh_certificate value{text(cert.cert_pem),text(cert.key_pem),cert.not_before_epoch,
                                           cert.not_after_epoch,domains.data(),domains.size()};
                int rc=binding->mesh->cert_store(binding->configuration,text(domain),&value);
                if (rc) return std::unexpected(describe_cert_error(rc));
                return on_authorized(svc->state_dir());
            });
    }

    auto cert_store_for_generation(std::string_view endpoint_tag, std::uint64_t expected_generation,
                                   std::string_view domain, CertPem cert)
        -> std::expected<void, std::string> {
        auto noop = [](std::string_view) -> std::expected<void, std::string> { return {}; };
        return cert_store_for_generation(endpoint_tag, expected_generation, domain, std::move(cert), noop);
    }

    auto cert_commit_cached_for_generation(std::string_view endpoint_tag, std::uint64_t expected_generation,
                                           std::string_view domain, std::int64_t now_epoch,
                                           CertCommitFn on_authorized)
        -> std::expected<void, std::string> {
        return mesh_endpoint::EndpointRegistry::instance().with_authorized_slot(
            endpoint_tag, expected_generation,
            [&](std::uint64_t, std::shared_ptr<mesh_endpoint::EndpointServices> const& svc)
                -> std::expected<void, std::string> {
                auto binding=svc ? svc->binding() : nullptr;
                if (!binding)
                    return std::unexpected("Mesh endpoint '" + std::string(endpoint_tag) + "' is not active");
                if (!nx_mesh_has_certificates(binding->mesh))
                    return std::unexpected("Mesh endpoint does not provide certificate services");
                if (binding->mesh->cert_get(binding->configuration,text(domain),now_epoch,0,nullptr,nullptr)!=1)
                    return std::unexpected("Mesh certificate for '" + std::string(domain) + "' is no longer authorized");
                return on_authorized(svc->state_dir());
            });
    }

    auto cert_set_dns_txt(std::string_view endpoint_tag, std::string_view domain, std::string_view txt_value,
                          std::chrono::steady_clock::time_point deadline,
                          functional::move_only_function<void(std::expected<void, std::string>)> done) -> void {
        auto binding=lookup(endpoint_tag);
        if (!binding) {
            if (done) done(std::unexpected("Mesh endpoint '"+std::string(endpoint_tag)+"' is not active"));
            return;
        }
        if (!nx_mesh_has_certificates(binding->mesh)) {
            if (done) done(std::unexpected("Mesh endpoint does not provide certificate services"));
            return;
        }
        auto ns=std::chrono::duration_cast<std::chrono::nanoseconds>(deadline.time_since_epoch()).count();
        auto callback=std::make_unique<Callback>(std::move(done));
        // Transfer ownership before admission. A management call and the
        // device executor can run on different threads.
        auto* raw=callback.release();
        if (binding->mesh->set_txt(binding->configuration,text(domain),text(txt_value),
                                  static_cast<std::uint64_t>(std::max<std::int64_t>(0,ns)),complete,raw))
            complete(raw,NX_MESH_DISCONNECTED,0);
    }
}
