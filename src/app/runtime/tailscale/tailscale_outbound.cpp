module;
#include "../../../../include/nexus/protocol_mesh.h"
module cli.tailscale_outbound;
import std;
import config;
import functional;
import relay;
import cli.tailscale_endpoint;
import cli.tailscale_registry;
import cli.tailscale_prepare;
import platform.ip_address;
import net.udp_socket;
import cli.tailscale_management;

namespace cli::tailscale_outbound {
    using tailscale_endpoint::view;
    using tailscale_endpoint::text;
    using namespace tailscale_endpoint::management;
    namespace {
        auto parse_ip_ep(std::string_view text, std::uint16_t port = 0) -> std::optional<net::UdpEndpoint> {
            auto ip = platform::parse_ip_address(text);
            if (!ip) return {};
            auto fam = static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6);
            return net::UdpEndpoint{fam, ip->bytes, port};
        }

        auto extract_bootstrap(config::TailscaleEndpoint const& cfg, config::DnsRouting const* dns)
            -> std::optional<tailscale_endpoint::BootstrapDnsServer> {
            if (!dns || !cfg.bootstrap_index || *cfg.bootstrap_index >= dns->servers.size()) return std::nullopt;
            auto const& srv = dns->servers[*cfg.bootstrap_index];
            if (srv.kind != config::DnsServerKind::standard || !srv.upstream || !srv.upstream->host.empty() ||
                !srv.upstream->port || srv.upstream->tls || srv.upstream->detour || srv.upstream->detour_index ||
                srv.upstream->detour_group || srv.upstream->resolver || srv.upstream->binding.configured())
                return std::nullopt;
            return tailscale_endpoint::BootstrapDnsServer{
                srv.upstream->address, srv.upstream->ipv6, srv.upstream->port, srv.upstream->tcp};
        }

        auto to_endpoint_config(config::TailscaleEndpoint const& cfg, std::string_view tag, config::DnsRouting const* dns)
            -> std::expected<tailscale_endpoint::Config, std::string> {
            tailscale_endpoint::Config out;
            out.spec = cfg.spec;
            out.tag = std::string(tag);
            out.name = cfg.hostname;
            out.interface = cfg.l3.interface_name.empty() ? "ts0" : cfg.l3.interface_name;
            out.mtu = cfg.l3.mtu;
            out.system = cfg.l3.system;
            out.ephemeral = cfg.ephemeral;
            out.exit_nodes = cfg.exit_nodes;
            out.profile_ca_files = cfg.profile_ca_files;
            if (cfg.ca_file) out.ca_file = *cfg.ca_file;
            out.auth_key_file = cfg.auth_key_file;
            out.state_dir = cfg.state_dir;
            out.detour_index = cfg.detour_index;
            out.tcp_options = cfg.tcp_options;
            out.bootstrap_server = extract_bootstrap(cfg, dns);

            auto listener = parse_ip_ep(cfg.listen_host, cfg.listen_port);
            if (!listener) return std::unexpected("invalid mesh listener");
            out.listen = *listener;
            return out;
        }

        auto finalize_dns_plan(DnsQueryPlan plan, std::shared_ptr<tailscale_endpoint::EndpointServices> const& svc)
            -> DnsQueryPlan {
            if (!plan.system_mode || plan.action != DnsAction::forward) return plan;
            if (!svc->is_system_tun_ready()) return DnsQueryPlan{.action = DnsAction::not_ready, .system_mode = true};
            auto dev = svc->system_tun_device();
            if (dev.empty()) return DnsQueryPlan{.action = DnsAction::not_ready, .system_mode = true};
            for (auto& step : plan.forwards) {
                std::erase_if(step.upstreams, [&](DnsUpstreamEndpoint const& u) {
                    return !svc->system_tun_routes_ip(u.address);
                });
            }
            std::erase_if(plan.forwards, [](DnsForwardStep const& s) { return s.upstreams.empty(); });
            if (plan.forwards.empty()) return DnsQueryPlan{.action = DnsAction::not_ready, .system_mode = true};
            plan.system_tun_interface = std::move(dev);
            return plan;
        }
    }

    namespace {
        inline auto active_detour_slot() noexcept -> std::shared_ptr<tailscale_endpoint::DetourRelaySlot>& {
            static thread_local std::shared_ptr<tailscale_endpoint::DetourRelaySlot> slot;
            return slot;
        }
    }

    ScopedDetourSlot::ScopedDetourSlot()
        : slot(std::make_shared<tailscale_endpoint::DetourRelaySlot>()), prev(std::move(active_detour_slot())) {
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
                std::vector<tailscale_endpoint::DetourRelaySlot::Retire> retire;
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
        tailscale_endpoint::EndpointRegistry::ScopedStaging staging;
    };
    ScopedRegistryStaging::ScopedRegistryStaging() : state_(std::make_unique<StagingState>()) {}
    ScopedRegistryStaging::~ScopedRegistryStaging() = default;
    auto ScopedRegistryStaging::prepare_commit() -> std::expected<void, std::string> {
        return state_->staging.prepare_commit();
    }
    auto ScopedRegistryStaging::commit_prepared() noexcept -> void { state_->staging.commit_prepared(); }
    auto ScopedRegistryStaging::commit() -> void { state_->staging.commit(); }

    namespace {
        inline auto bypass_depth_guard() noexcept -> std::optional<tailscale_endpoint::EndpointRegistry::ScopedBypass>& {
            static thread_local std::optional<tailscale_endpoint::EndpointRegistry::ScopedBypass> guard;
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

    auto validate_endpoint(config::TailscaleEndpoint const& cfg, std::string_view tag)
        -> std::expected<void, std::string> {
        if (!cfg.exit_parent.empty()) return {};
        auto opts = to_endpoint_config(cfg, tag, nullptr);
        if (!opts) return std::unexpected(opts.error());
        auto prepared = tailscale_endpoint::prepare_detail::prepare_endpoint(std::move(*opts), true);
        if (!prepared) return std::unexpected(prepared.error());
        return {};
    }

    auto prepare_one(relay::Server& server, config::TailscaleEndpoint const& cfg, std::string_view tag,
                     config::DnsRouting const* dns, std::uint64_t config_generation, ExitLinks* exits) -> std::expected<void, std::string> {
        if (cfg.l3.system)
            return std::unexpected("system-mode Tailscale endpoint cannot be registered as a userspace mesh outbound");
        if (!exits && (!cfg.exit_parent.empty() || !cfg.exit_nodes.empty()))
            return std::unexpected("Tailscale exit references require a shared outbound table");
        if (!cfg.exit_parent.empty()) {
            auto entry = exits->extract({cfg.exit_parent, cfg.exit_node});
            if (entry.empty()) return std::unexpected("unknown or duplicate Tailscale exit reference");
            auto added = server.add_mesh(std::move(entry.mapped()), cfg.l3.mtu);
            if (!added) return std::unexpected(added.error());
            return {};
        }
        auto opts = to_endpoint_config(cfg, tag, dns);
        if (!opts) return std::unexpected(opts.error());
        if (cfg.bootstrap_index && !opts->bootstrap_server)
            return std::unexpected("userspace Tailscale bootstrap resolver requires a direct IP DNS server");
        if (cfg.detour_index && *cfg.detour_index >= 2) {
            auto slot = active_detour_slot();
            if (!slot) return std::unexpected("userspace Tailscale detour requires shared outbound table");
            opts->detour_relay_slot = std::move(slot);
        }
        opts->config_generation = config_generation;
        auto mtu = opts->mtu;
        auto link = tailscale_endpoint::make_userspace(std::move(*opts), exits);
        if (!link) return std::unexpected(std::move(link.error()));
        if (auto added = server.add_mesh(std::move(*link), mtu); !added)
            return std::unexpected(added.error());
        return {};
    }

    auto make_system_service(config::TailscaleEndpoint const& cfg, std::string_view tag,
                             config::DnsRouting const* dns, std::uint64_t config_generation,
                             std::shared_ptr<relay::Server> endpoint_server)
        -> std::expected<SystemService, std::string> {
        if (!cfg.l3.system) return std::unexpected("Tailscale system service requires system = true");
        auto opts = to_endpoint_config(cfg, tag, dns);
        if (!opts) return std::unexpected(opts.error());
        if (cfg.bootstrap_index && !opts->bootstrap_server) {
            if (!endpoint_server)
                return std::unexpected("Tailscale bootstrap resolver requires runtime DNS server");
            opts->bootstrap_relay_server = endpoint_server;
            opts->bootstrap_relay_index = *cfg.bootstrap_index;
        }
        if (cfg.detour_index && *cfg.detour_index >= 2) {
            if (!endpoint_server)
                return std::unexpected("Tailscale system detour requires runtime endpoint server");
            opts->detour_relay_server = std::move(endpoint_server);
        }
        opts->config_generation = config_generation;
        return tailscale_endpoint::make_system_service(std::move(*opts));
    }

    auto resolve_dns_query(std::string_view endpoint_tag, std::string_view qname, std::uint16_t qtype,
                           bool accept_default_resolvers, bool accept_search_domain,
                           std::uint64_t config_generation) -> DnsQueryPlan {
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag, config_generation);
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
        return finalize_dns_plan(std::move(plan),svc);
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
        return tailscale_endpoint::EndpointRegistry::metadata_epoch();
    }

    auto set_dns_metadata_change_hook(void(*fn)() noexcept) noexcept -> void {
        tailscale_endpoint::set_metadata_change_hook(fn);
    }

    auto endpoint_status(std::string_view endpoint_tag) noexcept -> EndpointStatus {
        auto binding=lookup(endpoint_tag);
        if (!binding) return {};
        EndpointStatus out{.registered=true};
        nx_mesh_status status{};
        binding->mesh->status(binding->configuration,&status,[](void* c,nx_mesh_value const* value) {
            if (value->kind==NX_MESH_LOGIN_URL) static_cast<EndpointStatus*>(c)->auth_url=view(value->text);
        },&out);
        out.control_connected=status.connected;
        out.needs_login=status.needs_login;
        out.home_derp=status.region;
        return out;
    }

    auto endpoint_generation(std::string_view endpoint_tag) noexcept -> std::uint64_t {
        try {
            return tailscale_endpoint::EndpointRegistry::instance().find_generation(endpoint_tag);
        } catch (...) {
            return 0;
        }
    }

    auto cert_state_dir(std::string_view endpoint_tag) -> std::string {
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        return svc ? std::string(svc->state_dir()) : std::string{};
    }

    auto cert_domains(std::string_view endpoint_tag) -> std::vector<std::string> {
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        std::vector<std::string> result;
        if (auto binding=svc ? svc->binding() : nullptr) binding->mesh->metadata(
            binding->configuration,[](void* p,nx_mesh_value const* entry) {
                if (entry->kind==NX_MESH_CERT_DOMAIN)
                    static_cast<std::vector<std::string>*>(p)->emplace_back(view(entry->text));
            },&result);
        return result;
    }

    auto has_known_node_key(std::string_view endpoint_tag, std::array<std::uint8_t, 32> const& key) noexcept -> bool {
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        return svc && svc->has_known_node_key(key);
    }

    auto cert_get(std::string_view endpoint_tag, std::string_view sni,
                  std::int64_t now_epoch, std::int64_t min_validity_s) -> std::optional<CertPem> {
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        auto binding=svc ? svc->binding() : nullptr;
        if (!binding) return {};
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
        return tailscale_endpoint::EndpointRegistry::instance().with_authorized_slot(
            endpoint_tag, expected_generation,
            [&](std::uint64_t, std::shared_ptr<tailscale_endpoint::EndpointServices> const& svc)
                -> std::expected<void, std::string> {
                auto binding=svc ? svc->binding() : nullptr;
                if (!binding)
                    return std::unexpected("Tailscale endpoint '" + std::string(endpoint_tag) + "' is not active");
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
        return tailscale_endpoint::EndpointRegistry::instance().with_authorized_slot(
            endpoint_tag, expected_generation,
            [&](std::uint64_t, std::shared_ptr<tailscale_endpoint::EndpointServices> const& svc)
                -> std::expected<void, std::string> {
                auto binding=svc ? svc->binding() : nullptr;
                if (!binding)
                    return std::unexpected("Tailscale endpoint '" + std::string(endpoint_tag) + "' is not active");
                if (binding->mesh->cert_get(binding->configuration,text(domain),now_epoch,0,nullptr,nullptr)!=1)
                    return std::unexpected("Tailscale certificate for '" + std::string(domain) + "' is no longer authorized");
                return on_authorized(svc->state_dir());
            });
    }

    auto cert_set_dns_txt(std::string_view endpoint_tag, std::string_view domain, std::string_view txt_value,
                          std::chrono::steady_clock::time_point deadline,
                          functional::move_only_function<void(std::expected<void, std::string>)> done) -> void {
        auto binding=lookup(endpoint_tag);
        if (!binding) {
            if (done) done(std::unexpected("Tailscale endpoint '"+std::string(endpoint_tag)+"' is not active"));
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
