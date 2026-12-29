module cli.tailscale_outbound;
import std;
import config;
import functional;
import relay;
import cli.tailscale_endpoint;
import cli.tailscale_registry;
import platform.ip_address;
import net.udp_socket;
import tailscale.cert_client;
import tailscale.control_key_fetch;
import tailscale.dns_transport;
import tailscale.magic_dns;

namespace cli::tailscale_outbound {
    namespace {
        namespace cc = tailscale::cert_client;
        namespace ckf = tailscale::control_key_fetch;
        namespace dt = tailscale::dns_transport;

        auto parse_ip_ep(std::string_view text, std::uint16_t port = 0) -> std::optional<net::UdpEndpoint> {
            auto ip = platform::parse_ip_address(text);
            if (!ip) return {};
            auto fam = static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6);
            return net::UdpEndpoint{fam, ip->bytes, port};
        }

        auto parse_mkey(std::string_view text, std::array<std::uint8_t, 32>& out) -> bool {
            if (text.starts_with("mkey:")) text.remove_prefix(5);
            if (text.size() != 64) return false;
            for (auto& byte : out) {
                unsigned value = 0;
                auto [end, ec] = std::from_chars(text.data(), text.data() + 2, value, 16);
                if (ec != std::errc{} || end != text.data() + 2) return false;
                byte = static_cast<std::uint8_t>(value);
                text.remove_prefix(2);
            }
            return std::ranges::any_of(out, [](auto b) { return b != 0; });
        }

        auto convert_relay(config::TailscaleDerp const& d) -> std::expected<tailscale_endpoint::RelayConfig, std::string> {
            tailscale_endpoint::RelayConfig r;
            r.region = d.region;
            r.host = d.host;
            r.port = d.port ? d.port : std::uint16_t{443};
            r.authority = d.authority.empty() ? (d.port && d.port != 443 ? (d.host + ":" + std::to_string(d.port)) : d.host) : d.authority;
            r.server_name = d.server_name.empty() ? d.host : d.server_name;
            r.ca_file = d.ca_file;
            if (auto ip = parse_ip_ep(d.host, r.port)) r.server = *ip;
            if (!d.public_key.empty()) {
                std::array<std::uint8_t, 32> key{};
                if (!parse_mkey(d.public_key, key)) return std::unexpected("invalid Tailscale DERP public-key");
                r.pin = key;
            }
            return r;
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
            out.tag = std::string(tag);
            out.name = cfg.hostname.empty() ? std::string(tag) : cfg.hostname;
            out.interface = cfg.l3.interface_name.empty() ? "ts0" : cfg.l3.interface_name;
            out.mtu = cfg.l3.mtu;
            out.system = cfg.l3.system;
            out.ephemeral = cfg.ephemeral;
            out.accept_routes = cfg.accept_routes;
            out.discover_paths = cfg.discover_paths;
            out.exit_node_name = cfg.exit_node;
            out.exit_nodes = cfg.exit_nodes;
            out.exit_node_allow_lan_access = cfg.exit_node_allow_lan_access;
            out.advertise_routes = cfg.advertise_routes;
            if (cfg.ca_file) out.ca_file = *cfg.ca_file;
            out.auth_key_file = cfg.auth_key_file;
            out.state_dir = cfg.state_dir;
            out.detour_index = cfg.detour_index;
            out.tcp_options = cfg.tcp_options;
            out.bootstrap_server = extract_bootstrap(cfg, dns);

            auto url_text = ckf::normalize_control_url(cfg.control_url);
            auto parsed = ckf::parse_control_url(url_text, url_text.starts_with("http://"));
            if (!parsed) return std::unexpected("invalid Tailscale control-url");
            out.control_url = std::string(url_text);
            out.authority = parsed->authority;
            out.server_name = cfg.control_server_name.empty() ? parsed->host : cfg.control_server_name;
            out.control_port = cfg.control_port != 443 ? cfg.control_port : parsed->port;
            out.control_host = parsed->host;
            if (cfg.control_address) {
                if (auto ip = parse_ip_ep(*cfg.control_address, out.control_port)) {
                    out.control = *ip;
                } else {
                    out.control_host = *cfg.control_address;
                }
            }
            if (cfg.control_key) {
                std::array<std::uint8_t, 32> key{};
                if (!parse_mkey(*cfg.control_key, key))
                    return std::unexpected("invalid Tailscale control-key (expected mkey:<64-hex>)");
                out.pin = key;
            }
            if (auto ip = parse_ip_ep(cfg.listen_host, cfg.listen_port)) out.listen = *ip;
            else out.listen = net::UdpEndpoint{4, {0, 0, 0, 0}, cfg.listen_port};
            if (cfg.stun_server) {
                auto hp = platform::split_host_port(*cfg.stun_server, false);
                if (!hp) return std::unexpected("invalid Tailscale stun-server");
                if (auto ip = parse_ip_ep(hp->host, hp->port)) out.stun_server = *ip;
                else { out.stun_host = std::string(hp->host); out.stun_port = hp->port; }
            }
            if (cfg.derp) {
                auto r = convert_relay(*cfg.derp);
                if (!r) return std::unexpected(r.error());
                out.relay = std::move(*r);
            }
            for (auto const& cand : cfg.derp_candidates) {
                auto r = convert_relay(cand);
                if (!r) return std::unexpected(r.error());
                out.relay_candidates.push_back(std::move(*r));
            }
            return out;
        }

        auto convert_action(dt::Action a) noexcept -> DnsAction {
            switch (a) {
            case dt::Action::not_ready: return DnsAction::not_ready;
            case dt::Action::answer_local: return DnsAction::answer_local;
            case dt::Action::nxdomain: return DnsAction::nxdomain;
            case dt::Action::forward: return DnsAction::forward;
            case dt::Action::no_default_resolvers: return DnsAction::no_default_resolvers;
            }
            return DnsAction::not_ready;
        }

        auto convert_forward(dt::ForwardAttempt const& src) -> DnsForwardStep {
            DnsForwardStep step;
            step.query_name = src.query_name;
            step.is_default_resolver = src.is_default_resolver;
            for (auto const& up : src.upstreams) {
                if (auto ip = platform::parse_ip_address(up.addr)) {
                    step.upstreams.push_back({*ip, up.port ? up.port : std::uint16_t{53}});
                }
            }
            return step;
        }

        auto convert_decision(dt::QueryDecision const& src) -> DnsQueryPlan {
            DnsQueryPlan plan;
            plan.action = convert_action(src.action);
            plan.canonical_qname = src.canonical_qname;
            plan.ipv4 = src.ipv4;
            plan.ipv6 = src.ipv6;
            plan.ptr_targets = src.ptr_targets;
            plan.ttl_s = src.ttl_s;
            for (auto const& f : src.forwards) {
                auto step = convert_forward(f);
                if (!step.upstreams.empty()) plan.forwards.push_back(std::move(step));
            }
            return plan;
        }

        auto describe_cert_error(cc::Failure f) -> std::string {
            switch (f.error) {
            case cc::Error::invalid_domain: return "invalid certificate domain";
            case cc::Error::domain_not_allowed: return "certificate domain not authorized by Tailscale CertDomains";
            case cc::Error::invalid_request: return "invalid /machine/set-dns request";
            case cc::Error::invalid_key: return "invalid Tailscale node key";
            case cc::Error::http_status: return "Tailscale /machine/set-dns HTTP status " + std::to_string(f.status);
            case cc::Error::timeout: return "Tailscale /machine/set-dns timed out";
            case cc::Error::size: return "Tailscale /machine/set-dns reply too large";
            case cc::Error::json:
            case cc::Error::schema: return "malformed Tailscale /machine/set-dns reply";
            case cc::Error::transport: return "Tailscale control channel unavailable";
            }
            return "Tailscale certificate error";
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
    auto ScopedDetourSlot::publish(relay::SharedOutboundsHandle h) noexcept -> void {
        if (slot) { slot->publish(std::move(h)); published = true; }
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
        bool const is_sys = svc->is_system_mode();
        auto engine = svc->dns_engine();
        if (!engine || !engine->ready()) return DnsQueryPlan{.action = DnsAction::not_ready, .system_mode = is_sys};
        auto norm = tailscale::magic_dns::normalize_name(qname);
        if (norm.empty()) return DnsQueryPlan{.action = DnsAction::nxdomain, .system_mode = is_sys};

        if (accept_search_domain && !norm.contains('.')) {
            auto bare = engine->resolve_exact(norm, qtype, false);
            if (bare.action == dt::Action::answer_local) {
                auto out = convert_decision(bare);
                out.system_mode = is_sys;
                return out;
            }
            DnsQueryPlan combined;
            combined.action = DnsAction::nxdomain;
            combined.system_mode = is_sys;
            combined.canonical_qname = norm;
            combined.ttl_s = bare.ttl_s;
            for (auto const& sd : engine->search_domains()) {
                auto expanded = norm + "." + sd;
                auto step = engine->resolve_exact(expanded, qtype, false);
                if (step.action == dt::Action::answer_local) {
                    if (combined.forwards.empty()) {
                        auto out = convert_decision(step);
                        out.system_mode = is_sys;
                        out.canonical_qname = norm;
                        return out;
                    }
                    break;
                }
                if (step.action == dt::Action::forward) {
                    for (auto const& f : step.forwards) {
                        auto conv = convert_forward(f);
                        if (!conv.upstreams.empty()) {
                            combined.action = DnsAction::forward;
                            combined.forwards.push_back(std::move(conv));
                        }
                    }
                }
            }
            return finalize_dns_plan(std::move(combined), svc);
        }
        auto out = convert_decision(engine->resolve_exact(norm, qtype, accept_default_resolvers));
        out.system_mode = is_sys;
        return finalize_dns_plan(std::move(out), svc);
    }

    auto dns_metadata(std::string_view endpoint_tag, std::uint64_t config_generation) -> DnsMetadata {
        DnsMetadata out;
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag, config_generation);
        if (!svc) return out;
        if (auto eng = svc->dns_engine(); eng && eng->ready()) {
            out.server_addresses = eng->server_addresses();
            out.search_domains = eng->search_domains();
        }
        return out;
    }

    auto dns_metadata_epoch() noexcept -> std::uint64_t {
        return tailscale_endpoint::EndpointRegistry::metadata_epoch();
    }

    auto set_dns_metadata_change_hook(void(*fn)() noexcept) noexcept -> void {
        tailscale_endpoint::set_metadata_change_hook(fn);
    }

    auto endpoint_status(std::string_view endpoint_tag) noexcept -> EndpointStatus {
        try {
            auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag);
            if (!svc) return {};
            auto [needs_login, auth_url] = svc->auth_state();
            return EndpointStatus{true, svc->control_connected(), svc->home_derp(), needs_login, std::move(auth_url)};
        } catch (...) {
            return {};
        }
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
        if (!svc || !svc->cert_coordinator()) return {};
        return svc->cert_coordinator()->cert_domains();
    }

    auto has_known_node_key(std::string_view endpoint_tag, std::array<std::uint8_t, 32> const& key) noexcept -> bool {
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        return svc && svc->has_known_node_key(key);
    }

    auto cert_get(std::string_view endpoint_tag, std::string_view sni,
                  std::int64_t now_epoch, std::int64_t min_validity_s) -> std::optional<CertPem> {
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        if (!svc || !svc->cert_coordinator()) return std::nullopt;
        auto found = svc->cert_coordinator()->get_certificate(sni, now_epoch, min_validity_s);
        if (!found) return std::nullopt;
        CertPem out;
        out.cert_pem = found->cert_pem;
        out.key_pem = found->key_pem;
        out.not_before_epoch = found->not_before_epoch;
        out.not_after_epoch = found->not_after_epoch;
        out.domains = found->domains;
        return out;
    }

    auto cert_store_for_generation(std::string_view endpoint_tag, std::uint64_t expected_generation,
                                   std::string_view domain, CertPem cert, CertCommitFn on_authorized)
        -> std::expected<void, std::string> {
        return tailscale_endpoint::EndpointRegistry::instance().with_authorized_slot(
            endpoint_tag, expected_generation,
            [&](std::uint64_t, std::shared_ptr<tailscale_endpoint::EndpointServices> const& svc)
                -> std::expected<void, std::string> {
                if (!svc || !svc->cert_coordinator())
                    return std::unexpected("Tailscale endpoint '" + std::string(endpoint_tag) + "' is not active");
                cc::CachedCertificate cached;
                cached.cert_pem = std::move(cert.cert_pem);
                cached.key_pem = std::move(cert.key_pem);
                cached.not_before_epoch = cert.not_before_epoch;
                cached.not_after_epoch = cert.not_after_epoch;
                cached.domains = std::move(cert.domains);
                auto res = svc->cert_coordinator()->store_certificate(domain, std::move(cached));
                if (!res) return std::unexpected(describe_cert_error(res.error()));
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
                if (!svc || !svc->cert_coordinator())
                    return std::unexpected("Tailscale endpoint '" + std::string(endpoint_tag) + "' is not active");
                if (!svc->cert_coordinator()->get_certificate(domain, now_epoch))
                    return std::unexpected("Tailscale certificate for '" + std::string(domain) + "' is no longer authorized");
                return on_authorized(svc->state_dir());
            });
    }

    auto cert_set_dns_txt(std::string_view endpoint_tag, std::string_view domain, std::string_view txt_value,
                          std::chrono::steady_clock::time_point deadline,
                          functional::move_only_function<void(std::expected<void, std::string>)> done) -> void {
        auto svc = tailscale_endpoint::EndpointRegistry::instance().find(endpoint_tag);
        if (!svc) {
            if (done) done(std::unexpected("Tailscale endpoint '" + std::string(endpoint_tag) + "' is not active"));
            return;
        }
        svc->submit_set_dns(std::string(domain), std::string(txt_value), deadline,
            [cb = std::move(done)](std::expected<void, cc::Failure> res) mutable {
                if (!cb) return;
                if (res) cb({});
                else cb(std::unexpected(describe_cert_error(res.error())));
            });
    }
}
