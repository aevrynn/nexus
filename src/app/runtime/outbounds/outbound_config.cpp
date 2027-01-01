module cli.outbounds;
import std;
import utility;
import config;
import cli.dns_transports;
import dns.corosio_query;
import relay;
import relay.plugin;
#ifdef MCPP_FEATURE_TOR
import cli.tor_config;
#endif
import rules;
import rulefile;
import state.core;
import cli.tailscale_outbound;
import cli.vpn_dns_bridge;
#ifdef MCPP_FEATURE_IP_PORT
import cli.plugin_endpoint;
#endif
namespace cli {
    namespace {
        [[gnu::cold,gnu::noinline]] auto configuration_error(std::string_view prefix,std::string_view detail)
            -> std::unexpected<std::string> {
            std::string message;
            message.reserve(prefix.size()+detail.size());
            message.append(prefix).append(detail);
            return std::unexpected(std::move(message));
        }
        // Record the actual factory slot at registration. Apply detours only
        // after the last endpoint so forward references remain valid.
        struct OutboundRegistration {
            relay::Server& server;
            std::vector<relay::OutboundDetour> detours{};
            auto finish(std::expected<std::size_t,std::string> const& added,
                        std::optional<std::size_t> detour, std::string_view prefix,
                        config::MultiplexConfig const* multiplex=nullptr) -> std::expected<void,std::string> {
                if (!added) return configuration_error(prefix,added.error());
                if (multiplex && multiplex->enabled) {
                    if (auto wrapped=server.wrap_outbound_multiplex(*added,*multiplex); !wrapped)
                        return configuration_error(prefix,wrapped.error());
                }
                if (detour) detours.push_back({*added,*detour});
                return {};
            }
        };
        auto configure_server_base(relay::Server& server, config::Config const& config,
            std::span<DnsProtection const> protection, std::uint64_t config_generation) -> std::expected<void, std::string> {
            cli::ensure_vpn_dns_bridge_registered();
            if (config.dns) {
                auto routing = build_relay_dns_routing(*config.dns, protection, config_generation);
                auto result=server.set_dns_routing(std::move(routing));
                if (!result) { return std::unexpected("DNS configuration: "+result.error().message()); }
            }
            if (auto result=server.set_direct_connect_timeout(config.direct_connect_timeout_ms); !result) {
                return configuration_error("configuration: ",result.error());
            }
            if (auto result=server.set_direct_tcp_options(config.direct_tcp_options); !result) {
                return configuration_error("configuration: ",result.error());
            }
            return {};
        }
    }
    auto build_relay_dns_routing(config::DnsRouting const& cfg,
        std::span<DnsProtection const> protection, std::uint64_t config_generation) -> relay::DnsRouting {
        relay::DnsRouting routing;
        routing.final=cfg.final;
        routing.view_finals.reserve(cfg.views.size());
        routing.servers.reserve(cfg.servers.size());
        for (auto const& view:cfg.views) routing.view_finals.push_back(view.final);
        routing.disable_cache=cfg.disable_cache;
        routing.edns=cfg.edns;
        routing.optimistic_cache_seconds=cfg.optimistic_cache_seconds;
        routing.cache_capacity=cfg.cache_capacity;
        routing.cache_max_bytes=cfg.cache_max_bytes;
        if (cfg.fakeip) routing.fakeip=relay::DnsFakeIpUpstream{cfg.fakeip->upstream,cfg.fakeip->first,cfg.fakeip->ttl_seconds,cfg.fakeip->ipv6.has_value()};
        switch (cfg.strategy) {
            case config::DnsStrategy::automatic: break;
            case config::DnsStrategy::prefer_ipv4: routing.strategy=relay::DnsStrategy::prefer_ipv4; break;
            case config::DnsStrategy::prefer_ipv6: routing.strategy=relay::DnsStrategy::prefer_ipv6; break;
            case config::DnsStrategy::ipv4_only: routing.strategy=relay::DnsStrategy::ipv4_only; break;
            case config::DnsStrategy::ipv6_only: routing.strategy=relay::DnsStrategy::ipv6_only; break;
        }
        auto valid_dns_tag = [](std::string_view tag) noexcept {
            return tag.size() <= 128 && std::ranges::all_of(tag, [](unsigned char c) {
                return std::isalnum(c) || c == '-' || c == '_' || c == '.';
            });
        };
        config::DnsRouting dynamic_dns;
        for (auto const& dns_srv : cfg.servers) {
            relay::DnsServer entry;
            if (dns_srv.upstream) entry={dns_srv.upstream->address,dns_srv.upstream->ipv6,dns_srv.upstream->port,
                                        dns_srv.upstream->tcp,dns_srv.upstream->host,dns_srv.upstream->resolver};
            else if (dns_srv.kind!=config::DnsServerKind::standard) {
                entry.address={127,0,0,1}; entry.port=53; entry.synthetic_placeholder=true;
            }
            if (dns_srv.kind == config::DnsServerKind::standard) {
                if (valid_dns_tag(dns_srv.name)) entry.name = dns_srv.name;
                else if (dns_srv.upstream && dns_srv.upstream->host.empty())
                    dynamic_dns.servers.push_back(dns_srv);
            } else {
                dynamic_dns.servers.push_back(dns_srv);
            }
            if (routing.servers.size() < protection.size())
                entry.protection=protection[routing.servers.size()];
            bool const endpoint_tunnel = endpoint_dns(dns_srv.kind);
            entry.proxy_detour=(dns_srv.upstream && (dns_srv.upstream->detour_index || dns_srv.upstream->detour_group)) || endpoint_tunnel;
            routing.servers.push_back(std::move(entry));
        }
        if (!dynamic_dns.servers.empty()) {
            cli::ensure_vpn_dns_bridge_registered(); cli::ensure_tailscale_dns_metadata_hook();
            struct DynamicDnsPublisher {
                config::DnsRouting dcfg; std::uint64_t config_generation = 0; std::mutex mu;
                utility::atomic_shared_ptr<relay::ActiveDnsContextSnapshot const> snapshot{};
                cli::EndpointDnsMetadataSubscription sub{};
                auto build() const -> std::shared_ptr<relay::ActiveDnsContextSnapshot const> {
                    auto c = cli::collect_active_dns_context(dcfg, config_generation);
                    if (c.server_addresses.empty() && c.search_domains.empty()) return {};
                    auto snap = std::make_shared<relay::ActiveDnsContextSnapshot>();
                    snap->server_addresses.reserve(c.server_addresses.size());
                    for (auto const& a : c.server_addresses) snap->server_addresses.push_back({std::string(a.server), a.address});
                    snap->search_domains.reserve(c.search_domains.size());
                    for (auto const& d : c.search_domains) snap->search_domains.push_back({std::string(d.server), std::string(d.domain)});
                    return snap;
                }
                auto refresh() noexcept -> void { try { std::lock_guard lk(mu); snapshot.store(build(), std::memory_order_release); } catch (...) {} }
            };
            auto pub = std::make_shared<DynamicDnsPublisher>();
            pub->dcfg = std::move(dynamic_dns); pub->config_generation = config_generation; pub->refresh();
            pub->sub = cli::subscribe_endpoint_dns_metadata([w = std::weak_ptr<DynamicDnsPublisher>(pub)]() noexcept { if (auto p = w.lock()) p->refresh(); });
            routing.active_dns_context = [pub = std::move(pub)]() -> std::shared_ptr<relay::ActiveDnsContextSnapshot const> {
                return cli::endpoint_dns_metadata_epoch() == 0 ? pub->build() : pub->snapshot.load(std::memory_order_acquire);
            };
        }
        for (auto const& rule : cfg.rules) routing.rules.push_back(rule);
        return routing;
    }
    auto configure_outbounds(relay::Server& server,config::Config const& config,std::span<DnsProtection const> protection,
        std::uint64_t config_generation) -> std::expected<void,std::string> {
        cli::ScopedVpnDnsBuildGeneration vpn_gen_scope(config_generation);
        if (auto base = configure_server_base(server, config, protection, config_generation); !base) return base;
        auto const proxies=config.proxy_count();
        server.reserve_outbounds(proxies+config.routable_endpoint_count());
        OutboundRegistration registration{server};
        for (auto const& named : config.quic_app_outbounds) {
            auto prepared = server.add_quic_application(named.config);
            if (auto result = registration.finish(prepared, named.config.detour_index, "QUIC application: "); !result)
                return std::unexpected(named.name + ": " + result.error());
        }
        for (auto const& named : config.masque_outbounds) {
            auto prepared = server.add_quic_tunnel(named.config);
            if (auto result = registration.finish(prepared, named.config.detour_index, "HTTP/3 tunnel: "); !result)
                return std::unexpected(named.name + ": " + result.error());
        }
        relay::plugin::ConfigurationBatch batch;
        for (auto const& named:config.tcp_proxy_outbounds) {
            auto prepared=server.add_tcp_proxy(named.config, &batch);
            auto const& mux = named.config.multiplex;
            if (auto result = registration.finish(prepared, named.config.detour_index, "TCP proxy configuration: ",
                                                  mux ? &*mux : nullptr); !result)
                return std::unexpected(named.name + ": " + result.error());
        }
        relay::plugin::EndpointProfiles profiles;
        cli::tailscale_outbound::ExitLinks exits;
        auto endpoint_index=proxies+2;
        for (auto const& ep : config.endpoints) {
            if (!ep.is_routable()) continue;
            if (auto target=ep.detour_index()) registration.detours.push_back({endpoint_index,*target});
            ++endpoint_index;
            switch (ep.kind) {
            case config::EndpointKind::wireguard:
            case config::EndpointKind::openvpn_client:
            case config::EndpointKind::openconnect:
            case config::EndpointKind::plugin: {
                auto port = relay::prepare_ip_port(ep);
                if (!port) return configuration_error(ep.name + " endpoint: ", port.error());
                if (*port) {
                    auto plugin = std::get_if<config::PluginEndpoint>(&ep.config);
                    auto carrier = plugin && plugin->spec.host ? plugin->spec.host->index : std::nullopt;
                    if (auto r = registration.finish(server.add_ip_port(std::move(*port)), carrier, ep.name + " IP port: "); !r) return r;
                    break;
                }
#ifdef MCPP_FEATURE_IP_PORT
                auto const& p = std::get<config::PluginEndpoint>(ep.config);
                if (auto r = plugin_endpoint::prepare(server, ep.name, profiles, p); !r) return configuration_error("plugin endpoint: ", r.error());
                break;
#else
                return std::unexpected("shared endpoint requires mesh support");
#endif
            }
            case config::EndpointKind::tailscale:
                if (auto r = cli::tailscale_outbound::prepare_one(server, std::get<config::TailscaleEndpoint>(ep.config), ep.name,
                        config.dns ? &*config.dns : nullptr, config_generation, &exits); !r)
                    return configuration_error("Tailscale endpoint configuration: ",r.error());
                break;
            case config::EndpointKind::masque_client: {
                auto const& client = std::get<config::Http3ClientEndpoint>(ep.config);
                if (auto r = server.add_quic_tunnel(client, &client.l3); !r)
                    return configuration_error("HTTP/3 client endpoint configuration: ", r.error());
                break;
            }
            case config::EndpointKind::ip_listener:
            case config::EndpointKind::masque_server:
                break;
            }
        }
        if (auto result=server.set_outbound_detours(registration.detours); !result) {
            return configuration_error("configuration: ",result.error());
        }
        return {};
    }
    auto build_shared_outbounds(config::Config const& config, std::span<DnsProtection const> protection,
        std::uint64_t config_generation) -> std::expected<relay::SharedOutboundsHandle, std::string> {
        auto builder = relay::Server::create_routing_only();
        if (!builder) return std::unexpected("cannot initialize shared outbound builder: " + builder.error().message());
        cli::tailscale_outbound::ScopedDetourSlot ts_slot;
        if (auto ok = configure_outbounds(**builder, config, protection, config_generation); !ok) return std::unexpected(std::move(ok.error()));
        // Service-provided exits follow the configured route slots. Adding one
        // cannot shadow a user tag or change the default route.
        std::optional<std::size_t> service_outbound;
        if (config.services.tor) {
#ifdef MCPP_FEATURE_TOR
            auto outbound = cli::tor::outbound(*config.services.tor);
            if (!outbound) return std::unexpected(std::move(outbound.error()));
            auto added = (*builder)->add_tcp_proxy(*outbound);
            if (!added) return configuration_error("tor outbound registration failed: ", added.error());
            service_outbound = *added;
#else
            return std::unexpected("Tor outbound requires the tor build feature");
#endif
        }
        auto shared = (*builder)->share_outbounds(config_generation, service_outbound);
        if (!shared) return std::unexpected(std::move(shared.error()));
        ts_slot.publish(*shared);
        return *shared;
    }
    auto outbounds_config_generation(relay::SharedOutboundsHandle const& handle) noexcept -> std::uint64_t {
        return handle ? handle->config_generation() : 0;
    }
    auto configure_outbounds(relay::Server& server, config::Config const& config,
        std::span<DnsProtection const> protection, relay::SharedOutboundsHandle shared,
        std::uint64_t config_generation) -> std::expected<void, std::string> {
        if (!shared) return configure_outbounds(server, config, protection, config_generation);
        if (auto base = configure_server_base(server, config, protection, config_generation); !base) return base;
        if (auto attached = server.use_shared_outbounds(std::move(shared)); !attached)
            return configuration_error("configuration: ",attached.error());
        return {};
    }
    namespace {
        using SecretHashes = std::vector<std::pair<std::string, std::string>>;
        auto hash_secret_paths(std::vector<std::string_view>& paths, SecretHashes const& extra_hashes = {},
                               SecretHashes prehashed = {}) -> std::expected<std::string, std::string> {
            std::ranges::sort(prehashed);
            prehashed.erase(std::unique(prehashed.begin(), prehashed.end(),
                [](auto const& a, auto const& b) { return a.first == b.first; }), prehashed.end());
            std::ranges::sort(paths);
            paths.erase(std::unique(paths.begin(), paths.end()), paths.end());
            // A hosts file already read by the resolver must use that exact digest.
            std::string summary;
            summary.reserve((prehashed.size() + paths.size() + extra_hashes.size()) * 64);
            auto append = [&](std::string_view key, std::string_view digest) {
                summary.append(key); summary.push_back('\0'); summary.append(digest);
            };
            auto known = prehashed.begin();
            for (auto const& path : paths) {
                while (known != prehashed.end() && known->first < path) {
                    append(known->first, known->second);
                    ++known;
                }
                if (known != prehashed.end() && known->first == path) continue;
                auto content = ::rulefile::read_regular_file(path);
                if (!content) return std::unexpected("outbound credential file " + std::string(path) + ": " + content.error());
                auto digest = ::state::fingerprint(std::as_bytes(std::span(*content)));
                if (!content->empty()) utility::secure_zero(content->data(), content->size());
                append(path, {reinterpret_cast<char const*>(digest.data()), digest.size()});
            }
            for (; known != prehashed.end(); ++known) append(known->first, known->second);
            for (auto const& [k, d] : extra_hashes) append(k, d);
            auto master = ::state::fingerprint(std::as_bytes(std::span(summary)));
            return std::string(reinterpret_cast<char const*>(master.data()), master.size());
        }
    }

    auto outbound_secrets_fingerprint(config::Config const& cfg) -> std::expected<std::string,std::string> {
        CredentialPaths paths;
        if (cfg.certificate) paths.add(cfg.certificate->ca_file);
        cfg.visit_outbound_lists([&](auto const& entries, std::string_view) {
            for (auto const& entry : entries) paths.outbound(entry.config);
            return true;
        });
        for (auto const& entry : cfg.inbounds) paths.inbound(entry);
        for (auto const& ep : cfg.endpoints) paths.endpoint(ep);
        if (!paths.status) return std::unexpected(std::move(paths.status.error()));
        return hash_secret_paths(paths.files);
    }

    auto system_endpoint_secrets_fingerprint(config::Config const& cfg, route_config::RuleFileInput* rule_input,
        std::optional<functional::function_ref<std::optional<std::string>(std::size_t)>> hosts_lookup) -> std::expected<std::string, std::string> {
        if (cfg.services.plugins.empty() && std::ranges::none_of(cfg.endpoints, [](auto const& ep) {
                return ep.kind == config::EndpointKind::masque_server || ep.is_system();
            })) return std::string{};
        CredentialPaths paths;
        SecretHashes hosts_hashes;
        bool uses_dns_view = false;
        auto add = [&](std::string_view path) { paths.add(path); };
        auto add_slot = [&](std::size_t index) -> std::optional<masque_reload_detail::Dependencies> {
            std::size_t base = 2;
            std::optional<masque_reload_detail::Dependencies> result;
            if (!cfg.visit_outbound_lists([&](auto const& entries, std::string_view) {
                if (index - base < entries.size()) {
                    auto const& profile = entries[index - base].config;
                    paths.outbound(profile);
                    result.emplace(profile);
                    return false;
                }
                base += entries.size();
                return true;
            })) return result;
            for (auto const& ep : cfg.endpoints) {
                if (!ep.is_routable() || base++ != index) continue;
                paths.endpoint(ep);
                return masque_reload_detail::Dependencies(cfg, ep);
            }
            return {};
        };
        std::unordered_set<std::size_t> seen_out, seen_dns;
        auto visit_dns = [&](auto& self_dns, auto& self_out, std::optional<std::size_t> boot) -> void {
            if (!boot || !cfg.dns || !seen_dns.insert(*boot).second) return;
            if (*boot < cfg.dns->servers.size()) {
                auto const& srv = cfg.dns->servers[*boot];
                std::optional<std::size_t> ep_slot;
                if (endpoint_dns(srv.kind) && !srv.endpoint_tag.empty() && dns_endpoint_slot(cfg, srv.kind, srv.endpoint_tag, ep_slot) && ep_slot)
                    self_out(self_out, self_dns, *ep_slot);
                if (srv.kind == config::DnsServerKind::hosts && !srv.hosts_file.empty()) {
                    if (auto h = hosts_lookup ? (*hosts_lookup)(*boot) : std::nullopt) hosts_hashes.emplace_back(srv.hosts_file, std::move(*h));
                    else add(srv.hosts_file);
                }
                if (!srv.upstream) return;
                if (srv.upstream->tls) add(srv.upstream->tls->ca_file);
                if (srv.upstream->detour_index && *srv.upstream->detour_index >= 2) self_out(self_out, self_dns, *srv.upstream->detour_index);
                self_dns(self_dns, self_out, srv.upstream->resolver);
            } else if (std::size_t vi = *boot - cfg.dns->servers.size(); vi < cfg.dns->views.size()) {
                uses_dns_view = true; self_dns(self_dns, self_out, cfg.dns->views[vi].final);
                for (auto const& rule : cfg.dns->rules) if (rule.action == policy::DnsAction::route || rule.action == policy::DnsAction::evaluate) self_dns(self_dns, self_out, rule.server);
                for (auto const& srv : cfg.dns->servers) if (endpoint_dns(srv.kind) && !srv.endpoint_tag.empty()) {
                    std::optional<std::size_t> ep_slot;
                    if (dns_endpoint_slot(cfg, srv.kind, srv.endpoint_tag, ep_slot) && ep_slot) self_out(self_out, self_dns, *ep_slot);
                }
            }
        };
        auto visit_out = [&](auto& self_out, auto& self_dns, std::size_t cur) -> void {
            if (cur < 2 || !seen_out.insert(cur).second) return;
            auto deps = add_slot(cur);
            if (!deps) {
                paths.status = std::unexpected("invalid system endpoint outbound dependency");
                return;
            }
            self_dns(self_dns, self_out, deps->resolver);
            if (deps->host) self_out(self_out, self_dns, *deps->host);
            if (deps->detour) self_out(self_out, self_dns, *deps->detour);
        };
        for (auto const& service : cfg.services.plugins) {
            paths.plugin(service.spec);
            if (auto host = masque_reload_detail::host_stream(service.spec)) visit_out(visit_out, visit_dns, *host);
        }
        bool has_sys_client = false;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind != config::EndpointKind::masque_server && !ep.is_system()) continue;
            if (ep.is_system()) has_sys_client = true;
            paths.endpoint(ep);
            masque_reload_detail::Dependencies deps(cfg, ep);
            visit_dns(visit_dns, visit_out, deps.resolver);
            if (deps.host) visit_out(visit_out, visit_dns, *deps.host);
            if (deps.detour) visit_out(visit_out, visit_dns, *deps.detour);
        }
        if (!paths.status) return std::unexpected(std::move(paths.status.error()));
        if (has_sys_client && cfg.certificate) add(cfg.certificate->ca_file);
        std::vector<std::pair<std::string, std::string>> dns_hashes;
        if (uses_dns_view && cfg.dns) {
            for (std::size_t i = 0; i < cfg.dns->rule_files.size(); ++i) {
                auto const& rf = cfg.dns->rule_files[i].file;
                std::string key = !rf.inline_kdl.empty() ? std::format("dns-inline:{}", i) : (!rf.url.empty() ? rf.url : rf.path), scratch;
                std::string_view bytes = rf.inline_kdl;
                if (rf.inline_kdl.empty()) {
                    if (rule_input) { auto rd = rule_input->read(key); if (!rd) return std::unexpected("DNS rule-set " + key + ": " + rd.error()); bytes = *rd; }
                    else if (!rf.path.empty()) { auto rd = ::rulefile::read_regular_file(rf.path, rules::max_input_bytes); if (!rd) return std::unexpected("DNS rule-set " + rf.path + ": " + rd.error()); scratch = std::move(*rd); bytes = scratch; }
                    else return std::unexpected("DNS remote rule-set requires seeded input: " + key);
                }
                auto d = ::state::fingerprint(std::as_bytes(std::span(bytes)));
                dns_hashes.emplace_back(std::move(key), std::string(reinterpret_cast<char const*>(d.data()), d.size()));
            }
            std::ranges::sort(dns_hashes);
        }
        return hash_secret_paths(paths.files, dns_hashes, std::move(hosts_hashes));
    }
}
