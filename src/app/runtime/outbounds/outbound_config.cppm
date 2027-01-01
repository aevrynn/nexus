export module cli.outbounds;
import std;
import config;
import config.kdl_common;
import functional;
import platform.socket_options;
import cli.dns_transports;
import cli.route_files;
import relay;

export namespace cli {
    [[nodiscard]] auto build_relay_dns_routing(config::DnsRouting const&,
        std::span<DnsProtection const> = {},std::uint64_t config_generation = 0) -> relay::DnsRouting;
    [[gnu::cold]] auto configure_outbounds(relay::Server&,config::Config const&,std::span<DnsProtection const>,
        std::uint64_t config_generation = 0) -> std::expected<void,std::string>;
    [[nodiscard, gnu::cold]] auto start_outbound_context(config::Config const&, std::span<DnsProtection const>,
        std::size_t selected_outbound)
        -> std::expected<std::unique_ptr<relay::Server>, std::string>;
    // Build all outbound TunnelFactories once per generation so multiple listeners
    // share one immutable SharedOutboundsHandle without duplicating profiles or credentials.
    [[nodiscard, gnu::cold]] auto build_shared_outbounds(config::Config const&,std::span<DnsProtection const>,
        std::uint64_t config_generation = 0)
        -> std::expected<relay::SharedOutboundsHandle,std::string>;
    // Return the configuration generation recorded when a SharedOutboundsHandle was constructed (0 if unknown).
    [[nodiscard]] auto outbounds_config_generation(relay::SharedOutboundsHandle const&) noexcept -> std::uint64_t;
    // Configure DNS routing and direct socket options on a server and attach a shared outbound table.
    [[gnu::cold]] auto configure_outbounds(relay::Server&,config::Config const&,std::span<DnsProtection const>,
        relay::SharedOutboundsHandle,std::uint64_t config_generation = 0) -> std::expected<void,std::string>;
    [[nodiscard]] auto outbound_secrets_fingerprint(config::Config const&) -> std::expected<std::string,std::string>;
    [[nodiscard]] auto system_endpoint_secrets_fingerprint(config::Config const&, route_config::RuleFileInput* = nullptr,
        std::optional<functional::function_ref<std::optional<std::string>(std::size_t)>> = std::nullopt) -> std::expected<std::string,std::string>;

    namespace masque_reload_detail {
        constexpr auto same_opt = [](auto const& a, auto const& b, auto cmp) noexcept -> bool {
            return bool(a) == bool(b) && (!a || cmp(*a, *b));
        };
        inline auto same_http_upgrade(config::HttpUpgradeTransport const& a, config::HttpUpgradeTransport const& b) noexcept -> bool {
            return a.host == b.host && a.path == b.path && a.websocket == b.websocket &&
                a.max_early_data == b.max_early_data && a.early_data_header_name == b.early_data_header_name &&
                std::ranges::equal(a.headers, b.headers, [](auto const& x, auto const& y) noexcept {
                    return x.name == y.name && x.value == y.value;
                });
        }
        inline auto same_grpc(config::GrpcTransport const& a, config::GrpcTransport const& b) noexcept -> bool {
            return a.service_name == b.service_name && a.authority == b.authority && a.response_policy == b.response_policy &&
                a.input_window == b.input_window && a.message_bytes == b.message_bytes && a.hunk_bytes == b.hunk_bytes &&
                a.output_bytes == b.output_bytes && a.output_messages == b.output_messages && a.library_bytes == b.library_bytes &&
                a.max_sessions == b.max_sessions && a.max_concurrent_streams == b.max_concurrent_streams &&
                a.idle_timeout_ms == b.idle_timeout_ms &&
                a.ping_timeout_ms == b.ping_timeout_ms && a.permit_without_stream == b.permit_without_stream;
        }
        inline auto same_outbound(config::QuicAppOutbound const& a, config::QuicAppOutbound const& b)
            noexcept -> bool { return a == b; }
        inline auto same_outbound(config::Http3TunnelPlan const& a, config::Http3TunnelPlan const& b)
            noexcept -> bool { return a == b; }
        inline auto same_outbound(config::TcpProxyOutbound const& a, config::TcpProxyOutbound const& b)
            noexcept -> bool {
            return a.plugin == b.plugin && a.protocol == b.protocol && a.udp == b.udp &&
                a.http_version == b.http_version && a.multiplex == b.multiplex &&
                a.finalmask == b.finalmask && a.http_channel == b.http_channel &&
                same_opt(a.transport, b.transport, same_http_upgrade) && same_opt(a.grpc, b.grpc, same_grpc) &&
                a.connection_rotation_ms == b.connection_rotation_ms && a.max_sessions == b.max_sessions &&
                a.handshake_timeout_ms == b.handshake_timeout_ms && a.idle_timeout_ms == b.idle_timeout_ms &&
                a.native_bytes == b.native_bytes && a.tls == b.tls && a.host == b.host &&
                a.username == b.username && a.password_file == b.password_file && a.port == b.port &&
                a.connect_timeout_ms == b.connect_timeout_ms && a.bootstrap_resolver == b.bootstrap_resolver &&
                a.detour == b.detour && a.bootstrap_index == b.bootstrap_index && a.detour_index == b.detour_index &&
                a.tcp_options == b.tcp_options;
        }

        inline auto host_stream(config::PluginSpec const& spec) noexcept -> std::optional<std::size_t> {
            return spec.host ? spec.host->index : std::nullopt;
        }
        inline auto endpoint_plugin(auto const& endpoint) noexcept -> config::PluginSpec const& {
            if constexpr (requires { endpoint.spec; }) return endpoint.spec;
            else return endpoint.application;
        }
        struct Dependencies {
            std::optional<std::size_t> detour, resolver, host;
            std::span<config::MeshEndpoint::ChannelDetour const> channels;
            explicit Dependencies(auto const& outbound) noexcept
                : detour(outbound.detour_index), resolver(outbound.bootstrap_index) {
                if constexpr (requires { outbound.plugin; }) {
                    if constexpr (std::same_as<decltype(outbound.plugin), config::PluginSpec>)
                        host = host_stream(outbound.plugin);
                    else if (outbound.plugin) host = host_stream(*outbound.plugin);
                } else if constexpr (requires { outbound.application; }) {
                    host = host_stream(outbound.application);
                }
            }
            Dependencies(config::Config const& cfg, config::NamedEndpoint const& endpoint)
                : detour(endpoint.detour_index()), resolver(endpoint.bootstrap_index()) {
                if (auto* mesh=std::get_if<config::MeshEndpoint>(&endpoint.config)) channels=mesh->channel_detours;
                host = std::visit([&](auto const& value) {
                    if constexpr (requires { value.exit_parent; })
                        if (!value.exit_parent.empty()) return config::configured_outbound_index(cfg, value.exit_parent);
                    return host_stream(endpoint_plugin(value));
                }, endpoint.config);
            }
            auto operator==(Dependencies const& other) const -> bool {
                return detour==other.detour && resolver==other.resolver && host==other.host &&
                    std::ranges::equal(channels,other.channels);
            }
        };

        // Use the same physical order as registration. Two lists can shift
        // independently when another outbound was inserted before this hop.
        inline auto matching_dependencies(config::Config const& running, config::Config const& candidate,
                                          std::size_t index) -> std::optional<Dependencies> {
            std::size_t left = 2, right = 2;
            std::optional<Dependencies> result;
            bool endpoints = config::Config::visit_outbound_members([&](auto field, std::string_view) {
                auto const& a = running.*field;
                auto const& b = candidate.*field;
                bool first = index - left < a.size(), second = index - right < b.size();
                if (first && second) {
                    auto const& old = a[index - left];
                    auto const& next = b[index - right];
                    if (old.name == next.name && same_outbound(old.config, next.config))
                        result.emplace(old.config);
                }
                left += a.size();
                right += b.size();
                return !first && !second;
            });
            if (!endpoints) return result;
            auto find = [&](config::Config const& cfg, std::size_t base) -> config::NamedEndpoint const* {
                for (auto const& ep : cfg.endpoints)
                    if (ep.is_routable() && base++ == index) return &ep;
                return nullptr;
            };
            auto const* a = find(running, left);
            auto const* b = find(candidate, right);
            if (!a || !b || a->name != b->name || a->config != b->config) return {};
            Dependencies deps(running, *a);
            if (deps != Dependencies(candidate, *b)) return {};
            return deps;
        }
        inline auto same_chain(config::Config const& running, config::Config const& candidate,
                               std::optional<std::size_t> start_det, std::optional<std::size_t> start_boot) noexcept -> bool {
            try {
                std::unordered_set<std::size_t> seen_out, seen_dns;
                auto check_dns = [&](auto& self_dns, auto& self_out, std::optional<std::size_t> bidx) -> bool {
                    if (!bidx) return true;
                    if (!seen_dns.insert(*bidx).second) return true;
                    if (!running.dns || !candidate.dns) return false;
                    if (running.dns->strategy != candidate.dns->strategy ||
                        running.dns->edns != candidate.dns->edns ||
                        running.dns->disable_cache != candidate.dns->disable_cache ||
                        running.dns->optimistic_cache_seconds != candidate.dns->optimistic_cache_seconds)
                        return false;
                    if (*bidx < running.dns->servers.size()) {
                        if (*bidx >= candidate.dns->servers.size()) return false;
                        auto const &rs = running.dns->servers[*bidx], &cs = candidate.dns->servers[*bidx];
                        if (rs != cs) return false;
                        if (endpoint_dns(rs.kind) && !rs.endpoint_tag.empty()) {
                            std::optional<std::size_t> r_slot, c_slot;
                            if (!dns_endpoint_slot(running, rs.kind, rs.endpoint_tag, r_slot) ||
                                !dns_endpoint_slot(candidate, cs.kind, cs.endpoint_tag, c_slot) ||
                                r_slot != c_slot) return false;
                            if (r_slot && !self_out(self_out, self_dns, *r_slot)) return false;
                        }
                        if (rs.upstream) {
                            if (rs.upstream->detour_index && *rs.upstream->detour_index >= 2 &&
                                !self_out(self_out, self_dns, *rs.upstream->detour_index)) return false;
                            if (!self_dns(self_dns, self_out, rs.upstream->resolver)) return false;
                        }
                        return true;
                    }
                    if (*bidx < candidate.dns->servers.size()) return false;
                    std::size_t const rvi = *bidx - running.dns->servers.size();
                    std::size_t const cvi = *bidx - candidate.dns->servers.size();
                    if (rvi >= running.dns->views.size() || cvi >= candidate.dns->views.size()) return false;
                    auto const &rv = running.dns->views[rvi], &cv = candidate.dns->views[cvi];
                    if (rv.name != cv.name || rv.final != cv.final ||
                        running.dns->policy_signature != candidate.dns->policy_signature) return false;
                    auto collects_meta = [](config::DnsServer const& s) noexcept {
                        return (s.kind == config::DnsServerKind::standard && s.upstream && s.upstream->port != 0 && s.upstream->host.empty()) ||
                            (s.kind != config::DnsServerKind::standard && s.kind != config::DnsServerKind::hosts);
                    };
                    std::size_t rmi = 0, cmi = 0;
                    for (;;) {
                        while (rmi < running.dns->servers.size() && !collects_meta(running.dns->servers[rmi])) ++rmi;
                        while (cmi < candidate.dns->servers.size() && !collects_meta(candidate.dns->servers[cmi])) ++cmi;
                        bool const rd = rmi >= running.dns->servers.size(), cd = cmi >= candidate.dns->servers.size();
                        if (rd != cd) return false;
                        if (rd) break;
                        auto const &rs = running.dns->servers[rmi++], &cs = candidate.dns->servers[cmi++];
                        if (rs.kind != cs.kind || rs.name != cs.name || rs.endpoint_tag != cs.endpoint_tag ||
                            rs.interface_name != cs.interface_name) return false;
                        if (rs.kind == config::DnsServerKind::standard) {
                            if (rs.upstream->address != cs.upstream->address || rs.upstream->ipv6 != cs.upstream->ipv6 ||
                                rs.upstream->port != cs.upstream->port) return false;
                        } else if (endpoint_dns(rs.kind) && !rs.endpoint_tag.empty()) {
                            std::optional<std::size_t> r_slot, c_slot;
                            if (!dns_endpoint_slot(running, rs.kind, rs.endpoint_tag, r_slot) ||
                                !dns_endpoint_slot(candidate, cs.kind, cs.endpoint_tag, c_slot) || r_slot != c_slot) return false;
                            if (r_slot && !self_out(self_out, self_dns, *r_slot)) return false;
                        }
                    }
                    if (!self_dns(self_dns, self_out, rv.final)) return false;
                    for (auto const& rule : running.dns->rules)
                        if ((rule.action == policy::DnsAction::route || rule.action == policy::DnsAction::evaluate) &&
                            !self_dns(self_dns, self_out, rule.server)) return false;
                    return true;
                };
                auto check_out = [&](auto& self_out, auto& self_dns, std::size_t cur) -> bool {
                    if (cur < 2 || !seen_out.insert(cur).second) return true;
                    auto deps = matching_dependencies(running, candidate, cur);
                    if (!deps || !self_dns(self_dns, self_out, deps->resolver)) return false;
                    if (deps->host && !self_out(self_out, self_dns, *deps->host)) return false;
                    for (auto const& channel:deps->channels)
                        if (channel.index && !self_out(self_out,self_dns,*channel.index)) return false;
                    return !deps->detour || self_out(self_out, self_dns, *deps->detour);
                };
                return check_dns(check_dns, check_out, start_boot) &&
                    (!start_det || check_out(check_out, check_dns, *start_det));
            } catch (...) { return false; }
        }

        // Probes cache measurements for one outbound. They already follow
        // detours and resolvers, so include the extra host-stream edge here.
        inline auto same_hop(config::Config const& running, config::Config const& candidate,
                             std::size_t index, std::optional<std::size_t>& detour,
                             std::optional<std::size_t>& resolver) -> bool {
            auto deps = matching_dependencies(running, candidate, index);
            if (!deps || (deps->host && !same_chain(running, candidate, deps->host, {}))) return false;
            for (auto const& channel:deps->channels)
                if (!same_chain(running,candidate,channel.index,{})) return false;
            detour = deps->detour;
            resolver = deps->resolver;
            return true;
        }
    }

    // Staged and live endpoints overlap during a hot reload. An existing
    // directory can be reused by the same link, never a second physical node.
    [[nodiscard]] inline auto mesh_identity_changed(config::Config const& running,
                                                    config::Config const& candidate) -> bool {
        for (auto const& endpoint : candidate.endpoints) {
            auto const* next = std::get_if<config::MeshEndpoint>(&endpoint.config);
            if (!next || next->ephemeral || next->state_dir.empty() || next->l3.system) continue;
            for (auto const& old : running.endpoints) {
                auto const* live = std::get_if<config::MeshEndpoint>(&old.config);
                if (!live || live->ephemeral || live->state_dir != next->state_dir) continue;
                if (old.name != endpoint.name || *live != *next) return true;
            }
        }
        return false;
    }

    // Verify complete effective compatibility for all non-reloaded endpoints (masque-server and all system #true endpoints + full detour/bootstrap chains).
    [[nodiscard]] inline auto system_endpoints_reload_compatible(
        config::Config const& running, config::Config const& candidate) noexcept -> bool {
        using namespace masque_reload_detail;
        auto is_nonreload_ep = [](config::NamedEndpoint const& ep) noexcept {
            return ep.kind() == config::EndpointKind::http3_server || ep.is_system();
        };
        std::size_t ri = 0, ci = 0;
        bool has_sys_client = false;
        for (;;) {
            while (ri < running.endpoints.size() && !is_nonreload_ep(running.endpoints[ri])) ++ri;
            while (ci < candidate.endpoints.size() && !is_nonreload_ep(candidate.endpoints[ci])) ++ci;
            bool const rd = ri >= running.endpoints.size(), cd = ci >= candidate.endpoints.size();
            if (rd != cd) return false;
            if (rd) break;
            auto const &re = running.endpoints[ri++], &ce = candidate.endpoints[ci++];
            if (re.name != ce.name || re.config != ce.config) return false;
            if (re.kind() == config::EndpointKind::http3_server) {
                auto const& server = std::get<config::Http3ServerEndpoint>(re.config);
                auto host = host_stream(server.application);
                if (host && !same_chain(running, candidate, host, {})) return false;
                if (!server.certificate_provider.empty()) {
                    auto find = [&](config::Config const& cfg) -> config::CertificateProviderConfig const* {
                        for (auto const& cp : cfg.certificate_providers)
                            if (cp.name == server.certificate_provider) return &cp;
                        return nullptr;
                    };
                    auto const *old = find(running), *next = find(candidate);
                    if (bool(old) != bool(next) || (old && *old != *next)) return false;
                }
                continue;
            }
            if (re.kind() == config::EndpointKind::ip_listener) continue;
            has_sys_client = true;
            Dependencies deps(running, re);
            if (deps != Dependencies(candidate, ce) ||
                !same_chain(running, candidate, deps.detour, deps.resolver) ||
                (deps.host && !same_chain(running, candidate, deps.host, {}))) return false;
            for (auto const& channel:deps.channels)
                if (!same_chain(running,candidate,channel.index,{})) return false;
        }
        if (!has_sys_client) return true;
        auto cand_direct = candidate.direct_tcp_options;
        cand_direct.binding.network = running.direct_tcp_options.binding.network;
        if (running.direct_connect_timeout_ms != candidate.direct_connect_timeout_ms ||
            running.direct_tcp_options != cand_direct ||
            running.direct_network != candidate.direct_network) return false;
        if (running.certificate.has_value() != candidate.certificate.has_value() ||
            (running.certificate && (running.certificate->ca_file != candidate.certificate->ca_file ||
                                     running.certificate->system_store != candidate.certificate->system_store)))
            return false;
        return true;
    }
}

// Shared by the complete reload fingerprint and the restricted dependency
// graph of system endpoints. Use only indexed file fields, never opaque
// strings or module paths. No plugin code runs during discovery.
namespace cli {
    struct CredentialPaths {
        // All paths belong to the configuration, which stays immutable
        // through the synchronous sort, deduplication and fingerprint.
        std::vector<std::string_view> files;
        std::expected<void, std::string> status;

        auto add(this CredentialPaths& self, std::string_view path) -> void {
            if (!path.empty()) self.files.emplace_back(path);
        }

        auto tls(this CredentialPaths& self, auto const& tls) -> void {
            self.add(tls.ca_file);
            self.add(tls.ech.config_file);
        }
        auto plugin(this CredentialPaths& self, config::PluginSpec const& spec) -> void {
            if (self.status && spec.structured_options)
                self.status = config::kdl::plugin_files(spec.structured_options, self.files);
            if (!spec.host) return;
            auto const& host = *spec.host;
            self.add(host.password_file);
            for (auto const& key : host.key_files) self.add(key);
            if (host.tls) self.tls(*host.tls);
            if (host.quic) self.tls(*host.quic);
            if (host.server) {
                self.add(host.server->certificate);
                self.add(host.server->key);
            }
        }
        auto filters(this CredentialPaths& self, auto const& profile) -> void {
            if (profile.finalmask)
                for (auto const& mask : profile.finalmask->udp) self.add(mask.salamander.password_file);
            if constexpr (requires { profile.http_channel; }) {
                if (profile.http_channel && profile.http_channel->download)
                    self.add(profile.http_channel->download->ca_file);
            }
        }
        auto outbound(this CredentialPaths& self, config::Http3TunnelPlan const& profile) -> void {
            self.plugin(profile.application);
            self.tls(profile);
        }
        auto outbound(this CredentialPaths& self, config::QuicAppOutbound const& profile) -> void {
            self.plugin(profile.plugin);
            self.tls(profile);
            self.filters(profile);
        }
        auto outbound(this CredentialPaths& self, config::TcpProxyOutbound const& profile) -> void {
            self.add(profile.password_file);
            if (profile.plugin) self.plugin(*profile.plugin);
            if (profile.tls) self.tls(*profile.tls);
            self.filters(profile);
        }

        auto endpoint(this CredentialPaths& self, config::NamedEndpoint const& ep) -> void {
            auto maybe = [&](std::optional<std::string> const& path) { if (path) self.add(*path); };
            std::visit([&](auto const& value) {
                using T = std::remove_cvref_t<decltype(value)>;
                self.plugin(masque_reload_detail::endpoint_plugin(value));
                if constexpr (requires { value.client_cert_file; value.client_key_file; }) {
                    maybe(value.client_cert_file);
                    maybe(value.client_key_file);
                }
                if constexpr (std::same_as<T, config::MeshEndpoint>) {
                    maybe(value.ca_file);
                    self.add(value.auth_key_file);
                    for (auto const& path : value.profile_ca_files) self.add(path);
                } else if constexpr (std::same_as<T, config::TlsIpEndpoint>) {
                    self.add(value.ca_file);
                } else if constexpr (std::same_as<T, config::IpListenerEndpoint>) {
                    self.add(value.certificate_file);
                    self.add(value.private_key_file);
                    self.add(value.client_ca_file);
                } else if constexpr (std::same_as<T, config::Http3ClientEndpoint>) {
                    self.tls(value);
                } else if constexpr (std::same_as<T, config::Http3ServerEndpoint>) {
                    self.listener(value);
                }
            }, ep.config);
        }

        auto listener(this CredentialPaths& self, auto const& profile) -> void {
            // Watched certificate pairs are replaced through their own
            // credential owner. Rotating them need not rebuild listeners.
            if (!profile.cert_hot_reload) {
                self.add(profile.certificate_file);
                self.add(profile.private_key_file);
            }
            self.add(profile.ech_key_file);
            if constexpr (requires { profile.users; })
                for (auto const& user : profile.users) self.add(user.password_file);
        }
        auto inbound(this CredentialPaths& self, config::InboundConfig const& entry) -> void {
            if (entry.password_auth) self.add(entry.password_auth->password_file);
            if (entry.plugin) self.plugin(*entry.plugin);
            if (entry.keyed)
                for (auto const& user : entry.keyed->users) self.add(user.key_file);
            if (entry.http) {
                self.listener(*entry.http);
                if (entry.http->plugin) self.plugin(*entry.http->plugin);
            }
            if (entry.admission) {
                self.listener(*entry.admission);
                self.filters(*entry.admission);
                if (auto const& reality = entry.admission->reality) {
                    self.add(reality->private_key_file);
                    self.add(reality->certificate_file);
                    self.add(reality->signing_key_file);
                    self.add(reality->mldsa65_seed_file);
                }
            }
            if (entry.quic_app) {
                self.listener(*entry.quic_app);
                self.plugin(entry.quic_app->plugin);
                self.filters(*entry.quic_app);
            }
            if (entry.masque) {
                self.listener(*entry.masque);
                self.plugin(entry.masque->application);
            }
        }
    };
}
