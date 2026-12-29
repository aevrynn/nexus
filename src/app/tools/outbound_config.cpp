module cli.outbounds;
import std;
import utility;
import config;
import cli.dns_transports;
import dns.corosio_query;
import relay;
import relay.plugin;
import rules;
import rulefile;
import state.core;
import encoding.base64_key;
import cli.tailscale_outbound;
import cli.vpn_dns_bridge;
#ifdef NEXUS_ENABLE_WIREGUARD
import cli.plugin_endpoint;
#endif
namespace cli {
    namespace {
        struct SecretKey {
            std::array<std::uint8_t,32> bytes{};
            ~SecretKey() { utility::secure_zero(bytes.data(),bytes.size()); }
        };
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
            bool const endpoint_tunnel = dns_srv.kind == config::DnsServerKind::tailscale ||
                dns_srv.kind == config::DnsServerKind::openvpn ||
                dns_srv.kind == config::DnsServerKind::openconnect;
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
        using ::encoding::decode_key;
        cli::ScopedVpnDnsBuildGeneration vpn_gen_scope(config_generation);
        if (auto base = configure_server_base(server, config, protection, config_generation); !base) return base;
        auto const proxies=config.proxy_count();
        server.reserve_outbounds(proxies+config.routable_endpoint_count());
        OutboundRegistration registration{server};
        auto to_kx=[](config::TlsKeyExchange k) {
            return k==config::TlsKeyExchange::x25519 ? relay::TlsKeyExchange::x25519 :
                k==config::TlsKeyExchange::x25519_mlkem768 ? relay::TlsKeyExchange::x25519_mlkem768 :
                relay::TlsKeyExchange::x25519_mlkem768_only;
        };
        for (relay::ScopedOutboundLoadCache cache(!config.vless_outbounds.empty()); auto const& named : config.vless_outbounds) {
            auto const& outbound=named.config;
            std::optional<relay::Reality> reality;
            if (outbound.reality) reality=relay::Reality{outbound.reality->public_key,outbound.reality->short_id,outbound.reality->mldsa65_verify};
            std::optional<net::finalmask::Config> fm;
            if (outbound.finalmask) fm = *outbound.finalmask;
            auto prepared=server.add_vless(outbound.host,outbound.port,outbound.uuid_file,outbound.server_name,outbound.ca_file,to_kx(outbound.key_exchange),outbound.bootstrap_index,reality,outbound.vision,outbound.connect_timeout_ms,outbound.effective_tcp_options(),outbound.transport,outbound.grpc,outbound.tcp_fast_open.value_or(false),outbound.fingerprint,outbound.record_size_limit,outbound.packetaddr,outbound.fixed_udp,outbound.xhttp,outbound.effective_certificate_sha256(),outbound.effective_ech(),outbound.effective_tls_fragment(),outbound.effective_alpn(),outbound.encryption,std::move(fm));
            if (auto result=registration.finish(prepared,outbound.detour_index,"configuration: ",
                    outbound.multiplex ? &*outbound.multiplex : nullptr); !result) return result;
        }
        for (auto const& named : config.shadowsocks_outbounds) {
            auto const& outbound=named.config;
            auto file=::rulefile::read_private_file(outbound.key_file);
            if (!file) { return std::unexpected("shadowsocks key: "+file.error()); }
            SecretKey key;
            auto size=outbound.method=="2022-blake3-aes-128-gcm" ? 16U : 32U;
            auto bytes=std::span(key.bytes).first(size);
            if (!decode_key(file->bytes(),bytes)) { return std::unexpected("shadowsocks key: invalid base64 or key length"); }
            struct Identities {
                std::array<std::array<std::uint8_t,32>,8> keys{};
                ~Identities() {utility::secure_zero(keys.data(),sizeof(keys));}
            } identities;
            auto identity_keys=std::span(identities.keys).first(outbound.identity_key_files.size());
            for (std::size_t index=0;index<identity_keys.size();++index) {
                auto identity=::rulefile::read_private_file(outbound.identity_key_files[index]);
                if (!identity || !decode_key(identity->bytes(),std::span(identity_keys[index]).first(size))) {
                    return std::unexpected("shadowsocks identity key: invalid private file, base64 or key length");
                }
            }
            auto prepared=server.add_shadowsocks(outbound.host,outbound.port,bytes,outbound.bootstrap_index,outbound.udp_over_tcp,
                outbound.connect_timeout_ms,outbound.tcp_options,outbound.tcp_fast_open.value_or(false),identity_keys,
                outbound.method=="2022-blake3-chacha20-poly1305" ? relay::ShadowsocksCipher::chacha20 : relay::ShadowsocksCipher::aes,outbound.udp_native);
            if (auto result=registration.finish(prepared,outbound.detour_index,"configuration: ",
                    outbound.multiplex ? &*outbound.multiplex : nullptr); !result) return result;
        }
        for (auto const& named:config.trojan_outbounds) {
            auto const& outbound=named.config;
            std::optional<net::finalmask::Config> fm; if (outbound.finalmask) fm=*outbound.finalmask;
            auto prepared=server.add_trojan(outbound.host,outbound.port,outbound.password_file,outbound.server_name,outbound.ca_file,to_kx(outbound.key_exchange),
                outbound.bootstrap_index,outbound.connect_timeout_ms,outbound.tcp_options,outbound.tcp_fast_open.value_or(false),outbound.fingerprint,outbound.record_size_limit,outbound.certificate_sha256,outbound.transport,outbound.grpc,outbound.ech,outbound.tls_fragment,outbound.alpn,std::move(fm));
            if (auto result=registration.finish(prepared,outbound.detour_index,"Trojan configuration: ",
                    outbound.multiplex ? &*outbound.multiplex : nullptr); !result) return result;
        }
        for (auto const& named:config.anytls_outbounds) {
            auto const& outbound=named.config.connection;
            auto const& options=named.config.pool;
            relay::AnyTlsOptions pool{options.max_sessions,options.min_idle,std::chrono::milliseconds(options.idle_timeout_ms),std::chrono::milliseconds(options.check_interval_ms)};
            std::optional<net::finalmask::Config> fm; if (outbound.finalmask) fm=*outbound.finalmask;
            auto prepared=server.add_anytls(outbound.host,outbound.port,outbound.password_file,outbound.server_name,outbound.ca_file,to_kx(outbound.key_exchange),
                outbound.bootstrap_index,outbound.connect_timeout_ms,outbound.tcp_options,pool,outbound.tcp_fast_open.value_or(false),outbound.fingerprint,outbound.record_size_limit,outbound.certificate_sha256,outbound.transport,outbound.grpc,outbound.ech,outbound.tls_fragment,outbound.alpn,std::move(fm));
            if (auto result=registration.finish(prepared,outbound.detour_index,"AnyTLS configuration: "); !result) return result;
        }
        for (auto const& named:config.hysteria2_outbounds) {
            auto const& outbound=named.config.connection;
            auto const& transport=named.config.transport;
            auto prepared=server.add_hysteria2(outbound.host,outbound.port,outbound.password_file,outbound.server_name,outbound.ca_file,to_kx(outbound.key_exchange),
                outbound.bootstrap_index,outbound.connect_timeout_ms,outbound.tcp_options,transport.handshake_timeout_ms,
                transport.idle_timeout_ms,transport.native_bytes,transport.udp,
                transport.salamander_password_file ? std::optional<std::string_view>(*transport.salamander_password_file) : std::nullopt,
                transport.max_udp_payload_size,transport.disable_path_mtu_discovery,transport.send_bps,transport.receive_bps,transport.disable_compensation,outbound.fingerprint,transport.lazy_tcp_response,outbound.ech,transport.receive_windows,outbound.certificate_sha256,transport.port_ranges,transport.hop_interval_ms,transport.hop_interval_max_ms,
                relay::Hysteria2DialTuning{transport.connection_reuse,transport.max_streams_per_connection.value_or(0),transport.pool_idle_timeout_ms.value_or(60000),transport.congestion_control});
            if (auto result=registration.finish(prepared,outbound.detour_index,"Hysteria2 configuration: "); !result) return result;
        }
        for (auto const& named:config.snell_outbounds) {
            auto const& c=named.config;
            auto prepared=server.add_snell(c);
            if (auto result=registration.finish(prepared,c.detour_index,"Snell configuration: ",
                    c.multiplex ? &*c.multiplex : nullptr); !result) return result;
        }
        for (auto const& n : config.shadowtls_outbounds) { auto const& o = n.config.connection;
            auto options=o.tcp_options;
            options.tcp_fast_open=o.tcp_fast_open;
            auto prepared=server.add_shadowtls(o.host, o.port, o.password_file, o.server_name, o.ca_file, to_kx(o.key_exchange), o.bootstrap_index, o.connect_timeout_ms, std::move(options), o.fingerprint, n.config.strict_tls13, o.certificate_sha256);
            if (auto result=registration.finish(prepared,o.detour_index,"ShadowTLS configuration: "); !result) return result;
        }
        for (auto const& n : config.tuic_outbounds) { auto const& t = n.config;
            auto fm = t.finalmask ? std::optional<net::finalmask::Config>(*t.finalmask) : std::nullopt;
            auto prepared=server.add_tuic(t.host, t.port, t.uuid_file, t.password_file, t.server_name, t.ca_file, to_kx(t.key_exchange), t.fingerprint, t.congestion_control, t.udp_over_stream, t.heartbeat_ms, t.handshake_timeout_ms, t.idle_timeout_ms, t.native_bytes, t.bootstrap_index, t.connect_timeout_ms, t.tcp_options, t.ech, t.certificate_sha256, t.zero_rtt_handshake, std::move(fm));
            if (auto result=registration.finish(prepared,t.detour_index,"TUIC configuration: "); !result) return result;
        }
        for (auto const& n : config.masque_outbounds) { auto const& m = n.config;
            relay::MasqueIpOptions ip{m.connect_ip, m.path, m.mtu, m.local_v4, m.local_v6, m.protocol, m.connect_headers};
            auto prepared=server.add_masque(m.host, m.port, m.authority, m.bearer_file, m.server_name, m.ca_file, to_kx(m.key_exchange), m.fingerprint, m.handshake_timeout_ms, m.idle_timeout_ms, m.native_bytes, m.bootstrap_index, m.connect_timeout_ms, m.tcp_options, std::move(ip), m.ech, m.certificate_sha256, m.remote_public_key_spki);
            if (auto result=registration.finish(prepared,m.detour_index,"MASQUE outbound configuration: "); !result) return result;
        }
        for (auto const& n : config.ssh_outbounds) { auto const& s = n.config;
            auto pw = s.password_file ? std::optional<std::string_view>(*s.password_file) : std::nullopt;
            auto pk = s.private_key_file ? std::optional<std::string_view>(*s.private_key_file) : std::nullopt;
            auto pp = s.private_key_passphrase_file ? std::optional<std::string_view>(*s.private_key_passphrase_file) : std::nullopt;
            auto prepared=server.add_ssh(s.host, s.port, s.user, pw, pk, s.host_key_sha256, s.cipher, s.bootstrap_index, s.connect_timeout_ms, s.keepalive_interval_ms, s.max_sessions, s.tcp_options, s.tcp_fast_open.value_or(false), pp, s.client_version);
            if (auto result=registration.finish(prepared,s.detour_index,"SSH outbound configuration: "); !result) return result;
        }
        for (auto const& named : config.naive_outbounds) {
            auto prepared=server.add_naive(named.config);
            if (auto result=registration.finish(prepared,named.config.detour_index,"NaiveProxy outbound configuration: "); !result) return result;
        }
        for (auto const& named:config.tcp_proxy_outbounds) {
            auto prepared=server.add_tcp_proxy(named.config);
            if (auto result=registration.finish(prepared,named.config.detour_index,"TCP proxy configuration: "); !result) return result;
        }
        relay::plugin::EndpointProfiles profiles;
        cli::tailscale_outbound::ExitLinks exits;
        auto endpoint_index=proxies+2;
        for (auto const& ep : config.endpoints) {
            if (!ep.is_routable()) continue;
            if (auto target=ep.detour_index()) registration.detours.push_back({endpoint_index,*target});
            ++endpoint_index;
            switch (ep.kind) {
            case config::EndpointKind::plugin: {
#ifdef NEXUS_ENABLE_WIREGUARD
                auto const& p = std::get<config::PluginEndpoint>(ep.config);
                if (auto r = plugin_endpoint::prepare(server, ep.name, profiles, p); !r) return configuration_error("plugin endpoint: ", r.error());
                break;
#else
                return std::unexpected("plugin endpoint requires mesh support");
#endif
            }
            case config::EndpointKind::wireguard:
                if (auto r = server.add_wireguard(std::get<config::WireGuardEndpoint>(ep.config)); !r)
                    return configuration_error("WireGuard endpoint configuration: ",r.error());
                break;
            case config::EndpointKind::tailscale:
                if (auto r = cli::tailscale_outbound::prepare_one(server, std::get<config::TailscaleEndpoint>(ep.config), ep.name,
                        config.dns ? &*config.dns : nullptr, config_generation, &exits); !r)
                    return configuration_error("Tailscale endpoint configuration: ",r.error());
                break;
            case config::EndpointKind::openvpn_client:
                if (auto r = server.add_openvpn(std::get<config::OpenVpnClientEndpoint>(ep.config)); !r)
                    return configuration_error("OpenVPN endpoint configuration: ",r.error());
                break;
            case config::EndpointKind::openconnect:
                if (auto r = server.add_openconnect(std::get<config::OpenConnectEndpoint>(ep.config)); !r)
                    return configuration_error("OpenConnect endpoint configuration: ",r.error());
                break;
            case config::EndpointKind::masque_client: {
                auto const& m = std::get<config::MasqueClientEndpoint>(ep.config);
                if (m.version != 1 && m.version != 2 && m.version != 3)
                    return std::unexpected("MASQUE client endpoint version must be 1, 2, or 3");
                if (m.version != 3 && m.disable_version_fallback)
                    return std::unexpected("MASQUE client endpoint HTTP/" + std::to_string(m.version) +
                        " is unsupported when disable-version-fallback is enabled");
                if (m.bearer_file.empty() && !m.basic_username.empty())
                    return std::unexpected("MASQUE client endpoint HTTP/3 CONNECT-IP requires bearer-file authentication");
                auto headers = m.headers;
                headers.emplace_back("\x1fnexus-ep:version", std::to_string(m.version));
                if (m.disable_version_fallback) headers.emplace_back("\x1fnexus-ep:no-fallback", "1");
                if (m.l3.on_demand) {
                    headers.emplace_back("\x1fnexus-ep:on-demand", "1");
                    if (m.l3.idle_timeout_s)
                        headers.emplace_back("\x1fnexus-ep:idle-s", std::to_string(m.l3.idle_timeout_s));
                }
                for (auto const& route : m.advertise_routes)
                    headers.emplace_back("\x1fnexus-ep:adv-route", route);
                relay::MasqueIpOptions ip{true, m.path, m.l3.mtu, m.local_v4, m.local_v6, m.protocol, std::move(headers)};
                if (auto r = server.add_masque(m.host, m.port, m.authority, m.bearer_file, m.server_name, m.ca_file,
                        to_kx(m.key_exchange), m.fingerprint, m.handshake_timeout_ms, m.idle_timeout_ms, m.native_bytes,
                        m.bootstrap_index, m.connect_timeout_ms, m.tcp_options, std::move(ip), m.ech,
                        m.certificate_sha256, m.remote_public_key_spki); !r)
                    return configuration_error("MASQUE client endpoint configuration: ",r.error());
                break;
            }
            case config::EndpointKind::openvpn_server:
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
        config::TorServiceConfig const* tor_service, std::uint64_t config_generation) -> std::expected<relay::SharedOutboundsHandle, std::string> {
        auto builder = relay::Server::create_routing_only();
        if (!builder) return std::unexpected("cannot initialize shared outbound builder: " + builder.error().message());
        cli::tailscale_outbound::ScopedDetourSlot ts_slot;
        if (auto ok = configure_outbounds(**builder, config, protection, config_generation); !ok) return std::unexpected(std::move(ok.error()));
        if (tor_service) if (auto added = (*builder)->add_tor(*tor_service); !added) return std::unexpected("tor outbound registration failed: " + added.error());
        auto shared = (*builder)->share_outbounds(config_generation);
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
        auto hash_secret_paths(std::vector<std::string>& paths, SecretHashes const& extra_hashes = {},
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
                if (!content) return std::unexpected("outbound credential file " + path + ": " + content.error());
                auto digest = ::state::fingerprint(std::as_bytes(std::span(*content)));
                if (!content->empty()) utility::secure_zero(content->data(), content->size());
                append(path, {reinterpret_cast<char const*>(digest.data()), digest.size()});
            }
            for (; known != prehashed.end(); ++known) append(known->first, known->second);
            for (auto const& [k, d] : extra_hashes) append(k, d);
            auto master = ::state::fingerprint(std::as_bytes(std::span(summary)));
            return std::string(reinterpret_cast<char const*>(master.data()), master.size());
        }
        auto collect_endpoint_secret_paths(config::NamedEndpoint const& ep, std::vector<std::string>& paths) -> void {
            auto add = [&](std::string_view p) { if (!p.empty()) paths.emplace_back(p); };
            auto add_opt = [&](std::optional<std::string> const& p) { if (p && !p->empty()) paths.push_back(*p); };
            std::visit([&](auto const& v) {
                using T = std::decay_t<decltype(v)>;
                if constexpr (std::same_as<T, config::WireGuardEndpoint>) { add(v.private_key_file); add(v.peer_public_key_file); add_opt(v.preshared_key_file); for (auto const& peer : v.peers) { add(peer.peer_public_key_file); add_opt(peer.preshared_key_file); } }
                else if constexpr (std::same_as<T, config::TailscaleEndpoint>) { add_opt(v.ca_file); add(v.auth_key_file); if (v.derp) add(v.derp->ca_file); for (auto const& d : v.derp_candidates) add(d.ca_file); }
                else if constexpr (std::same_as<T, config::OpenVpnClientEndpoint>) { add(v.ca_file); add_opt(v.password_file); add_opt(v.static_key_file); add_opt(v.client_cert_file); add_opt(v.client_key_file); }
                else if constexpr (std::same_as<T, config::OpenVpnServerEndpoint>) { add(v.certificate_file); add(v.private_key_file); add(v.client_ca_file); add_opt(v.static_key_file); for (auto const& u : v.users) add(u.second); }
                else if constexpr (std::same_as<T, config::OpenConnectEndpoint>) { add(v.ca_file); add_opt(v.password_file); add_opt(v.cookie_file); add_opt(v.token_secret_file); add_opt(v.client_cert_file); add_opt(v.client_key_file); }
                else if constexpr (std::same_as<T, config::MasqueClientEndpoint>) { add(v.bearer_file); add(v.ca_file); add(v.ech.config_file); add(v.basic_password_file); }
                else if constexpr (std::same_as<T, config::MasqueServerEndpoint>) { add(v.bearer_file); add(v.basic_password_file); add(v.certificate_file); add(v.private_key_file); add(v.ech_key_file); }
            }, ep.config);
        }
    }

    auto outbound_secrets_fingerprint(config::Config const& cfg) -> std::expected<std::string,std::string> {
        std::vector<std::string> paths;
        auto add = [&](std::string_view p) { if (!p.empty()) paths.emplace_back(p); }; auto add_opt = [&](std::optional<std::string> const& p) { if (p && !p->empty()) paths.push_back(*p); }; auto add_fm = [&](auto const& fm) { if (fm) for (auto const& u : fm->udp) add(u.salamander.password_file); };
        if (cfg.certificate) add(cfg.certificate->ca_file);
        for (auto const& n : cfg.vless_outbounds) { add(n.config.uuid_file); add(n.config.ca_file); add(n.config.effective_ech().config_file); add_fm(n.config.finalmask); if (n.config.xhttp && n.config.xhttp->download) add(n.config.xhttp->download->ca_file); }
        for (auto const& n : cfg.shadowsocks_outbounds) { add(n.config.key_file); for (auto const& id : n.config.identity_key_files) add(id); }
        for (auto const& n : cfg.trojan_outbounds) { add(n.config.password_file); add(n.config.ca_file); add(n.config.ech.config_file); add_fm(n.config.finalmask); }
        for (auto const& n : cfg.anytls_outbounds) { add(n.config.connection.password_file); add(n.config.connection.ca_file); add(n.config.connection.ech.config_file); add_fm(n.config.connection.finalmask); }
        for (auto const& n : cfg.hysteria2_outbounds) { add(n.config.connection.password_file); add(n.config.connection.ca_file); add(n.config.connection.ech.config_file); add_opt(n.config.transport.salamander_password_file); }
        for (auto const& n : cfg.snell_outbounds) { add(n.config.psk_file); add_opt(n.config.user_file); }
        for (auto const& n : cfg.shadowtls_outbounds) { add(n.config.connection.password_file); add(n.config.connection.ca_file); }
        for (auto const& n : cfg.tuic_outbounds) { add(n.config.uuid_file); add(n.config.password_file); add(n.config.ca_file); add(n.config.ech.config_file); add_fm(n.config.finalmask); }
        for (auto const& n : cfg.masque_outbounds) { add(n.config.bearer_file); add(n.config.ca_file); add(n.config.ech.config_file); }
        for (auto const& n : cfg.ssh_outbounds) { add_opt(n.config.password_file); add_opt(n.config.private_key_file); add_opt(n.config.private_key_passphrase_file); }
        for (auto const& n : cfg.naive_outbounds) { add(n.config.password_file); add(n.config.ca_file); add(n.config.ech.config_file); }
        for (auto const& n : cfg.tcp_proxy_outbounds) { add(n.config.password_file); if (n.config.tls) { add(n.config.tls->ca_file); add(n.config.tls->ech.config_file); } }
        for (auto const& ep : cfg.endpoints) collect_endpoint_secret_paths(ep, paths);
        return hash_secret_paths(paths);
    }

    auto system_endpoint_secrets_fingerprint(config::Config const& cfg, route_config::RuleFileInput* rule_input,
        std::optional<functional::function_ref<std::optional<std::string>(std::size_t)>> hosts_lookup) -> std::expected<std::string, std::string> {
        if (std::ranges::none_of(cfg.endpoints, [](auto const& ep) {
                return ep.kind == config::EndpointKind::masque_server || ep.is_system();
            })) return std::string{};
        std::vector<std::string> paths; SecretHashes hosts_hashes; bool uses_dns_view = false;
        auto add = [&](std::string_view p) { if (!p.empty()) paths.emplace_back(p); }; auto add_opt = [&](std::optional<std::string> const& p) { if (p && !p->empty()) paths.push_back(*p); }; auto add_fm = [&](auto const& fm) { if (fm) for (auto const& u : fm->udp) add(u.salamander.password_file); };
        auto add_slot = [&](std::size_t idx, std::optional<std::size_t>& next_det, std::optional<std::size_t>& hop_boot) {
            std::size_t base = 2;
            auto try_list = [&](auto const& list, auto fn) -> bool { if (idx < base + list.size()) { next_det = fn(list[idx - base], hop_boot); return true; } base += list.size(); return false; };
            if (try_list(cfg.vless_outbounds, [&](auto const& n, auto& hb) { add(n.config.uuid_file); add(n.config.ca_file); add(n.config.effective_ech().config_file); add_fm(n.config.finalmask); if (n.config.xhttp && n.config.xhttp->download) add(n.config.xhttp->download->ca_file); hb = n.config.bootstrap_index; return n.config.detour_index; }) ||
                try_list(cfg.shadowsocks_outbounds, [&](auto const& n, auto& hb) { add(n.config.key_file); for (auto const& id : n.config.identity_key_files) add(id); hb = n.config.bootstrap_index; return n.config.detour_index; }) ||
                try_list(cfg.trojan_outbounds, [&](auto const& n, auto& hb) { add(n.config.password_file); add(n.config.ca_file); add(n.config.ech.config_file); add_fm(n.config.finalmask); hb = n.config.bootstrap_index; return n.config.detour_index; }) ||
                try_list(cfg.anytls_outbounds, [&](auto const& n, auto& hb) { add(n.config.connection.password_file); add(n.config.connection.ca_file); add(n.config.connection.ech.config_file); add_fm(n.config.connection.finalmask); hb = n.config.connection.bootstrap_index; return n.config.connection.detour_index; }) ||
                try_list(cfg.hysteria2_outbounds, [&](auto const& n, auto& hb) { add(n.config.connection.password_file); add(n.config.connection.ca_file); add(n.config.connection.ech.config_file); add_opt(n.config.transport.salamander_password_file); hb = n.config.connection.bootstrap_index; return n.config.connection.detour_index; }) ||
                try_list(cfg.snell_outbounds, [&](auto const& n, auto& hb) { add(n.config.psk_file); add_opt(n.config.user_file); hb = n.config.bootstrap_index; return n.config.detour_index; }) ||
                try_list(cfg.shadowtls_outbounds, [&](auto const& n, auto& hb) { add(n.config.connection.password_file); add(n.config.connection.ca_file); hb = n.config.connection.bootstrap_index; return n.config.connection.detour_index; }) ||
                try_list(cfg.tuic_outbounds, [&](auto const& n, auto& hb) { add(n.config.uuid_file); add(n.config.password_file); add(n.config.ca_file); add(n.config.ech.config_file); add_fm(n.config.finalmask); hb = n.config.bootstrap_index; return n.config.detour_index; }) ||
                try_list(cfg.masque_outbounds, [&](auto const& n, auto& hb) { add(n.config.bearer_file); add(n.config.ca_file); add(n.config.ech.config_file); hb = n.config.bootstrap_index; return n.config.detour_index; }) ||
                try_list(cfg.ssh_outbounds, [&](auto const& n, auto& hb) { add_opt(n.config.password_file); add_opt(n.config.private_key_file); add_opt(n.config.private_key_passphrase_file); hb = n.config.bootstrap_index; return n.config.detour_index; }) ||
                try_list(cfg.naive_outbounds, [&](auto const& n, auto& hb) { add(n.config.password_file); add(n.config.ca_file); add(n.config.ech.config_file); hb = n.config.bootstrap_index; return n.config.detour_index; }) ||
                try_list(cfg.tcp_proxy_outbounds, [&](auto const& n, auto& hb) { add(n.config.password_file); if (n.config.tls) { add(n.config.tls->ca_file); add(n.config.tls->ech.config_file); } hb = n.config.bootstrap_index; return n.config.detour_index; })) return;
            for (auto const& ep : cfg.endpoints) { if (!ep.is_routable()) continue; if (base == idx) { next_det = ep.detour_index(); hop_boot = ep.bootstrap_index(); collect_endpoint_secret_paths(ep, paths); return; } ++base; }
        };
        std::unordered_set<std::size_t> seen_out, seen_dns;
        auto visit_dns = [&](auto& self_dns, auto& self_out, std::optional<std::size_t> boot) -> void {
            if (!boot || !cfg.dns || !seen_dns.insert(*boot).second) return;
            if (*boot < cfg.dns->servers.size()) {
                auto const& srv = cfg.dns->servers[*boot];
                std::optional<std::size_t> ep_slot;
                if ((srv.kind == config::DnsServerKind::tailscale || srv.kind == config::DnsServerKind::openvpn || srv.kind == config::DnsServerKind::openconnect) && !srv.endpoint_tag.empty() && dns_endpoint_slot(cfg, srv.kind, srv.endpoint_tag, ep_slot) && ep_slot)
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
                for (auto const& srv : cfg.dns->servers) if ((srv.kind == config::DnsServerKind::tailscale || srv.kind == config::DnsServerKind::openvpn || srv.kind == config::DnsServerKind::openconnect) && !srv.endpoint_tag.empty()) {
                    std::optional<std::size_t> ep_slot;
                    if (dns_endpoint_slot(cfg, srv.kind, srv.endpoint_tag, ep_slot) && ep_slot) self_out(self_out, self_dns, *ep_slot);
                }
            }
        };
        auto visit_out = [&](auto& self_out, auto& self_dns, std::size_t cur) -> void {
            if (cur < 2 || !seen_out.insert(cur).second) return;
            std::optional<std::size_t> next_det, hop_boot; add_slot(cur, next_det, hop_boot);
            self_dns(self_dns, self_out, hop_boot); if (next_det) self_out(self_out, self_dns, *next_det);
        };
        bool has_sys_client = false;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind != config::EndpointKind::masque_server && !ep.is_system()) continue;
            if (ep.is_system()) has_sys_client = true;
            collect_endpoint_secret_paths(ep, paths);
            visit_dns(visit_dns, visit_out, ep.bootstrap_index());
            if (ep.detour_index()) visit_out(visit_out, visit_dns, *ep.detour_index());
        }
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
        return hash_secret_paths(paths, dns_hashes, std::move(hosts_hashes));
    }
}
