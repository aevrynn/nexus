export module cli.outbounds;
import std;
import config;
import functional;
import platform.socket_options;
import cli.dns_transports;
import cli.route_files;
import relay;

export namespace cli {
    [[nodiscard]] auto build_relay_dns_routing(config::DnsRouting const&,
        std::span<DnsProtection const> = {},std::uint64_t config_generation = 0) -> relay::DnsRouting;
    auto configure_outbounds(relay::Server&,config::Config const&,std::span<DnsProtection const>,
        std::uint64_t config_generation = 0) -> std::expected<void,std::string>;
    // Build all outbound TunnelFactories once per generation so multiple listeners
    // share one immutable SharedOutboundsHandle without duplicating profiles or credentials.
    [[nodiscard]] auto build_shared_outbounds(config::Config const&,std::span<DnsProtection const>,
        config::TorServiceConfig const* tor_service = nullptr,std::uint64_t config_generation = 0)
        -> std::expected<relay::SharedOutboundsHandle,std::string>;
    // Return the configuration generation recorded when a SharedOutboundsHandle was constructed (0 if unknown).
    [[nodiscard]] auto outbounds_config_generation(relay::SharedOutboundsHandle const&) noexcept -> std::uint64_t;
    // Configure DNS routing and direct socket options on a server and attach a shared outbound table.
    auto configure_outbounds(relay::Server&,config::Config const&,std::span<DnsProtection const>,
        relay::SharedOutboundsHandle,std::uint64_t config_generation = 0) -> std::expected<void,std::string>;
    [[nodiscard]] auto outbound_secrets_fingerprint(config::Config const&) -> std::expected<std::string,std::string>;
    [[nodiscard]] auto system_endpoint_secrets_fingerprint(config::Config const&, RuleFileInput* = nullptr,
        std::optional<functional::function_ref<std::optional<std::string>(std::size_t)>> = std::nullopt) -> std::expected<std::string,std::string>;

    namespace masque_reload_detail {
        constexpr auto same_opt = [](auto const& a, auto const& b, auto cmp) noexcept -> bool {
            return bool(a) == bool(b) && (!a || cmp(*a, *b));
        };
        inline auto same_l3(config::EndpointL3Options const& a, config::EndpointL3Options const& b) noexcept -> bool {
            return a.system == b.system && a.interface_name == b.interface_name && a.mtu == b.mtu &&
                a.udp_mapping == b.udp_mapping && a.udp_filtering == b.udp_filtering &&
                a.udp_nat_max == b.udp_nat_max && a.udp_timeout_ms == b.udp_timeout_ms &&
                a.on_demand == b.on_demand && a.idle_timeout_s == b.idle_timeout_s && a.tag == b.tag;
        }
        inline auto same_ech(config::QuicEchOptions const& a, config::QuicEchOptions const& b) noexcept -> bool {
            return a.config_file == b.config_file && a.dns == b.dns && a.query_server_name == b.query_server_name;
        }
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
                a.tcp_fast_open == b.tcp_fast_open && a.idle_timeout_ms == b.idle_timeout_ms &&
                a.ping_timeout_ms == b.ping_timeout_ms && a.permit_without_stream == b.permit_without_stream;
        }
        inline auto same_pw_tls(config::PasswordTlsOutbound const& a, config::PasswordTlsOutbound const& b) noexcept -> bool {
            auto eq = [](auto const& x, auto const& y) noexcept { return x == y; };
            return a.host == b.host && a.port == b.port && a.password_file == b.password_file &&
                a.server_name == b.server_name && a.ca_file == b.ca_file && a.certificate_sha256 == b.certificate_sha256 &&
                a.key_exchange == b.key_exchange && a.fingerprint == b.fingerprint && a.record_size_limit == b.record_size_limit &&
                a.connect_timeout_ms == b.connect_timeout_ms && same_opt(a.bootstrap_resolver, b.bootstrap_resolver, eq) &&
                a.bootstrap_index == b.bootstrap_index && same_opt(a.detour, b.detour, eq) && a.detour_index == b.detour_index &&
                a.tcp_options == b.tcp_options && a.tcp_fast_open == b.tcp_fast_open && same_ech(a.ech, b.ech) &&
                same_opt(a.transport, b.transport, same_http_upgrade) && same_opt(a.grpc, b.grpc, same_grpc) &&
                same_opt(a.multiplex, b.multiplex, eq) && a.tls_fragment == b.tls_fragment && a.alpn == b.alpn &&
                same_opt(a.finalmask, b.finalmask, eq);
        }
        inline auto same_masque_client(config::MasqueClientEndpoint const& a, config::MasqueClientEndpoint const& b) noexcept -> bool { return a == b; }
        inline auto same_masque_server(config::MasqueServerEndpoint const& a, config::MasqueServerEndpoint const& b) noexcept -> bool { return a == b; }
        inline auto same_openvpn_client(config::OpenVpnClientEndpoint const& a, config::OpenVpnClientEndpoint const& b) noexcept -> bool { return a == b; }
        inline auto same_openconnect(config::OpenConnectEndpoint const& a, config::OpenConnectEndpoint const& b) noexcept -> bool { return a == b; }
        inline auto same_openvpn_server(config::OpenVpnServerEndpoint const& a, config::OpenVpnServerEndpoint const& b) noexcept -> bool { return a == b; }
        inline auto same_wireguard(config::WireGuardEndpoint const& a, config::WireGuardEndpoint const& b) noexcept -> bool { return a == b; }
        inline auto same_tailscale(config::TailscaleEndpoint const& a, config::TailscaleEndpoint const& b) noexcept -> bool { return a == b; }
        inline auto same_vless(config::VlessOutbound const& a, config::VlessOutbound const& b) noexcept -> bool {
            auto eq = [](auto const& x, auto const& y) noexcept { return x == y; };
            return a.host == b.host && a.port == b.port && a.uuid_file == b.uuid_file && a.server_name == b.server_name &&
                a.ca_file == b.ca_file && a.key_exchange == b.key_exchange && a.fingerprint == b.fingerprint &&
                a.vision == b.vision && a.packetaddr == b.packetaddr && a.fixed_udp == b.fixed_udp &&
                a.tcp_fast_open == b.tcp_fast_open && a.record_size_limit == b.record_size_limit &&
                a.connect_timeout_ms == b.connect_timeout_ms &&
                same_opt(a.reality, b.reality, [](auto const& x, auto const& y) noexcept {
                    return x.public_key == y.public_key && x.short_id == y.short_id && x.mldsa65_verify == y.mldsa65_verify;
                }) &&
                same_opt(a.bootstrap_resolver, b.bootstrap_resolver, eq) && a.bootstrap_index == b.bootstrap_index &&
                same_opt(a.detour, b.detour, eq) && a.detour_index == b.detour_index &&
                a.effective_tcp_options() == b.effective_tcp_options() &&
                std::ranges::equal(a.effective_certificate_sha256(), b.effective_certificate_sha256()) &&
                same_ech(a.effective_ech(), b.effective_ech()) && a.effective_tls_fragment() == b.effective_tls_fragment() &&
                std::ranges::equal(a.effective_alpn(), b.effective_alpn()) &&
                same_opt(a.transport, b.transport, same_http_upgrade) && same_opt(a.grpc, b.grpc, same_grpc) &&
                same_opt(a.xhttp, b.xhttp, eq) && same_opt(a.multiplex, b.multiplex, eq) && a.encryption == b.encryption &&
                same_opt(a.finalmask, b.finalmask, eq);
        }
        inline auto same_hysteria2(config::Hysteria2Outbound const& a, config::Hysteria2Outbound const& b) noexcept -> bool {
            auto const &x = a.transport, &y = b.transport;
            auto const &rx = x.receive_windows, &ry = y.receive_windows;
            return same_pw_tls(a.connection, b.connection) && x.handshake_timeout_ms == y.handshake_timeout_ms &&
                x.idle_timeout_ms == y.idle_timeout_ms && x.native_bytes == y.native_bytes && x.udp == y.udp &&
                x.salamander_password_file == y.salamander_password_file && x.max_udp_payload_size == y.max_udp_payload_size &&
                x.disable_path_mtu_discovery == y.disable_path_mtu_discovery && x.send_bps == y.send_bps &&
                x.receive_bps == y.receive_bps && x.ignore_client_bandwidth == y.ignore_client_bandwidth &&
                x.disable_compensation == y.disable_compensation && x.lazy_tcp_response == y.lazy_tcp_response &&
                x.connection_reuse == y.connection_reuse && rx.initial_stream == ry.initial_stream &&
                rx.max_stream == ry.max_stream && rx.initial_connection == ry.initial_connection &&
                rx.max_connection == ry.max_connection && x.port_ranges == y.port_ranges &&
                x.hop_interval_ms == y.hop_interval_ms && x.hop_interval_max_ms == y.hop_interval_max_ms &&
                x.retry_burst == y.retry_burst && x.retry_rate_per_second == y.retry_rate_per_second &&
                x.stateless_retry == y.stateless_retry && x.congestion_control == y.congestion_control &&
                x.max_sessions == y.max_sessions && x.max_streams_per_connection == y.max_streams_per_connection &&
                x.pool_idle_timeout_ms == y.pool_idle_timeout_ms;
        }
        inline auto same_hop(config::Config const& running, config::Config const& candidate, std::size_t idx,
                             std::optional<std::size_t>& next_det, std::optional<std::size_t>& boot_idx) noexcept -> bool {
            std::size_t rb = 2, cb = 2;
            auto chk = [&](auto const& rl, auto const& cl, auto cmp, auto get_det, auto get_boot) noexcept -> int {
                bool ir = idx >= rb && idx < rb + rl.size(), ic = idx >= cb && idx < cb + cl.size();
                if (!ir && !ic) { rb += rl.size(); cb += cl.size(); return 0; }
                if (!ir || !ic) return -1;
                auto const &a = rl[idx - rb], &b = cl[idx - cb];
                if (a.name != b.name || !cmp(a.config, b.config)) return -1;
                next_det = get_det(a.config); boot_idx = get_boot(a.config); return 1;
            };
            int r = 0;
            if ((r = chk(running.vless_outbounds, candidate.vless_outbounds, same_vless,
                [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.shadowsocks_outbounds, candidate.shadowsocks_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return a.host == b.host && a.port == b.port && a.method == b.method && a.key_file == b.key_file &&
                        a.udp_over_tcp == b.udp_over_tcp && a.udp_native == b.udp_native &&
                        a.connect_timeout_ms == b.connect_timeout_ms && a.bootstrap_resolver == b.bootstrap_resolver &&
                        a.bootstrap_index == b.bootstrap_index && a.detour == b.detour && a.detour_index == b.detour_index &&
                        a.tcp_options == b.tcp_options && a.tcp_fast_open == b.tcp_fast_open &&
                        a.identity_key_files == b.identity_key_files && a.multiplex == b.multiplex;
                }, [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.trojan_outbounds, candidate.trojan_outbounds, same_pw_tls,
                [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.anytls_outbounds, candidate.anytls_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return same_pw_tls(a.connection, b.connection) && a.pool.max_sessions == b.pool.max_sessions &&
                        a.pool.min_idle == b.pool.min_idle && a.pool.idle_timeout_ms == b.pool.idle_timeout_ms &&
                        a.pool.check_interval_ms == b.pool.check_interval_ms;
                }, [](auto const& x) { return x.connection.detour_index; }, [](auto const& x) { return x.connection.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.hysteria2_outbounds, candidate.hysteria2_outbounds, same_hysteria2,
                [](auto const& x) { return x.connection.detour_index; }, [](auto const& x) { return x.connection.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.snell_outbounds, candidate.snell_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return a.host == b.host && a.psk_file == b.psk_file && a.port == b.port && a.version == b.version &&
                        a.mode == b.mode && a.obfs_mode == b.obfs_mode && a.user_file == b.user_file &&
                        a.bootstrap_resolver == b.bootstrap_resolver && a.detour == b.detour &&
                        a.bootstrap_index == b.bootstrap_index && a.detour_index == b.detour_index &&
                        a.connect_timeout_ms == b.connect_timeout_ms && a.tcp_options == b.tcp_options &&
                        a.tcp_fast_open == b.tcp_fast_open && a.reuse == b.reuse &&
                        a.obfs_host == b.obfs_host && a.obfs_uri == b.obfs_uri && a.multiplex == b.multiplex;
                }, [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.shadowtls_outbounds, candidate.shadowtls_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return same_pw_tls(a.connection, b.connection) && a.strict_tls13 == b.strict_tls13;
                }, [](auto const& x) { return x.connection.detour_index; }, [](auto const& x) { return x.connection.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.tuic_outbounds, candidate.tuic_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return a.host == b.host && a.port == b.port && a.uuid_file == b.uuid_file &&
                        a.password_file == b.password_file && a.server_name == b.server_name && a.ca_file == b.ca_file &&
                        a.certificate_sha256 == b.certificate_sha256 && a.key_exchange == b.key_exchange &&
                        a.fingerprint == b.fingerprint && a.congestion_control == b.congestion_control &&
                        a.udp_over_stream == b.udp_over_stream && a.heartbeat_ms == b.heartbeat_ms &&
                        a.handshake_timeout_ms == b.handshake_timeout_ms && a.idle_timeout_ms == b.idle_timeout_ms &&
                        a.connect_timeout_ms == b.connect_timeout_ms && a.native_bytes == b.native_bytes &&
                        a.bootstrap_resolver == b.bootstrap_resolver && a.detour == b.detour &&
                        a.bootstrap_index == b.bootstrap_index && a.detour_index == b.detour_index &&
                        a.tcp_options == b.tcp_options && same_ech(a.ech, b.ech) && a.alpn == b.alpn &&
                        a.zero_rtt_handshake == b.zero_rtt_handshake && a.finalmask == b.finalmask;
                }, [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.masque_outbounds, candidate.masque_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return a.host == b.host && a.port == b.port && a.authority == b.authority &&
                        a.bearer_file == b.bearer_file && a.server_name == b.server_name && a.ca_file == b.ca_file &&
                        a.certificate_sha256 == b.certificate_sha256 && a.remote_public_key_spki == b.remote_public_key_spki &&
                        a.key_exchange == b.key_exchange && a.fingerprint == b.fingerprint &&
                        a.handshake_timeout_ms == b.handshake_timeout_ms && a.idle_timeout_ms == b.idle_timeout_ms &&
                        a.connect_timeout_ms == b.connect_timeout_ms && a.native_bytes == b.native_bytes &&
                        a.connect_ip == b.connect_ip && a.path == b.path && a.protocol == b.protocol &&
                        a.connect_headers == b.connect_headers && a.mtu == b.mtu && a.local_v4 == b.local_v4 &&
                        a.local_v6 == b.local_v6 && a.bootstrap_resolver == b.bootstrap_resolver && a.detour == b.detour &&
                        a.bootstrap_index == b.bootstrap_index && a.detour_index == b.detour_index &&
                        a.tcp_options == b.tcp_options && same_ech(a.ech, b.ech) && a.alpn == b.alpn;
                }, [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.ssh_outbounds, candidate.ssh_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return a.host == b.host && a.port == b.port && a.user == b.user && a.password_file == b.password_file &&
                        a.private_key_file == b.private_key_file && a.host_key_sha256 == b.host_key_sha256 &&
                        a.cipher == b.cipher && a.bootstrap_resolver == b.bootstrap_resolver && a.detour == b.detour &&
                        a.bootstrap_index == b.bootstrap_index && a.detour_index == b.detour_index &&
                        a.connect_timeout_ms == b.connect_timeout_ms && a.keepalive_interval_ms == b.keepalive_interval_ms &&
                        a.max_sessions == b.max_sessions && a.tcp_options == b.tcp_options && a.tcp_fast_open == b.tcp_fast_open;
                }, [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.naive_outbounds, candidate.naive_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return a.protocol == b.protocol && a.host == b.host && a.port == b.port && a.username == b.username &&
                        a.password_file == b.password_file && a.server_name == b.server_name && a.ca_file == b.ca_file &&
                        a.certificate_sha256 == b.certificate_sha256 && a.key_exchange == b.key_exchange &&
                        a.fingerprint == b.fingerprint && a.padding == b.padding && a.extra_headers == b.extra_headers &&
                        a.connection_rotation_ms == b.connection_rotation_ms && a.stream_window == b.stream_window &&
                        a.connection_window == b.connection_window &&
                        a.max_sessions == b.max_sessions && a.connect_timeout_ms == b.connect_timeout_ms &&
                        a.handshake_timeout_ms == b.handshake_timeout_ms && a.idle_timeout_ms == b.idle_timeout_ms &&
                        a.native_bytes == b.native_bytes && a.bootstrap_resolver == b.bootstrap_resolver &&
                        a.detour == b.detour && a.bootstrap_index == b.bootstrap_index && a.detour_index == b.detour_index &&
                        a.tcp_options == b.tcp_options && a.tcp_fast_open == b.tcp_fast_open && same_ech(a.ech, b.ech) &&
                        a.tls_fragment == b.tls_fragment && a.alpn == b.alpn;
                }, [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            if ((r = chk(running.tcp_proxy_outbounds, candidate.tcp_proxy_outbounds,
                [](auto const& a, auto const& b) noexcept {
                    return a.protocol == b.protocol && a.udp == b.udp && a.http_version == b.http_version &&
                        a.connection_rotation_ms == b.connection_rotation_ms &&
                        a.max_sessions == b.max_sessions && a.handshake_timeout_ms == b.handshake_timeout_ms &&
                        a.idle_timeout_ms == b.idle_timeout_ms && a.native_bytes == b.native_bytes &&
                        same_opt(a.tls, b.tls, [](auto const& x, auto const& y) noexcept {
                            return x.server_name == y.server_name && x.ca_file == y.ca_file &&
                                x.certificate_sha256 == y.certificate_sha256 && x.fingerprint == y.fingerprint &&
                                same_ech(x.ech, y.ech) && x.tls_fragment == y.tls_fragment && x.alpn == y.alpn;
                        }) &&
                        a.host == b.host && a.username == b.username && a.password_file == b.password_file &&
                        a.port == b.port && a.connect_timeout_ms == b.connect_timeout_ms &&
                        a.bootstrap_resolver == b.bootstrap_resolver && a.detour == b.detour &&
                        a.bootstrap_index == b.bootstrap_index && a.detour_index == b.detour_index &&
                        a.tcp_options == b.tcp_options;
                }, [](auto const& x) { return x.detour_index; }, [](auto const& x) { return x.bootstrap_index; })) != 0) return r > 0;
            auto find_ep = [&](config::Config const& cfg, std::size_t base) noexcept -> config::NamedEndpoint const* {
                for (auto const& ep : cfg.endpoints) { if (!ep.is_routable()) continue; if (base == idx) return &ep; ++base; }
                return nullptr;
            };
            auto const *re = find_ep(running, rb), *ce = find_ep(candidate, cb);
            if (!re || !ce || re->name != ce->name || re->kind != ce->kind) return false;
            next_det = re->detour_index(); boot_idx = re->bootstrap_index();
            switch (re->kind) {
            case config::EndpointKind::openvpn_client:
                return same_openvpn_client(std::get<config::OpenVpnClientEndpoint>(re->config), std::get<config::OpenVpnClientEndpoint>(ce->config));
            case config::EndpointKind::openconnect:
                return same_openconnect(std::get<config::OpenConnectEndpoint>(re->config), std::get<config::OpenConnectEndpoint>(ce->config));
            case config::EndpointKind::wireguard:
                return same_wireguard(std::get<config::WireGuardEndpoint>(re->config), std::get<config::WireGuardEndpoint>(ce->config));
            case config::EndpointKind::tailscale:
                return same_tailscale(std::get<config::TailscaleEndpoint>(re->config), std::get<config::TailscaleEndpoint>(ce->config));
            case config::EndpointKind::masque_client:
                return same_masque_client(std::get<config::MasqueClientEndpoint>(re->config), std::get<config::MasqueClientEndpoint>(ce->config));
            default: return false;
            }
        }
        inline auto dns_endpoint_slot(config::Config const& cfg, config::DnsServerKind dk,
                                      std::string_view tag, std::optional<std::size_t>& slot_out) noexcept -> bool {
            slot_out.reset();
            auto match = [&](config::EndpointKind ek) noexcept {
                return (dk == config::DnsServerKind::tailscale && ek == config::EndpointKind::tailscale) ||
                    (dk == config::DnsServerKind::openvpn && ek == config::EndpointKind::openvpn_client) ||
                    (dk == config::DnsServerKind::openconnect && ek == config::EndpointKind::openconnect);
            };
            std::size_t idx = 2u + cfg.vless_outbounds.size() + cfg.shadowsocks_outbounds.size() +
                cfg.trojan_outbounds.size() + cfg.anytls_outbounds.size() + cfg.hysteria2_outbounds.size() +
                cfg.snell_outbounds.size() + cfg.shadowtls_outbounds.size() + cfg.tuic_outbounds.size() +
                cfg.masque_outbounds.size() + cfg.ssh_outbounds.size() + cfg.naive_outbounds.size() +
                cfg.tcp_proxy_outbounds.size();
            for (auto const& ep : cfg.endpoints) {
                if (ep.name == tag && match(ep.kind)) { if (ep.is_routable()) slot_out = idx; return true; }
                if (ep.is_routable()) ++idx;
            }
            return false;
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
                        if ((rs.kind == config::DnsServerKind::tailscale || rs.kind == config::DnsServerKind::openvpn ||
                             rs.kind == config::DnsServerKind::openconnect) && !rs.endpoint_tag.empty()) {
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
                        } else if ((rs.kind == config::DnsServerKind::tailscale || rs.kind == config::DnsServerKind::openvpn ||
                                    rs.kind == config::DnsServerKind::openconnect) && !rs.endpoint_tag.empty()) {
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
                    std::optional<std::size_t> next_det, hop_boot;
                    if (!same_hop(running, candidate, cur, next_det, hop_boot)) return false;
                    if (!self_dns(self_dns, self_out, hop_boot)) return false;
                    return !next_det || self_out(self_out, self_dns, *next_det);
                };
                return check_dns(check_dns, check_out, start_boot) &&
                    (!start_det || check_out(check_out, check_dns, *start_det));
            } catch (...) { return false; }
        }
    }

    // Verify complete effective compatibility for all non-reloaded endpoints (masque-server and all system #true endpoints + full detour/bootstrap chains).
    [[nodiscard]] inline auto system_endpoints_reload_compatible(
        config::Config const& running, config::Config const& candidate) noexcept -> bool {
        using namespace masque_reload_detail;
        auto is_nonreload_ep = [](config::NamedEndpoint const& ep) noexcept {
            return ep.kind == config::EndpointKind::masque_server || ep.is_system();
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
            if (re.name != ce.name || re.kind != ce.kind) return false;
            switch (re.kind) {
            case config::EndpointKind::masque_server: {
                auto const &a = std::get<config::MasqueServerEndpoint>(re.config), &b = std::get<config::MasqueServerEndpoint>(ce.config);
                if (!same_masque_server(a, b)) return false;
                if (!a.certificate_provider.empty()) {
                    auto find_cp = [](config::Config const& cfg, std::string_view n) noexcept -> config::CertificateProviderConfig const* {
                        for (auto const& cp : cfg.certificate_providers) if (cp.name == n) return &cp;
                        return nullptr;
                    };
                    auto const *rcp = find_cp(running, a.certificate_provider), *ccp = find_cp(candidate, b.certificate_provider);
                    if (bool(rcp) != bool(ccp) || (rcp && *rcp != *ccp)) return false;
                }
                break;
            }
            case config::EndpointKind::openvpn_server: { auto const &a = std::get<config::OpenVpnServerEndpoint>(re.config), &b = std::get<config::OpenVpnServerEndpoint>(ce.config); if (!same_openvpn_server(a, b)) return false; break; }
            case config::EndpointKind::masque_client: { has_sys_client = true; auto const &a = std::get<config::MasqueClientEndpoint>(re.config), &b = std::get<config::MasqueClientEndpoint>(ce.config); if (!same_masque_client(a, b) || !same_chain(running, candidate, a.detour_index, a.bootstrap_index)) return false; break; }
            case config::EndpointKind::wireguard: { has_sys_client = true; auto const &a = std::get<config::WireGuardEndpoint>(re.config), &b = std::get<config::WireGuardEndpoint>(ce.config); if (!same_wireguard(a, b) || !same_chain(running, candidate, a.detour_index, a.bootstrap_index)) return false; break; }
            case config::EndpointKind::openvpn_client: { has_sys_client = true; auto const &a = std::get<config::OpenVpnClientEndpoint>(re.config), &b = std::get<config::OpenVpnClientEndpoint>(ce.config); if (!same_openvpn_client(a, b) || !same_chain(running, candidate, a.detour_index, a.bootstrap_index)) return false; break; }
            case config::EndpointKind::openconnect: { has_sys_client = true; auto const &a = std::get<config::OpenConnectEndpoint>(re.config), &b = std::get<config::OpenConnectEndpoint>(ce.config); if (!same_openconnect(a, b) || !same_chain(running, candidate, a.detour_index, a.bootstrap_index)) return false; break; }
            case config::EndpointKind::tailscale: { has_sys_client = true; auto const &a = std::get<config::TailscaleEndpoint>(re.config), &b = std::get<config::TailscaleEndpoint>(ce.config); if (!same_tailscale(a, b) || !same_chain(running, candidate, a.detour_index, a.bootstrap_index)) return false; break; }
            }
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
