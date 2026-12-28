// Listener configuration shared by initial startup and staged TCP reloads.
export module cli.proxy_listener;
import std;
import cli.cert_reloader;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_run_state;
import cli.proxy_services;
import cli.route_files;
import cli.vpn_dns_bridge;
import config;
import corosio;
import functional;
import logging;
import logging.cli;
import platform.socket_options;
import relay;
import relay.principal_limits;
import rulefile;
import utility;

export namespace cli::run_detail {
    struct Listener {
        std::unique_ptr<relay::Server> server;
        std::uint16_t port;
        relay::Inbound inbound;
        bool ipv6 = false, hy2 = false, masque = false, tuic = false, tun = false;
        std::string host, unix_path;
        std::optional<std::array<std::uint8_t, 16>> address;
        bool routed_tun = false;
        std::size_t packet_slots = 0;
        config::ListenOptions listen{};
    };

    inline auto convert_inbound(config::Inbound type) -> relay::Inbound {
        switch (type) {
        case config::Inbound::tproxy: return relay::Inbound::tproxy;
        case config::Inbound::redirect: return relay::Inbound::redirect;
        case config::Inbound::mixed: return relay::Inbound::mixed;
        case config::Inbound::http: return relay::Inbound::http;
        case config::Inbound::fixed_tcp: return relay::Inbound::fixed_tcp;
        case config::Inbound::fixed_udp: return relay::Inbound::fixed_udp;
        case config::Inbound::vless: return relay::Inbound::vless;
        case config::Inbound::shadowsocks: return relay::Inbound::shadowsocks;
        case config::Inbound::snell: return relay::Inbound::snell;
        case config::Inbound::anytls: return relay::Inbound::anytls;
        case config::Inbound::shadowtls: return relay::Inbound::shadowtls;
        case config::Inbound::trojan: return relay::Inbound::trojan;
        case config::Inbound::naive: return relay::Inbound::naive;
        default: return relay::Inbound::socks5;
        }
    }

    inline auto uses_transparent_metadata(config::InboundConfig const& entry) noexcept -> bool {
        return entry.type == config::Inbound::redirect || entry.type == config::Inbound::tproxy ||
            entry.tun.has_value();
    }

    inline auto make_listener(std::unique_ptr<relay::Server> server, config::InboundConfig const& entry) -> Listener {
        Listener listener{std::move(server), entry.port, convert_inbound(entry.type), entry.listen_ipv6};
        listener.host = entry.listen_host;
        listener.address = entry.listen_address;
        listener.unix_path = entry.unix_path;
        listener.hy2 = entry.hysteria2.has_value();
        listener.masque = entry.masque.has_value();
        listener.tuic = entry.tuic.has_value();
        listener.tun = entry.tun.has_value();
        if (entry.hysteria2) listener.host = entry.hysteria2->listen_host;
        if (entry.masque) listener.host = entry.masque->listen_host;
        if (entry.tuic) listener.host = entry.tuic->listen_host;
        if (entry.snell) {
            listener.host = entry.snell->listen_host;
            listener.address = entry.snell->listen_address;
        }
        if (entry.http && entry.http->has_tls) {
            listener.host = entry.http->listen_host;
            listener.address = entry.http->listen_address;
        }
        if (entry.naive) {
            listener.host = entry.naive->listen_host;
            listener.address = entry.naive->listen_address;
        }
        if (entry.shadowtls) listener.address = entry.shadowtls->listen_address;
        if (entry.redirect_address) {
            listener.address = entry.redirect_address;
            listener.host = entry.redirect_host;
        }
        if (entry.fixed_udp) {
            listener.address = entry.fixed_udp->listen_address;
            listener.host = entry.fixed_udp->listen_host;
        }
        listener.routed_tun = entry.tun.has_value();
        if (listener.routed_tun) listener.packet_slots = 2 * entry.tun->tcp_flows;
        listener.listen = entry.listen;
        return listener;
    }

    inline auto reloadable_tcp(config::Config const& config) -> bool {
        if (std::ranges::any_of(config.endpoints, [](auto const& ep) {
                return ep.is_system() &&
                    (ep.kind == config::EndpointKind::openvpn_server || ep.kind == config::EndpointKind::masque_server);
            })) return false;
        return std::ranges::none_of(config.inbounds, [](auto const& entry) {
            return !entry.unix_path.empty() || (entry.fixed_tcp && !entry.fixed_tcp->unix_path.empty()) || entry.fixed_udp || entry.hysteria2 || entry.masque || entry.tuic || entry.tun ||
                entry.transparent_udp || (entry.vless && entry.vless->xhttp &&
                    entry.vless->xhttp->endpoint.version == xhttp::HttpVersion::http3) ||
                (entry.http && entry.http->http3) ||
                (entry.naive && entry.naive->protocol != config::NaiveProtocol::h2);
        });
    }

    inline auto uses_native_udp(config::Config const& config) -> bool {
        return (!config.ordered_tcp || config.ordered_tcp->udp) &&
            std::ranges::any_of(config.inbounds, [](auto const& entry) { return entry.shadowsocks.has_value(); });
    }

    inline auto native_udp_shard_count(relay::SharedWorkerPool const* shared_pool = nullptr) noexcept -> std::size_t {
        return (shared_pool && shared_pool->worker_count() > 1 && platform::supports_reuse_port())
            ? static_cast<std::size_t>(shared_pool->worker_count())
            : std::size_t{1};
    }

    inline auto native_udp_dns_readers(config::Config const& config, relay::SharedWorkerPool const* shared_pool = nullptr) -> std::size_t {
        if (!uses_native_udp(config)) return 0;
        auto native_outbound = std::ranges::any_of(config.shadowsocks_outbounds, [](auto const& entry) {
            return entry.config.udp_native;
        });
        auto const per_shard = (config.ordered_tcp || native_outbound || uses_proxy_dns(config.dns)) ? std::size_t{2} : std::size_t{1};
        return per_shard * native_udp_shard_count(shared_pool);
    }

    inline auto configure_native_udp(auto& udp, config::Config const& config, route_config::RouteFiles const& files,
        std::vector<Listener> const& listeners, std::span<DnsProtection const> protections, bool traffic_stats,
        relay::SharedWorkerPool* shared_pool = nullptr) -> std::expected<void, std::string> {
        auto parent = std::ranges::find_if(config.inbounds, [](auto const& entry) { return entry.shadowsocks.has_value(); });
        auto* server = parent == config.inbounds.end() ? nullptr : listeners[parent - config.inbounds.begin()].server.get();
        std::vector<relay::Server*> traffic;
        auto named_users = std::ranges::any_of(config.inbounds, [](auto const& entry) {
            return entry.shadowsocks && !entry.shadowsocks->users.empty();
        });
        if (uses_native_udp(config) && (traffic_stats || named_users)) {
            traffic.reserve(listeners.size());
            for (std::size_t index = 0; index < listeners.size(); ++index)
                traffic.push_back(config.inbounds[index].shadowsocks ? listeners[index].server.get() : nullptr);
        }
        return udp.configure(config, files.ordered, server, traffic, protections, shared_pool);
    }

    inline auto same_tcp_binding(Listener const& first, Listener const& second) noexcept -> bool {
        if (first.port != second.port || first.ipv6 != second.ipv6 || first.listen != second.listen) return false;
        std::array<std::uint8_t, 16> loopback{};
        if (first.ipv6) loopback.back() = 1;
        else { loopback.front() = 127; loopback[3] = 1; }
        return first.address.value_or(loopback) == second.address.value_or(loopback);
    }

    struct TcpGeneration {
        std::unique_ptr<relay::SharedDnsGeneration> dns; std::vector<Listener> listeners;
        std::shared_ptr<relay::RouteSnapshots> routes; std::unique_ptr<DnsMessageRuntime> messages;
        TcpGeneration() = default; TcpGeneration(TcpGeneration&&) noexcept = default;
        auto operator=(TcpGeneration&&) noexcept -> TcpGeneration& = default;
        ~TcpGeneration() { for (auto& l : listeners) if (l.server) l.server->set_detour_target(nullptr); }
    };

    struct RetiredTcpGeneration {
        std::unique_ptr<relay::SharedDnsGeneration> dns; std::vector<Listener> listeners;
        std::unique_ptr<DnsMessageRuntime> messages;
        functional::move_only_function<bool(bool, std::unique_ptr<relay::SharedDnsGeneration>&, std::vector<Listener>&)> manage_udp;
        std::uint64_t vpn_dns_generation = 0;
        std::size_t bucket_cap = std::numeric_limits<std::size_t>::max();
        bool armed = false;
        std::chrono::steady_clock::time_point deadline;
        ~RetiredTcpGeneration() {
            for (auto& l : listeners) if (l.server) l.server->set_detour_target(nullptr);
            if (armed) {
                if (manage_udp) { try { (void)manage_udp(true, dns, listeners); } catch (...) {} }
                if (vpn_dns_generation != 0) cli::retire_vpn_dns_generation(vpn_dns_generation);
            }
        }

        auto poll(bool shared_driven = false) -> bool {
            if (std::chrono::steady_clock::now() >= deadline) return true;
            bool complete = true;
            for (auto& listener : listeners) {
                if (!shared_driven && !listener.server->drained()) listener.server->poll(std::chrono::milliseconds(0));
                complete &= listener.server->drained();
            }
            if (messages) complete &= messages->drained();
            if (manage_udp) complete &= manage_udp(false, dns, listeners);
            return complete;
        }
    };

    inline auto validate_client_only_inbound(config::InboundConfig const& entry) -> std::expected<void, std::string> {
#ifdef NEXUS_CLIENT_ONLY
        if (entry.hysteria2 || entry.type == config::Inbound::hysteria2)
            return std::unexpected("Hysteria2 inbound is unavailable in client-only build");
        if (entry.tuic || entry.type == config::Inbound::tuic)
            return std::unexpected("TUIC inbound is unavailable in client-only build");
        if (entry.masque || entry.type == config::Inbound::masque)
            return std::unexpected("MASQUE inbound is unavailable in client-only build");
        if (entry.shadowtls || entry.type == config::Inbound::shadowtls)
            return std::unexpected("ShadowTLS inbound is unavailable in client-only build");
        if (entry.shadowsocks || entry.type == config::Inbound::shadowsocks)
            return std::unexpected("Shadowsocks inbound is unavailable in client-only build");
        if (entry.vless || entry.type == config::Inbound::vless)
            return std::unexpected("VLESS inbound is unavailable in client-only build");
        if (entry.http && entry.http->has_tls)
            return std::unexpected("HTTP TLS inbound is unavailable in client-only build");
        if (entry.naive || entry.type == config::Inbound::naive)
            return std::unexpected("NaiveProxy inbound is unavailable in client-only build");
        if (entry.trojan || entry.type == config::Inbound::trojan)
            return std::unexpected("Trojan inbound is unavailable in client-only build");
        if (entry.anytls || entry.type == config::Inbound::anytls)
            return std::unexpected("AnyTLS inbound is unavailable in client-only build");
        if (entry.snell || entry.type == config::Inbound::snell)
            return std::unexpected("Snell inbound is unavailable in client-only build");
#else
        (void)entry;
#endif
        return {};
    }

    inline auto validate_client_only_config(config::Config const& cfg) -> std::expected<void, std::string> {
        for (auto const& entry : cfg.inbounds) {
            if (auto ok = validate_client_only_inbound(entry); !ok) return ok;
        }
#ifdef NEXUS_CLIENT_ONLY
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind == config::EndpointKind::masque_server)
                return std::unexpected("MASQUE server endpoint is unavailable in client-only build");
            if (ep.kind == config::EndpointKind::openvpn_server)
                return std::unexpected("OpenVPN server endpoint is unavailable in client-only build");
        }
#endif
        return {};
    }

    inline auto prepare_inbound_tls(relay::Server& server, std::string_view cert_file, std::string_view key_file,
        std::string_view provider, std::vector<std::string> const& alpn, std::string_view ech_key_file,
        bool cert_hot_reload, std::shared_ptr<void> const& acme_credential,
        cli::CertReloaderHub* cert_reloaders, logging::Runtime const* logs) -> std::expected<void, std::string> {
#ifdef NEXUS_CLIENT_ONLY
        (void)server; (void)cert_file; (void)key_file; (void)provider; (void)alpn; (void)ech_key_file;
        (void)cert_hot_reload; (void)acme_credential; (void)cert_reloaders; (void)logs;
        return std::unexpected("TLS server inbound is unavailable in client-only build");
#else
        relay::InboundTlsRuntime rt{};
        rt.alpn = alpn;
        rt.ech_key_file.assign(ech_key_file);
        if (!provider.empty()) {
            auto resolved = cli::resolve_certificate_provider(provider, acme_credential);
            if (!resolved)
                return std::unexpected("TLS certificate-provider '" + std::string(provider) + "' is unavailable");
            rt.atomic_credential = std::move(resolved);
        } else if (cert_hot_reload) {
            if (!cert_reloaders) return std::unexpected("TLS cert-hot-reload runtime unavailable");
            auto watched = cert_reloaders->watch(std::string(cert_file), std::string(key_file), logs);
            if (!watched) return std::unexpected("TLS cert-hot-reload: " + watched.error());
            rt.atomic_credential = std::move(*watched);
        }
        server.set_inbound_tls_runtime(std::move(rt));
        return {};
#endif
    }

    [[gnu::cold]] inline auto configure_listener(relay::Server& server, config::Config const& config, config::InboundConfig const& entry,
        std::vector<DnsProtection> const& dns_transports, route_config::RouteFiles const& route_files,
        std::shared_ptr<relay::SnellReplayRegistry>& snell_replay,
        functional::function_ref<void(std::span<std::uint8_t const>, std::span<relay::ShadowsocksUserKey const>)> remember_ss,
        relay::PrincipalRegistry& principals, std::shared_ptr<void> const& acme_credential = {},
        cli::CertReloaderHub* cert_reloaders = nullptr, logging::Runtime const* logs = nullptr,
        relay::SharedOutboundsHandle shared_outbounds = {}, std::uint64_t config_generation = 0) -> std::expected<void, std::string> {
        if (!entry.user_limits.empty()) {
            constexpr auto unlimited = std::numeric_limits<std::size_t>::max();
            std::vector<relay::PrincipalLimits> limits;
            limits.reserve(entry.user_limits.size());
            for (auto const& user : entry.user_limits) {
                auto rate = user.bytes_per_second.value_or(0);
                auto burst = user.burst_bytes.value_or(rate ? std::clamp(rate, 16384u, 16u * 1024 * 1024) : 0u);
                limits.push_back({user.name, user.connections.value_or(unlimited), user.streams.value_or(unlimited),
                    {user.byte_quota, rate, burst}});
            }
            if (!server.set_principal_policy(principals.prepare(entry.name, limits)))
                return std::unexpected("cannot set principal policy");
        }
        if (entry.listen.configured()) {
            if (auto ok = server.set_listen_options(entry.listen); !ok)
                return std::unexpected("listen options: " + ok.error());
        }
        if (config.sessions_per_listener && !server.set_session_limit(*config.sessions_per_listener)) {
            return std::unexpected("cannot set session limit");
        }
        if (entry.fixed_tcp && !(entry.fixed_tcp->unix_path.empty() ?
            server.set_fixed_tcp_target(entry.fixed_tcp->host, entry.fixed_tcp->port) :
            server.set_fixed_unix_target(entry.fixed_tcp->unix_path))) {
            return std::unexpected("invalid fixed-tcp target");
        }
        if (entry.fixed_udp && !server.set_fixed_udp_target(entry.fixed_udp->target_host, entry.fixed_udp->target_port, entry.fixed_udp->idle_timeout_ms)) {
            return std::unexpected("invalid fixed-udp target");
        }
        if (auto outbounds = cli::configure_outbounds(server, config, dns_transports, std::move(shared_outbounds), config_generation); !outbounds) return outbounds;
        if (entry.transparent_udp && !server.enable_transparent_udp()) {
            return std::unexpected("TPROXY UDP is unavailable in this build");
        }
#ifdef NEXUS_CLIENT_ONLY
        (void)snell_replay; (void)remember_ss; (void)acme_credential; (void)cert_reloaders; (void)logs;
        if (auto ok = validate_client_only_inbound(entry); !ok) return ok;
#else
        if (entry.shadowtls) {
            std::vector<std::string> files, names;
            files.reserve(entry.shadowtls->users.size());
            names.reserve(entry.shadowtls->users.size());
            for (auto const& u : entry.shadowtls->users) { files.push_back(u.password_file); names.push_back(u.username); }
            auto prepared = server.prepare_shadowtls_inbound(entry.shadowtls->handshake_host, entry.shadowtls->handshake_port,
                entry.shadowtls->target_host, entry.shadowtls->target_port, files, names, entry.shadowtls->strict_tls13,
                entry.shadowtls->handshake_for_server_name, entry.shadowtls->wildcard_sni);
            if (!prepared) { return std::unexpected("ShadowTLS inbound: " + prepared.error()); }
        }
        if (entry.shadowsocks) {
            auto const& inbound = *entry.shadowsocks;
            auto file = ::rulefile::read_private_file(inbound.key_file);
            if (!file) { return std::unexpected("shadowsocks inbound key: " + file.error()); }
            SecretKey key;
            auto size = inbound.method == "2022-blake3-aes-128-gcm" ? 16U : 32U;
            auto bytes = std::span(key.bytes).first(size);
            if (!decode_key(file->bytes(), bytes)) { return std::unexpected("shadowsocks inbound key: invalid base64 or key length"); }
            std::vector<SecretKey> keys(inbound.users.size());
            std::vector<relay::ShadowsocksUserKey> users;
            users.reserve(inbound.users.size());
            for (std::size_t idx = 0; idx < inbound.users.size(); ++idx) {
                auto const& user = inbound.users[idx];
                auto user_file = ::rulefile::read_private_file(user.key_file);
                auto user_key = std::span(keys[idx].bytes).first(size);
                if (!user_file || !decode_key(user_file->bytes(), user_key)) {
                    return std::unexpected("shadowsocks user key: invalid private file, base64 or key length");
                }
                users.push_back({user.name, user_key});
            }
            auto result = server.prepare_shadowsocks_inbound(bytes, users,
                inbound.method == "2022-blake3-chacha20-poly1305" ? relay::ShadowsocksCipher::chacha20 : relay::ShadowsocksCipher::aes,
                inbound.multiplex);
            if (!result) { return std::unexpected("shadowsocks inbound: " + result.error()); }
            remember_ss(bytes, users);
        }
        if (entry.vless) {
            if (entry.vless->xhttp && config.workers != 1) return std::unexpected("VLESS XHTTP inbound requires one worker");
            if (auto tls_ok = prepare_inbound_tls(server, entry.vless->certificate_file, entry.vless->private_key_file,
                    entry.vless->certificate_provider, entry.vless->alpn, entry.vless->ech_key_file,
                    entry.vless->cert_hot_reload, acme_credential, cert_reloaders, logs); !tls_ok)
                return std::unexpected("VLESS inbound: " + tls_ok.error());
            std::vector<std::string> users, names;
            std::vector<std::uint8_t> user_vision;
            users.reserve(entry.vless->users.size());
            names.reserve(entry.vless->users.size());
            user_vision.reserve(entry.vless->users.size());
            bool has_user_vision = false;
            for (auto const& user : entry.vless->users) {
                users.push_back(user.uuid_file); names.push_back(user.name);
                if (user.vision) has_user_vision = true;
                user_vision.push_back(static_cast<std::uint8_t>(user.vision.value_or(entry.vless->vision) ? 1 : 0));
            }
            std::optional<relay::RealityInbound> reality;
            if (entry.vless->reality) {
                auto const& cfg = *entry.vless->reality;
                reality.emplace(relay::RealityInbound{cfg.private_key_file, cfg.certificate_file, cfg.signing_key_file,
                    cfg.fallback_host, cfg.fallback_port, cfg.server_names, cfg.short_ids, cfg.max_time_difference_seconds, cfg.fallback_resolver_index, cfg.mldsa65_seed_file});
            }
            std::span<std::uint8_t const> uv_span = has_user_vision ? std::span<std::uint8_t const>(user_vision) : std::span<std::uint8_t const>{};
            auto result = server.prepare_vless_inbound(entry.vless->certificate_file, entry.vless->private_key_file, users, entry.vless->vision, std::move(reality), names, entry.vless->transport, entry.vless->grpc, entry.vless->xhttp, entry.vless->multiplex, entry.vless->decryption, entry.vless->finalmask, uv_span);
            if (!result) { return std::unexpected("VLESS inbound: " + result.error()); }
        }
#endif
        if (auto const& ip = entry.udp_advertise_ip) {
            if (ip->size == 16) server.set_udp_advertise({corosio::ipv6_address(ip->bytes), 1});
            else {
                corosio::ipv4_address::bytes_type ipv4{};
                std::ranges::copy(ip->view(), ipv4.begin());
                server.set_udp_advertise({corosio::ipv4_address(ipv4), 1});
            }
        }
        if (entry.password_auth) {
            auto password = ::rulefile::read_password_file(entry.password_auth->password_file);
            if (!password) { return std::unexpected("authentication: " + password.error()); }
            auto wipe = utility::scope_exit([&]() noexcept { utility::secure_zero(std::span{*password}); });
            auto result = server.set_socks5_credentials(entry.password_auth->username, *password);
            if (!result) { return std::unexpected("authentication: " + result.error()); }
        }
#ifdef NEXUS_CLIENT_ONLY
        // Server-only inbounds already rejected by validate_client_only_inbound(entry) above.
#else
        if (entry.http && entry.http->has_tls) {
            if (auto tls_ok = prepare_inbound_tls(server, entry.http->certificate_file, entry.http->private_key_file,
                    entry.http->certificate_provider, entry.http->alpn, entry.http->ech_key_file,
                    entry.http->cert_hot_reload, acme_credential, cert_reloaders, logs); !tls_ok)
                return std::unexpected("HTTP TLS inbound: " + tls_ok.error());
            auto prepared = server.prepare_http_modern_inbound(*entry.http);
            if (!prepared) { return std::unexpected("HTTP TLS inbound: " + prepared.error()); }
        }
        if (entry.naive) {
            if (auto tls_ok = prepare_inbound_tls(server, entry.naive->certificate_file, entry.naive->private_key_file,
                    entry.naive->certificate_provider, entry.naive->alpn, entry.naive->ech_key_file,
                    entry.naive->cert_hot_reload, acme_credential, cert_reloaders, logs); !tls_ok)
                return std::unexpected("NaiveProxy inbound: " + tls_ok.error());
            auto prepared = server.prepare_naive_inbound(*entry.naive);
            if (!prepared) { return std::unexpected("NaiveProxy inbound: " + prepared.error()); }
        }
        if (entry.trojan) {
            if (auto tls_ok = prepare_inbound_tls(server, entry.trojan->certificate_file, entry.trojan->private_key_file,
                    entry.trojan->certificate_provider, entry.trojan->alpn, entry.trojan->ech_key_file,
                    entry.trojan->cert_hot_reload, acme_credential, cert_reloaders, logs); !tls_ok)
                return std::unexpected("Trojan inbound: " + tls_ok.error());
            std::vector<std::string> users, names;
            users.reserve(entry.trojan->users.size());
            names.reserve(entry.trojan->users.size());
            for (auto const& user : entry.trojan->users) { users.push_back(user.password_file); names.push_back(user.name); }
            auto prepared = server.prepare_trojan_inbound(entry.trojan->certificate_file, entry.trojan->private_key_file, users, names,
                entry.trojan->transport, entry.trojan->grpc, entry.trojan->multiplex, entry.trojan->fallback, entry.trojan->fallback_for_alpn);
            if (!prepared) { return std::unexpected("Trojan inbound: " + prepared.error()); }
        }
        if (entry.anytls) {
            if (auto tls_ok = prepare_inbound_tls(server, entry.anytls->certificate_file, entry.anytls->private_key_file,
                    entry.anytls->certificate_provider, entry.anytls->alpn, entry.anytls->ech_key_file,
                    entry.anytls->cert_hot_reload, acme_credential, cert_reloaders, logs); !tls_ok)
                return std::unexpected("AnyTLS inbound: " + tls_ok.error());
            std::vector<std::string> users, names;
            users.reserve(entry.anytls->users.size());
            names.reserve(entry.anytls->users.size());
            for (auto const& user : entry.anytls->users) { users.push_back(user.password_file); names.push_back(user.name); }
            auto prepared = server.prepare_anytls_inbound(entry.anytls->certificate_file, entry.anytls->private_key_file, users, names, entry.anytls->transport, entry.anytls->grpc);
            if (!prepared) { return std::unexpected("AnyTLS inbound: " + prepared.error()); }
        }
        if (entry.snell) {
            if (!snell_replay) snell_replay = relay::create_snell_replay_registry();
            auto prepared = server.prepare_snell_inbound(*entry.snell, snell_replay);
            if (!prepared) { return std::unexpected("Snell inbound: " + prepared.error()); }
        }
#endif
        auto result = server.set_indexed_routes({}, config.default_outbound, entry.name);
        if (!result) { return std::unexpected("invalid routing: " + result.error()); }
        if (config.ordered_tcp) {
            auto const& program = *config.ordered_tcp;
            auto configured = server.set_ordered_tcp(route_files.ordered, config.default_outbound, program.sniff_timeout_ms,
                program.skip_unknown, program.udp, program.sniff_max_packets, program.sniff_max_bytes,
                program.sniff_max_flows, program.sniff_skip_ports);
            if (!configured) { return std::unexpected("invalid routing rules: " + configured.error()); }
        }
        return {};
    }

    inline auto wire_listener_detours(config::Config const& cfg, std::vector<Listener>& listeners) noexcept -> void {
        for (std::size_t i = 0; i < cfg.inbounds.size() && i < listeners.size(); ++i) {
            if (cfg.inbounds[i].detour_index && *cfg.inbounds[i].detour_index < listeners.size())
                listeners[i].server->set_detour_target(listeners[*cfg.inbounds[i].detour_index].server.get());
        }
    }

    inline auto clear_listener_detours(std::vector<Listener>& listeners) noexcept -> void {
        for (auto& l : listeners) if (l.server) l.server->set_detour_target(nullptr);
    }

    template<class UdpRuntime>
    inline auto release_retained_udp_contexts(std::unique_ptr<corosio::io_context>& shared_io,
        std::unique_ptr<relay::SharedWorkerPool>& shared_pool) noexcept -> void {
        if (shared_io && UdpRuntime::has_retained_shared_context(shared_io.get())) (void)shared_io.release();
        if (!shared_pool) return;
        for (unsigned i = 0; i < shared_pool->worker_count(); ++i)
            if (UdpRuntime::has_retained_shared_context(&shared_pool->context(i))) { (void)shared_pool.release(); break; }
    }

    inline auto init_run_listeners(config::Config const& cfg, unsigned workers, std::vector<Listener>& listeners,
        std::unique_ptr<corosio::io_context>& shared_io,
        std::unique_ptr<relay::SharedWorkerPool>* shared_pool = nullptr) -> std::expected<void, std::string> {
        auto is_ord = [](config::InboundConfig const& e) { return !e.hysteria2 && !e.masque && !e.tuic && !e.tun; };
        bool const has_ord = std::ranges::any_of(cfg.inbounds, is_ord);
        if (workers == 1 && has_ord) {
            auto sio = relay::make_shared_io_context();
            if (!sio) return std::unexpected(sio.error().message());
            shared_io = std::move(*sio);
        } else if (workers > 1 && shared_pool && has_ord) {
            auto sp = relay::SharedWorkerPool::create(workers);
            if (!sp) return std::unexpected(sp.error().message());
            *shared_pool = std::move(*sp);
        }
        listeners.clear();
        listeners.reserve(cfg.inbounds.size());
        for (auto const& entry : cfg.inbounds) {
            auto next = (workers == 1 && shared_io && is_ord(entry))
                ? relay::Server::create_shared(*shared_io)
                : relay::Server::create();
            if (!next) return std::unexpected(next.error().message());
            if (workers > 1 && shared_pool && *shared_pool && is_ord(entry))
                (*next)->set_shared_worker_pool(shared_pool->get());
            listeners.push_back(make_listener(std::move(*next), entry));
        }
        wire_listener_detours(cfg, listeners);
        return {};
    }
}
