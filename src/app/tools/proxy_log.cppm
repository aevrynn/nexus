// Logging, readiness reporting, and config reload diagnostic helpers for CLI host.
export module cli.proxy_log;
import std;
import cli.proxy_control_operations;
import cli.proxy_listener;
import cli.route_files;
import config;
import logging;
import logging.cli;
import relay;
import state.core;

export namespace cli::run_detail {
    inline auto compact_reload_identity(std::string_view raw) -> std::string {
        if (raw.size() <= 4096) return std::string(raw);
        auto digest = ::state::fingerprint(std::as_bytes(std::span(raw)));
        std::string out;
        out.reserve(1 + digest.size());
        out.push_back('\x01');
        out.append(reinterpret_cast<char const*>(digest.data()), digest.size());
        return out;
    }

    [[nodiscard]] inline auto compact_reload_identity_equals(std::string_view raw, std::string_view compacted) noexcept -> bool {
        if (raw.size() <= 4096) return raw == compacted;
        auto digest = ::state::fingerprint(std::as_bytes(std::span(raw)));
        return compacted.size() == 1 + digest.size() && compacted[0] == '\x01' &&
            std::ranges::equal(std::as_bytes(std::span(compacted).subspan(1)), digest);
    }

    inline auto compact_reload_identities(config::ReloadIdentities ids) -> config::ReloadIdentities {
        return {compact_reload_identity(ids.full), compact_reload_identity(ids.dns_policy),
                compact_reload_identity(ids.process), compact_reload_identity(ids.tun_live)};
    }
    auto print_traffic(relay::TrafficSnapshot const& snapshot, std::size_t listener, std::uint16_t port) -> void {
        using relay::ConnectPath;
        std::cerr << std::format(
            "traffic listener={} listen-port={} active={} upload={} download={} direct-upload={} direct-download={} proxy-upload={} proxy-download={}\n",
            listener, port, snapshot.active.size(), snapshot.bytes.upload(), snapshot.bytes.download(),
            snapshot.bytes.direct_upload, snapshot.bytes.direct_download, snapshot.bytes.proxy_upload, snapshot.bytes.proxy_download);
        for (auto const& row : snapshot.active) {
            auto path = row.path == ConnectPath::direct ? "direct" : row.path == ConnectPath::tunnel ? "tunnel" :
                row.path == ConnectPath::datagrams ? "datagrams" : "dialing";
            std::cerr << std::format("connection listener={} listen-port={} id={} protocol={} path={}"
                " source-port={} destination-port={} can-close={} upload={} download={} direct-upload={} direct-download={} proxy-upload={} proxy-download={}\n",
                listener, port, row.id, relay::traffic_protocol_name(row.protocol), path,
                row.source ? row.source->port : 0, row.destination_port, row.can_close ? 1 : 0,
                row.bytes.upload(), row.bytes.download(),
                row.bytes.direct_upload, row.bytes.direct_download, row.bytes.proxy_upload, row.bytes.proxy_download);
        }
    }

    auto emit_traffic_snapshot(std::vector<Listener> const& listeners,
                                      relay::Server const* endpoint_server = nullptr) -> void {
        relay::TrafficBytes total;
        std::size_t active = 0;
        for (std::size_t index = 0; index < listeners.size(); ++index) {
            auto const& listener = listeners[index];
            auto snapshot = listener.server->traffic_snapshot();
            print_traffic(snapshot, index, listener.port);
            active += snapshot.active.size();
            total += snapshot.bytes;
        }
        if (endpoint_server) {
            auto snapshot = endpoint_server->traffic_snapshot();
            print_traffic(snapshot, listeners.size(), 0);
            active += snapshot.active.size();
            total += snapshot.bytes;
        }
        std::cerr << std::format("traffic-total active={} upload={} download={} direct-upload={} direct-download={} proxy-upload={} proxy-download={}\n",
            active, total.upload(), total.download(), total.direct_upload, total.direct_download, total.proxy_upload, total.proxy_download);
    }

    inline auto report_ready(logging::Runtime& logs, std::vector<Listener> const& listeners, unsigned workers, bool traffic_stats,
                             std::optional<unsigned> workers_clamped_from = {}, unsigned host_parallelism = 0) -> void {
        if (workers_clamped_from)
            logs.emit(logging::Level::warn, logging::Domain::core, 100, {.generation = 1},
                "configured workers {} clamped to host parallelism {}", *workers_clamped_from, host_parallelism ? host_parallelism : workers);
        logs.emit(traffic_stats ? logging::Level::debug : logging::Level::info, logging::Domain::core, 100, {.generation = 1},
            "proxy started with {} listeners and {} workers per listener", listeners.size(), workers);
        for (auto const& listener : listeners) {
            if (!listener.unix_path.empty()) { std::cout << "Fixed TCP listening on " << listener.unix_path << '\n'; continue; }
            if (listener.tun) { std::cout << "TUN listening on " << listener.host << '\n'; continue; }
            std::cout << (listener.masque ? "MASQUE" : listener.hy2 ? "Hysteria2" : listener.tuic ? "TUIC" : listener.inbound == relay::Inbound::fixed_tcp ? "Fixed TCP" : listener.inbound == relay::Inbound::naive ? "NaiveProxy" : listener.inbound == relay::Inbound::http ? "HTTP" : listener.inbound == relay::Inbound::mixed ? "Mixed" : listener.inbound == relay::Inbound::vless ? "VLESS/TLS" : listener.inbound == relay::Inbound::shadowsocks ? "SS-2022" : listener.inbound == relay::Inbound::trojan ? "Trojan/TLS" : listener.inbound == relay::Inbound::anytls ? "AnyTLS" : listener.inbound == relay::Inbound::snell ? "Snell" : listener.inbound == relay::Inbound::shadowtls ? "ShadowTLS" : listener.inbound == relay::Inbound::redirect ? "Redirect TCP" : listener.inbound == relay::Inbound::tproxy ? "TPROXY TCP" : "SOCKS5")
                      << " listening on " << ((listener.hy2 || listener.masque || listener.tuic || listener.address) ? (listener.ipv6 ? "[" + listener.host + "]:" : listener.host + ":") : (listener.ipv6 ? "[::1]:" : "127.0.0.1:")) << listener.port << '\n';
        }
        std::cout.flush();
    }

    inline auto log_detail(logging::Runtime const& logs, std::string_view detail) noexcept -> std::string_view {
        constexpr auto public_diagnostics = std::to_array<std::string_view>({
            "TUN host DNS conflict", "TUN host DNS ownership changed", "TUN host DNS unavailable", "TUN auto-redirect failed",
            "TUN strict-route policy changed", "TUN bridge closed", "TUN device error", "TUN device closed", "TUN device invalid",
            "DNS over TLS is unavailable in this build", "DNS over HTTPS is unavailable in this build",
            "DNS over HTTP/3 is unavailable in this build", "DNS over QUIC is unavailable in this build",
            "FakeIP requires the dns-fakeip build feature", "shadowsocks UDP is not available in this build",
            "NTP is not available in this build",
            "selector state directory cannot be locked", "selector state directory must be owned by the process user and private",
            "selector state instance lock must be a private regular file", "selector state has an unsupported or damaged format",
            "selector state contains invalid or duplicate choices",
            "selector state does not match a configured manual group and member"
        });
        for (auto message : public_diagnostics)
            if (detail == message || (detail.starts_with("DNS ") && detail.ends_with(message))) return message;
        return logs.private_text(detail);
    }

    inline auto log_failure(logging::Runtime const& logs, logging::Domain domain, std::string_view event,
                            std::string_view detail = {}) -> int {
        if (detail.empty()) logs.emit(logging::Level::error, domain, 106, {}, "{}", event);
        else logs.emit(logging::Level::error, domain, 106, {}, "{}: {}", event, log_detail(logs, detail));
        return 1;
    }

    struct RunArgs {
        bool help = false, traffic_stats = false, config_is_dir = false;
        std::string config_path, host_override_path;
    };

    inline auto parse_run_args(int argc, char** argv) -> std::expected<RunArgs, int> {
        constexpr std::string_view run_usage =
            "usage: nexus run [--traffic-stats] [--host-override <file>] (--config|-c <config.kdl> | --config-dir|-C <dir>)\n";
        if (argc == 2 && std::string_view(argv[1]) == "--help") { std::cout << run_usage; return RunArgs{.help = true}; }
        RunArgs out{};
        bool has_cfg = false, has_host_override = false;
        for (int i = 1; i < argc; ++i) {
            std::string_view arg(argv[i]);
            if (arg == "--traffic-stats") { out.traffic_stats = true; continue; }
            if (arg == "--config" || arg == "-c" || arg == "--config-dir" || arg == "-C") {
                if (has_cfg || i + 1 >= argc || std::string_view(argv[i + 1]).empty()) {
                    std::cerr << "--config/-c/--config-dir/-C accepts exactly one path\n"; return std::unexpected(2);
                }
                has_cfg = true;
                out.config_is_dir = (arg == "--config-dir" || arg == "-C");
                out.config_path = argv[++i];
                continue;
            }
            if (arg == "--host-override") {
                if (has_host_override || i + 1 >= argc || std::string_view(argv[i + 1]).empty()) {
                    std::cerr << "--host-override accepts exactly one non-empty path\n"; return std::unexpected(2);
                }
                has_host_override = true;
                out.host_override_path = argv[++i];
                continue;
            }
            std::cerr << run_usage;
            return std::unexpected(2);
        }
        if (!has_cfg) {
            std::cerr << (has_host_override ? "--host-override requires --config or --config-dir\n" : run_usage);
            return std::unexpected(2);
        }
        return out;
    }

    inline auto protect_host_override_path(std::vector<std::string>& protected_paths, std::string_view host_override_path)
        -> std::expected<void, std::string> {
        if (host_override_path.empty()) return {};
        std::filesystem::path resolved(host_override_path);
        if (resolved.is_relative()) if (auto wd = route_config::working_directory()) resolved = *wd / resolved;
        std::error_code ec;
        auto abs = std::filesystem::absolute(resolved, ec);
        if (ec) return std::unexpected("cannot resolve host-override path for log files");
        protected_paths.push_back(abs.string());
        return {};
    }

    inline auto strict_tun_hijack_tuple(config::Config const& cfg) noexcept -> std::tuple<bool, bool, bool> {
        bool has_hijack = cfg.ordered_tcp && std::ranges::any_of(cfg.ordered_tcp->rules,
            [](auto const& r) { return r.action == config::OrderedTcpAction::hijack_dns; });
        bool tcp_dns = false;
        for (auto const& in : cfg.inbounds) {
            if (!in.tun || !in.tun->strict_route) continue;
            tcp_dns = in.tun->dns_hijack_tcp || (has_hijack && cfg.dns.has_value());
            break;
        }
        return {has_hijack, tcp_dns, cfg.ordered_tcp && cfg.ordered_tcp->udp && has_hijack};
    }

    template<class ApplySelectors = std::nullptr_t, class CheckSystemSecrets = std::nullptr_t>
    inline auto preflight_reload_outcome(
        logging::Runtime const& logs,
        std::string_view path,
        bool config_is_dir,
        std::string_view host_override_path,
        config::Config const& running,
        std::string_view running_source,
        bool tcp_admission_reloadable,
        bool has_routed_tun,
        bool has_providers,
        std::string_view outbound_secrets_id,
        auto&& expand_source,
        auto&& fingerprint_secrets,
        std::string_view running_full_id = {},
        std::string_view running_tun_live_id = {},
        ApplySelectors apply_selectors = nullptr,
        CheckSystemSecrets check_system_secrets = nullptr) -> ReloadOutcome {
        try {
            auto raw = cli::read_config_source(path, config_is_dir, host_override_path);
            if (!raw) return {.ok = false, .error = std::move(raw.error())};
            auto input = expand_source(*raw);
            if (!input) return {.ok = false, .error = std::move(input.error())};
            auto candidate = config::parse_kdl(*input);
            if (!candidate) return {.ok = false, .error = std::move(candidate.error())};
            if (auto ok = protect_host_override_path(candidate->log_protected_paths, host_override_path); !ok)
                return {.ok = false, .error = std::move(ok.error())};
            if constexpr (!std::is_same_v<ApplySelectors, std::nullptr_t>) apply_selectors(*candidate);
            auto log_opts = candidate->log.value_or(logging::Config{});
            auto log_ok = logs.validate_reload(log_opts, path, candidate->log_protected_paths);
            auto next_sec = fingerprint_secrets(*candidate);
            bool secrets_changed = next_sec && (*next_sec != outbound_secrets_id);
            if (!log_ok) {
                bool rr = error_implies_restart(log_ok.error());
                auto reasons = rr ? classify_reload_restart_reasons(running, *candidate,
                    tcp_admission_reloadable, has_routed_tun, secrets_changed, log_ok.error()) : std::vector<std::string>{};
                return {.ok = false, .restart_required = rr, .restart_reasons = std::move(reasons), .error = log_ok.error()};
            }
            auto nxt_ids_raw = config::reload_identities(*input);
            if (!nxt_ids_raw) return {.ok = false};
            auto nxt_ids = compact_reload_identities(std::move(*nxt_ids_raw));
            std::string cur_full, cur_tun_live;
            if (!running_full_id.empty()) {
                cur_full = compact_reload_identity(running_full_id);
                cur_tun_live = compact_reload_identity(running_tun_live_id);
            } else {
                auto cur_ids_raw = config::reload_identities(running_source);
                if (!cur_ids_raw) return {.ok = false};
                auto cur_ids = compact_reload_identities(std::move(*cur_ids_raw));
                cur_full = std::move(cur_ids.full);
                cur_tun_live = std::move(cur_ids.tun_live);
            }
            (void)has_providers;
            std::string_view hint;
            if (!system_endpoints_reload_compatible(running, *candidate)) {
                hint = "system endpoint change requires restart";
            } else {
                bool sys_sec_changed = false;
                if constexpr (!std::is_same_v<CheckSystemSecrets, std::nullptr_t>) {
                    auto ms = check_system_secrets(*candidate, *input);
                    if (!ms) return {.ok = false, .error = std::move(ms.error())};
                    sys_sec_changed = *ms;
                }
                if (sys_sec_changed) {
                    hint = "system endpoint credential change requires restart";
                } else if (tcp_admission_reloadable) {
                    if (!reloadable_tcp(*candidate)) hint = "listener change requires restart";
                    else {
                        auto proc_reasons = classify_reload_restart_reasons(running, *candidate, true, false, false);
                        if (!proc_reasons.empty()) hint = "configuration change requires restart";
                    }
                } else if (has_routed_tun) {
                    bool has_strict = std::ranges::any_of(running.inbounds, [](auto const& in) { return in.tun && in.tun->strict_route; });
                    bool had_rev = running.dns && running.dns->reverse_mapping;
                    bool want_rev = candidate->dns && candidate->dns->reverse_mapping;
                    bool had_dl = running.dns && running.dns->listen;
                    bool want_dl = candidate->dns && candidate->dns->listen;
                    bool dl_changed = (had_dl != want_dl) || (had_dl && (running.dns->listen->address != candidate->dns->listen->address ||
                        running.dns->listen->ipv6 != candidate->dns->listen->ipv6 || running.dns->listen->port != candidate->dns->listen->port));
                    if (secrets_changed) hint = "changing outbound credentials requires restart";
                    else if (nxt_ids.tun_live != cur_tun_live || running.inbounds.size() != candidate->inbounds.size())
                        hint = "configuration change requires restart";
                    else if (!running.dns && candidate->dns)
                        hint = "adding DNS configuration requires restart";
                    else if (running.defaults != candidate->defaults)
                        hint = "changing outbound dial defaults requires restart";
                    else if (has_strict && strict_tun_hijack_tuple(running) != strict_tun_hijack_tuple(*candidate))
                        hint = "changing TUN strict-route DNS hijack requires restart";
                    else if (had_rev != want_rev) hint = "changing DNS reverse-mapping requires restart";
                    else if ((running.dns ? running.dns->cache_capacity : std::nullopt) != (candidate->dns ? candidate->dns->cache_capacity : std::nullopt))
                        hint = "changing DNS cache-capacity requires restart";
                    else if ((running.dns ? running.dns->cache_max_bytes : std::nullopt) != (candidate->dns ? candidate->dns->cache_max_bytes : std::nullopt))
                        hint = "changing DNS cache-max-bytes requires restart";
                    else if (dl_changed) hint = "changing DNS listen endpoint requires restart";
                } else {
                    if (secrets_changed) hint = "changing outbound credentials requires restart";
                    else if (nxt_ids.full != cur_full) hint = "configuration change requires restart";
                }
            }
            if (!hint.empty()) {
                auto reasons = classify_reload_restart_reasons(running, *candidate,
                    tcp_admission_reloadable, has_routed_tun, secrets_changed, hint);
                return {.ok = false, .restart_required = true, .restart_reasons = std::move(reasons), .error = std::string(hint)};
            }
            return {.ok = true};
        } catch (...) {
            return {.ok = false};
        }
    }

    inline auto reload_logging_and_routes(logging::Runtime& logs, std::string_view path, bool config_is_dir,
                                          std::uint64_t previous, std::uint64_t const& generation,
                                          auto&& routes, auto&& prepare_source,
                                          std::string_view host_override_path = {},
                                          config::Config const* running_cfg = nullptr,
                                          bool tcp_admission_reloadable = false,
                                          bool has_routed_tun = false) -> ReloadOutcome {
        using logging::Domain;
        using logging::Level;
        std::optional<config::Config> parsed_candidate;
        auto reload = [&]() -> std::expected<void, std::string> {
            auto raw = cli::read_config_source(path, config_is_dir, host_override_path);
            if (!raw) return std::unexpected(std::move(raw.error()));
            auto input = prepare_source(*raw);
            if (!input) return std::unexpected(std::move(input.error()));
            auto config = config::parse_kdl(*input);
            if (!config) return std::unexpected(std::move(config.error()));
            if (auto ok = protect_host_override_path(config->log_protected_paths, host_override_path); !ok) return ok;
            if (running_cfg) parsed_candidate = *config;
            auto options = config->log.value_or(logging::Config{});
            auto validated = logs.validate_reload(options, path, config->log_protected_paths);
            if (!validated) return validated;
            auto opened = logs.reopen();
            if (!opened) {
                logs.emit(Level::error, Domain::core, 107, {.generation = generation},
                    "log reopen failed: {}", opened.error().message());
                return std::unexpected("cannot reopen log sink");
            }
            auto result = routes(*input, std::move(*config));
            if (result) logs.apply_levels(options);
            return result;
        };
        try {
            auto result = reload();
            if (!result) {
                logs.emit(Level::warn, Domain::route, 103, {.generation = generation},
                    "traffic rule reload failed: {}", logs.private_text(result.error()));
                bool rr = error_implies_restart(result.error());
                std::vector<std::string> reasons;
                if (rr) {
                    if (running_cfg && parsed_candidate)
                        reasons = classify_reload_restart_reasons(*running_cfg, *parsed_candidate,
                            tcp_admission_reloadable, has_routed_tun,
                            result.error().contains("outbound credentials"), result.error());
                    else reasons.emplace_back("config");
                }
                return {.ok = false, .restart_required = rr, .restart_reasons = std::move(reasons), .error = std::move(result.error())};
            }
            if (previous != generation)
                logs.emit(Level::info, Domain::route, 102, {.generation = generation}, "listeners reloaded generation={}", generation);
            else logs.emit(Level::info, Domain::route, 102, {.generation = generation}, "traffic rules reloaded");
            return {.ok = true};
        } catch (std::bad_alloc const&) {
            logs.emit(Level::error, Domain::route, 103, {.generation = generation}, "traffic rule reload failed: out of memory");
        } catch (std::system_error const& error) {
            logs.emit(Level::error, Domain::route, 103, {.generation = generation},
                "traffic rule reload failed: {}", error.code().message());
        } catch (std::out_of_range const& error) {
            logs.emit(Level::error, Domain::route, 103, {.generation = generation},
                "traffic rule reload failed: {}", logs.private_text(error.what()));
        }
        return {.ok = false};
    }

    inline auto report_exit(logging::Runtime& logs, bool failed, bool udp_failed, std::uint64_t generation,
                            std::vector<Listener> const& listeners,
                            auto& masque, auto& hy2, auto& tuic, auto& tun) -> int {
        using logging::Domain;
        if (!failed) {
            logs.emit(logging::Level::info, Domain::core, 105, {.generation = generation}, "proxy stopped");
            return 0;
        }
        if (auto error = masque.failure()) return log_failure(logs, Domain::quic, "MASQUE listener failed", *error);
        if (auto error = hy2.failure()) return log_failure(logs, Domain::quic, "Hysteria2 listener failed", *error);
        if (auto error = tuic.failure()) return log_failure(logs, Domain::quic, "TUIC listener failed", *error);
        if (auto error = tun.failure()) return log_failure(logs, Domain::tun, "TUN listener failed", *error);
        if (udp_failed) {
            logs.emit(logging::Level::error, Domain::proxy, 106, {}, "shadowsocks UDP listener failed");
        } else {
            for (auto const& listener : listeners) if (auto failure = listener.server->failure()) {
                logs.emit(logging::Level::error, Domain::proxy, 106, {}, "proxy: {} {}",
                    relay::describe(failure->kind), failure->system_error ? failure->system_error.message() : "");
                return 1;
            }
            logs.emit(logging::Level::error, Domain::proxy, 106, {}, "proxy worker failed");
        }
        return 1;
    }
}
