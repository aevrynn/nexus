// Logging, readiness reporting, and config reload diagnostic helpers for CLI host.
export module cli.proxy_log;
import std;
import cli.commands;
import cli.proxy_control_operations;
import cli.proxy_listener;
import cli.route_files;
import config;
import dns.policy;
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
        auto compact = [](std::string& id) {
            if (id.size() > 4096) id = compact_reload_identity(id);
        };
        compact(ids.full);
        compact(ids.dns_policy);
        compact(ids.tun_live);
        return ids;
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
            std::cout << (listener.masque ? "MASQUE" : listener.hy2 ? "Hysteria2" : listener.tuic ? "TUIC" : listener.inbound == relay::Inbound::plugin ? "Plugin" : listener.inbound == relay::Inbound::fixed_tcp ? "Fixed TCP" : listener.inbound == relay::Inbound::naive ? "NaiveProxy" : listener.inbound == relay::Inbound::http ? "HTTP" : listener.inbound == relay::Inbound::mixed ? "Mixed" : listener.inbound == relay::Inbound::vless ? "VLESS/TLS" : listener.inbound == relay::Inbound::shadowsocks ? "SS-2022" : listener.inbound == relay::Inbound::trojan ? "Trojan/TLS" : listener.inbound == relay::Inbound::anytls ? "AnyTLS" : listener.inbound == relay::Inbound::snell ? "Snell" : listener.inbound == relay::Inbound::shadowtls ? "ShadowTLS" : listener.inbound == relay::Inbound::redirect ? "Redirect TCP" : listener.inbound == relay::Inbound::tproxy ? "TPROXY TCP" : "SOCKS5")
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
        constexpr cli::Usage run_usage{
            "usage: {} run [--traffic-stats] [--host-override <file>] (--config|-c <config.kdl> | --config-dir|-C <dir>)\n",
            cli::runtime_binary};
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
            if (has_host_override) std::cerr << "--host-override requires --config or --config-dir\n";
            else std::cerr << run_usage;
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

    inline auto active_outbound_groups(config::Config const& cfg, bool specialized_listener) noexcept
        -> std::expected<bool, std::string_view> {
        bool active = std::ranges::any_of(cfg.selectors, [](auto const& group) {
            return group.mode == config::OutboundGroupMode::fallback ||
                group.mode == config::OutboundGroupMode::url_test || !group.probe.url.empty();
        });
        if (active && specialized_listener)
            return std::unexpected("automatic outbound groups require ordinary Server, routed TUN, Hysteria2 or TUIC listeners");
        return active;
    }

    // Existing physical outbounds and Reality fallbacks retain their resolver
    // slots across a snapshot swap, even if DNS declarations were reordered.
    inline auto outbound_bootstraps_match(config::Config const& running, config::Config const& requested) noexcept -> bool {
        auto bootstrap = [](auto const& node) {
            if constexpr (requires { node.connection; }) return node.connection.bootstrap_index;
            else return node.bootstrap_index;
        };
        auto same = [&](auto list, std::string_view) {
            auto const& before = running.*list;
            auto const& after = requested.*list;
            if (before.size() != after.size()) return false;
            for (std::size_t i = 0; i < before.size(); ++i)
                if (bootstrap(before[i].config) != bootstrap(after[i].config)) return false;
            return true;
        };
        if (!config::Config::visit_outbound_members(same)) return false;
        if (running.endpoints.size() != requested.endpoints.size()) return false;
        for (std::size_t i = 0; i < running.endpoints.size(); ++i)
            if (running.endpoints[i].kind != requested.endpoints[i].kind ||
                running.endpoints[i].bootstrap_index() != requested.endpoints[i].bootstrap_index()) return false;
        if (running.inbounds.size() != requested.inbounds.size()) return false;
        for (std::size_t i = 0; i < running.inbounds.size(); ++i) {
            auto const& a = running.inbounds[i].vless;
            auto const& b = requested.inbounds[i].vless;
            if (bool(a && a->reality) != bool(b && b->reality)) return false;
            if (a && a->reality && a->reality->fallback_resolver_index != b->reality->fallback_resolver_index)
                return false;
        }
        return true;
    }

    inline auto dns_response_restart_reason([[maybe_unused]] config::Config const& running,
        [[maybe_unused]] config::Config const& requested) noexcept -> std::string_view {
#ifdef NEXUS_DNS_RESPONSE
        if (requested.dns && policy::dns_has_response_program(requested.dns->rules) &&
            (!running.dns || !policy::dns_has_response_program(running.dns->rules)))
            return "adding response-phase DNS rules requires restart";
#endif
        return {};
    }

    inline auto live_reload_error(config::Config const& running, config::Config const& requested) noexcept
        -> std::string_view {
        if (running.inbounds.size() != requested.inbounds.size()) return "configuration change requires restart";
        if (uses_native_udp(requested)) {
            auto groups = active_outbound_groups(requested, true);
            if (!groups) return groups.error();
            return "listener change requires restart";
        }
        if (!running.dns && requested.dns) return "adding DNS configuration requires restart";
        if (running.defaults != requested.defaults) return "changing outbound dial defaults requires restart";
        if (std::ranges::any_of(running.inbounds, [](auto const& in) { return in.tun && in.tun->strict_route; }) &&
            strict_tun_hijack_tuple(running) != strict_tun_hijack_tuple(requested))
            return "changing TUN strict-route DNS hijack requires restart";
        auto const& a = running.dns;
        auto const& b = requested.dns;
        if ((a && a->reverse_mapping) != (b && b->reverse_mapping))
            return "changing DNS reverse-mapping requires restart";
        if ((a ? a->cache_capacity : std::nullopt) != (b ? b->cache_capacity : std::nullopt))
            return "changing DNS cache-capacity requires restart";
        if ((a ? a->cache_max_bytes : std::nullopt) != (b ? b->cache_max_bytes : std::nullopt))
            return "changing DNS cache-max-bytes requires restart";
        // SharedDnsGeneration fixes the stale window when it allocates the shared cache.
        if (a && b && a->optimistic_cache_seconds != b->optimistic_cache_seconds)
            return "changing DNS optimistic-cache-seconds requires restart";
        if (!outbound_bootstraps_match(running, requested))
            return "changing outbound bootstrap resolver requires restart";
        return {};
    }

    template<class ApplySelectors = std::nullptr_t, class CheckSystemSecrets = std::nullptr_t>
    inline auto preflight_reload_outcome(
        logging::Runtime const& logs,
        std::string_view path,
        bool config_is_dir,
        std::string_view host_override_path,
        config::Config const& running,
        bool tcp_admission_reloadable,
        bool has_routed_tun,
        std::string_view outbound_secrets_id,
        auto&& fingerprint_secrets,
        std::string_view running_full_id,
        std::string_view running_tun_live_id,
        ApplySelectors apply_selectors = nullptr,
        CheckSystemSecrets check_system_secrets = nullptr) -> ReloadOutcome {
        try {
            auto input = cli::read_config_source(path, config_is_dir, host_override_path);
            if (!input) return {.ok = false, .error = std::move(input.error())};
            // TCP preflight can rebuild listeners, so it needs no serialized
            // views. Other reloads compare against the active generation.
            config::ReloadIdentities raw_ids;
            auto candidate = config::parse_kdl(*input, tcp_admission_reloadable ? nullptr : &raw_ids);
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
            if (!next_sec) return {.ok = false, .error = std::move(next_sec.error())};
            bool same_identity = true;
            if (!tcp_admission_reloadable) {
                auto current = has_routed_tun ? running_tun_live_id : running_full_id;
                auto const& next = has_routed_tun ? raw_ids.tun_live : raw_ids.full;
                same_identity = next.size() == current.size() ? next == current : compact_reload_identity_equals(next, current);
                raw_ids = {};
            }
            std::string_view hint;
            if (!system_endpoints_reload_compatible(running, *candidate)) {
                hint = "system endpoint change requires restart";
            } else {
                bool sys_sec_changed = false;
                if constexpr (!std::is_same_v<CheckSystemSecrets, std::nullptr_t>) {
                    auto ms = check_system_secrets(*candidate);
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
                        else if (auto groups = active_outbound_groups(*candidate, uses_native_udp(*candidate)); !groups)
                            return {.ok = false, .error = std::string(groups.error())};
                    }
                } else if (has_routed_tun) {
                    if (secrets_changed) hint = "changing outbound credentials requires restart";
                    else if (!same_identity) hint = "configuration change requires restart";
                    else {
                        hint = live_reload_error(running, *candidate);
                        if (hint.empty()) hint = dns_response_restart_reason(running, *candidate);
                    }
                } else {
                    if (secrets_changed) hint = "changing outbound credentials requires restart";
                    else if (!same_identity) hint = "configuration change requires restart";
                }
            }
            if (!hint.empty()) {
                if (!error_implies_restart(hint)) return {.ok = false, .error = std::string(hint)};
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
                                          auto&& routes,
                                          std::string_view host_override_path = {},
                                          config::Config const* running_cfg = nullptr,
                                          bool tcp_admission_reloadable = false,
                                          bool has_routed_tun = false,
                                          std::string_view required_source = {}) -> ReloadOutcome {
        using logging::Domain;
        using logging::Level;
        std::string source;
        auto reload = [&]() -> std::expected<void, std::string> {
            auto input = cli::read_config_source(path, config_is_dir, host_override_path);
            if (!input) return std::unexpected(std::move(input.error()));
            if (!required_source.empty() && cli::content_id(*input) != required_source)
                return std::unexpected("configuration changed before reload");
            source = std::move(*input);
            config::ReloadIdentities ids;
            auto config = config::parse_kdl(source, &ids);
            if (!config) return std::unexpected(std::move(config.error()));
            if (auto ok = protect_host_override_path(config->log_protected_paths, host_override_path); !ok) return ok;
            auto options = config->log.value_or(logging::Config{});
            auto validated = logs.validate_reload(options, path, config->log_protected_paths);
            if (!validated) return validated;
            auto opened = logs.reopen();
            if (!opened) {
                logs.emit(Level::error, Domain::core, 107, {.generation = generation},
                    "log reopen failed: {}", opened.error().message());
                return std::unexpected("cannot reopen log sink");
            }
            auto result = routes(source, std::move(*config), compact_reload_identities(std::move(ids)));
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
                    // Only a rejected reload needs the complete, unmodified candidate again.
                    // Never re-read the file, another generation might have replaced it.
                    if (running_cfg && !source.empty()) {
                        if (auto rejected = config::parse_kdl(source))
                            reasons = classify_reload_restart_reasons(*running_cfg, *rejected,
                                tcp_admission_reloadable, has_routed_tun,
                                result.error().contains("outbound credentials"), result.error());
                    }
                    if (reasons.empty()) reasons.emplace_back("config");
                }
                return {.ok = false, .restart_required = rr, .restart_reasons = std::move(reasons),
                    .error = std::move(result.error()), .rejected = true};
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
