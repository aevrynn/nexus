// Process-local operation state, hot-reload restart classification & bounded control event history.
export module cli.proxy_control_operations;
import std;
import cli.outbounds;
import config;
import crypto;
import platform.socket_options;
import rulefile;

export namespace cli::run_detail {
    inline auto control_number(std::string_view text) noexcept -> std::optional<std::uint64_t> {
        std::uint64_t value;
        auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
        if (error != std::errc{} || end != text.data() + text.size()) return {};
        return value;
    }

    struct ReloadOutcome {
        bool ok = false;
        bool restart_required = false;
        std::vector<std::string> restart_reasons;
        std::string error;
        bool rejected = false;
    };

    struct ReloadStatus {
        std::uint64_t last_operation_id = 0;
        std::string last_state;
        bool restart_required = false;
        std::vector<std::string> restart_reasons;
    };

    inline auto join_restart_reasons(std::span<std::string const> reasons) -> std::string {
        std::string out;
        for (std::size_t i = 0; i < reasons.size(); ++i) {
            if (i) out.push_back(',');
            out += reasons[i];
        }
        return out;
    }

    inline auto error_implies_restart(std::string_view err) noexcept -> bool {
        return err.contains("requires restart") || err.contains("require restart") ||
            err == "configured inbound has an independent packet routing context" ||
            err == "no traffic rule files configured";
    }

    using cli::system_endpoints_reload_compatible;

    inline auto snell_same_psk(std::string const& a_path, std::string const& b_path) -> bool {
        if (std::filesystem::path(a_path).lexically_normal() == std::filesystem::path(b_path).lexically_normal())
            return true;
        auto cleanse_str = [](std::string& s) noexcept {
            crypto::cleanse(std::span(reinterpret_cast<std::uint8_t*>(s.data()), s.size()));
        };
        auto ra = ::rulefile::read_password_file(a_path);
        if (!ra) return false;
        struct Guard { std::string& s; decltype(cleanse_str) fn; ~Guard() { fn(s); } } ga{*ra, cleanse_str};
        auto rb = ::rulefile::read_password_file(b_path);
        if (!rb) return false;
        Guard gb{*rb, cleanse_str};
        return crypto::constant_time_equal(
            std::span(reinterpret_cast<std::uint8_t const*>(ra->data()), ra->size()),
            std::span(reinterpret_cast<std::uint8_t const*>(rb->data()), rb->size()));
    }

    inline auto snell_replay_params(config::SnellInbound const& s) noexcept -> std::pair<std::uint32_t, std::size_t> {
        return {s.replay_window_seconds, s.replay_cache_capacity.value_or(262144u)};
    }

    inline auto snell_candidate_has_internal_conflict(config::Config const& candidate) -> bool {
        for (std::size_t i = 0; i < candidate.inbounds.size(); ++i) {
            if (!candidate.inbounds[i].snell) continue;
            auto a = snell_replay_params(*candidate.inbounds[i].snell);
            for (std::size_t j = i + 1; j < candidate.inbounds.size(); ++j) {
                if (!candidate.inbounds[j].snell) continue;
                auto b = snell_replay_params(*candidate.inbounds[j].snell);
                if (a != b && snell_same_psk(candidate.inbounds[i].snell->psk_file, candidate.inbounds[j].snell->psk_file))
                    return true;
            }
        }
        return false;
    }

    inline auto snell_replay_change_requires_restart(config::Config const& running, config::Config const& candidate) -> bool {
        if (snell_candidate_has_internal_conflict(candidate)) return false;
        for (auto const& r : running.inbounds) {
            if (!r.snell) continue;
            auto rk = snell_replay_params(*r.snell);
            for (auto const& c : candidate.inbounds) {
                if (!c.snell) continue;
                auto ck = snell_replay_params(*c.snell);
                if (ck != rk && snell_same_psk(r.snell->psk_file, c.snell->psk_file))
                    return true;
            }
        }
        return false;
    }

    inline auto classify_reload_restart_reasons(
        config::Config const& running,
        config::Config const& candidate,
        bool tcp_admission_reloadable,
        bool has_routed_tun,
        bool secrets_changed,
        std::string_view error_hint = {}) -> std::vector<std::string> {
        std::vector<std::string> reasons;
        auto add = [&](std::string_view reason) {
            if (!std::ranges::contains(reasons, reason)) reasons.emplace_back(reason);
        };
        if (error_hint.contains("log sinks")) add("log");
        if (error_hint.contains("TUN strict-route DNS hijack")) add("tun-strict-route-dns-hijack");
        if (error_hint.contains("TUN kernel route address sets")) add("tun-route-sets");
        if (error_hint.contains("DNS reverse-mapping")) add("dns-reverse-mapping");
        if (error_hint.contains("DNS cache-") || error_hint.contains("DNS optimistic-cache-seconds")) add("dns-root");
        if (error_hint.contains("DNS listen endpoint")) add("dns-listen");
        if (error_hint.contains("response-phase DNS rules")) add("dns-response-rules");
        if (error_hint.contains("outbound bootstrap resolver")) add("outbound-bootstrap");
        if (error_hint.contains("outbound credentials") || error_hint.contains("system endpoint credential")) add("outbound-credentials");
        if (error_hint.contains("system endpoint change")) add("masque-endpoints");
        if (error_hint.contains("listener change requires restart") || error_hint.contains("changing Snell replay")) add("listeners");

        auto same_state = [](std::optional<config::StateOptions> const& a, std::optional<config::StateOptions> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->directory == b->directory && a->cache_directory == b->cache_directory &&
                a->dns_cache_max_bytes == b->dns_cache_max_bytes &&
                a->ruleset_cache_max_bytes == b->ruleset_cache_max_bytes &&
                a->fakeip_per_mapping == b->fakeip_per_mapping;
        };
        auto same_ntp = [](std::optional<config::NtpConfig> const& a, std::optional<config::NtpConfig> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->host == b->host && a->port == b->port &&
                a->interval_ms == b->interval_ms && a->timeout_ms == b->timeout_ms;
        };
        auto same_tun = [](std::optional<config::TunInbound> const& a, std::optional<config::TunInbound> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->interface_name == b->interface_name && a->inet4_address == b->inet4_address &&
                a->inet6_address == b->inet6_address && a->mtu == b->mtu &&
                a->auto_route == b->auto_route && a->strict_route == b->strict_route &&
                a->auto_redirect == b->auto_redirect && a->host_dns_resolved == b->host_dns_resolved &&
                a->dns_listener_address == b->dns_listener_address && a->tcp_flows == b->tcp_flows &&
                a->tcp_buffer == b->tcp_buffer && a->udp_idle_ms == b->udp_idle_ms &&
                a->socket_mark == b->socket_mark && a->udp_mapping == b->udp_mapping &&
                a->udp_filtering == b->udp_filtering && a->dns_hijack_tcp == b->dns_hijack_tcp &&
                a->multi_queue == b->multi_queue && a->extra.bridge_mode == b->extra.bridge_mode &&
                a->extra.device_fd_skip_ioctl == b->extra.device_fd_skip_ioctl;
        };
        auto same_dns_listen = [](std::optional<config::DnsListen> const& a, std::optional<config::DnsListen> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->address == b->address && a->ipv6 == b->ipv6 && a->port == b->port;
        };
        auto same_fakeip = [](std::optional<config::DnsFakeIp> const& a, std::optional<config::DnsFakeIp> const& b) noexcept {
            if (a.has_value() != b.has_value()) return false;
            if (!a) return true;
            return a->first == b->first && a->last == b->last && a->ttl_seconds == b->ttl_seconds &&
                a->state_directory == b->state_directory && a->upstream == b->upstream &&
                a->per_mapping == b->per_mapping && a->ipv6 == b->ipv6;
        };
        auto same_inbound_core = [&](config::InboundConfig const& a, config::InboundConfig const& b) noexcept {
            return a.name == b.name && a.type == b.type && a.port == b.port && a.listen_ipv6 == b.listen_ipv6 &&
                a.listen_host == b.listen_host && a.listen_address == b.listen_address &&
                a.unix_path == b.unix_path && a.transparent_udp == b.transparent_udp &&
                a.listen == b.listen && same_tun(a.tun, b.tun);
        };

        if (running.workers != candidate.workers) add("workers");
        if (running.control_socket != candidate.control_socket || running.control_read_uid != candidate.control_read_uid ||
            running.control_http != candidate.control_http || running.selector_state_directory != candidate.selector_state_directory)
            add("control");
        if (!same_state(running.state, candidate.state)) add("state");
        if (!same_ntp(running.ntp, candidate.ntp)) add("ntp");
        if (running.services != candidate.services ||
            !std::ranges::is_permutation(running.certificate_providers, candidate.certificate_providers)) add("services");
        if (!system_endpoints_reload_compatible(running, candidate)) add("masque-endpoints");
        if (running.direct_network != candidate.direct_network) add("direct-network");
        if (running.shutdown_grace_ms != candidate.shutdown_grace_ms ||
            running.sessions_per_listener != candidate.sessions_per_listener ||
            running.tcp_splice_pipes != candidate.tcp_splice_pipes)
            add("process-options");

        bool had_tun = std::ranges::any_of(running.inbounds, [](auto const& in) { return in.tun.has_value(); });
        bool want_tun = std::ranges::any_of(candidate.inbounds, [](auto const& in) { return in.tun.has_value(); });
        bool tun_changed = (had_tun != want_tun);
        if (!tun_changed && had_tun) {
            std::vector<config::InboundConfig const*> rtuns, ctuns;
            for (auto const& in : running.inbounds) if (in.tun) rtuns.push_back(&in);
            for (auto const& in : candidate.inbounds) if (in.tun) ctuns.push_back(&in);
            if (rtuns.size() != ctuns.size()) tun_changed = true;
            else for (std::size_t i = 0; i < rtuns.size(); ++i)
                if (rtuns[i]->name != ctuns[i]->name || !same_tun(rtuns[i]->tun, ctuns[i]->tun)) { tun_changed = true; break; }
        }
        if (tun_changed) add("tun");

        bool listeners_changed = running.inbounds.size() != candidate.inbounds.size();
        if (!listeners_changed) {
            for (std::size_t i = 0; i < running.inbounds.size(); ++i)
                if (!same_inbound_core(running.inbounds[i], candidate.inbounds[i])) { listeners_changed = true; break; }
        }
        if (!tcp_admission_reloadable && listeners_changed) add("listeners");
        if (snell_replay_change_requires_restart(running, candidate)) add("listeners");

        if (!tcp_admission_reloadable) {
            bool had_dns = running.dns.has_value(), want_dns = candidate.dns.has_value();
            if (had_dns != want_dns) {
                add("dns-root");
            } else if (had_dns) {
                if (!same_dns_listen(running.dns->listen, candidate.dns->listen)) add("dns-listen");
                if (!same_fakeip(running.dns->fakeip, candidate.dns->fakeip)) add("dns-fakeip");
                if (running.dns->reverse_mapping != candidate.dns->reverse_mapping) add("dns-reverse-mapping");
                if (running.dns->optimistic_cache_seconds != candidate.dns->optimistic_cache_seconds ||
                    running.dns->cache_capacity != candidate.dns->cache_capacity ||
                    running.dns->cache_max_bytes != candidate.dns->cache_max_bytes)
                    add("dns-root");
                if (!has_routed_tun && (running.dns->servers != candidate.dns->servers ||
                    running.dns->final != candidate.dns->final || running.dns->strategy != candidate.dns->strategy ||
                    running.dns->disable_cache != candidate.dns->disable_cache ||
                    running.dns->edns != candidate.dns->edns))
                    add("dns-root");
            }
            if (secrets_changed) add("outbound-credentials");
        }

        bool outbounds_changed = running.tunnel_count() != candidate.tunnel_count() ||
            running.default_outbound_name != candidate.default_outbound_name ||
            running.direct_outbound_name != candidate.direct_outbound_name ||
            running.block_outbound_name != candidate.block_outbound_name ||
            running.selectors.size() != candidate.selectors.size();
        if (!outbounds_changed) {
            for (std::size_t i = 0; i < running.selectors.size(); ++i) {
                auto const& a = running.selectors[i];
                auto const& b = candidate.selectors[i];
                if (a.name != b.name || a.mode != b.mode || a.members != b.members) { outbounds_changed = true; break; }
            }
        }
        if (!tcp_admission_reloadable && outbounds_changed && !error_hint.empty()) add("outbounds");

        if (!tcp_admission_reloadable && !has_routed_tun && !error_hint.empty()) {
            bool routing_changed = running.ordered_tcp.has_value() != candidate.ordered_tcp.has_value() ||
                running.route_sets.size() != candidate.route_sets.size();
            if (!routing_changed && running.ordered_tcp) {
                routing_changed = running.ordered_tcp->udp != candidate.ordered_tcp->udp ||
                    running.ordered_tcp->skip_unknown != candidate.ordered_tcp->skip_unknown ||
                    running.ordered_tcp->sniff_timeout_ms != candidate.ordered_tcp->sniff_timeout_ms ||
                    running.ordered_tcp->sniff_max_packets != candidate.ordered_tcp->sniff_max_packets ||
                    running.ordered_tcp->sniff_max_bytes != candidate.ordered_tcp->sniff_max_bytes ||
                    running.ordered_tcp->sniff_max_flows != candidate.ordered_tcp->sniff_max_flows ||
                    running.ordered_tcp->sniff_skip_ports != candidate.ordered_tcp->sniff_skip_ports ||
                    running.ordered_tcp->rules.size() != candidate.ordered_tcp->rules.size();
            }
            if (routing_changed) add("routing");
        }

        if (reasons.empty() && error_implies_restart(error_hint)) add("config");
        return reasons;
    }

    class ControlOperations {
    public:
        enum class EventKind {
            reload_queued, reload_succeeded, reload_failed, selector_changed,
            close_queued, cache_cleared, network_changed, probe_triggered, mode_changed, endpoint_action
        };

    private:
        enum class State { pending, succeeded, failed };
        struct Event {
            EventKind kind{};
            std::uint64_t generation = 0;
            std::uint64_t operation = 0;
        };
        struct Reload {
            std::uint64_t id = 0;
            std::uint64_t generation = 0;
            State state = State::pending;
            bool restart_required = false;
            std::vector<std::string> restart_reasons;
            bool rejected = false;
        };

        std::array<Reload, 64> reloads_{};
        // Separate bounded history so a burst of probes cannot evict an active reload.
        static constexpr std::uint64_t probe_base = 1ull << 40;
        struct Probe { std::uint64_t id{}; std::shared_ptr<bool> complete; };
        std::array<Probe, 64> probes_{};
        std::uint64_t probe_sequence_ = probe_base;
        std::array<Event, 128> events_{};
        std::uint64_t event_sequence_ = 0;
        std::uint64_t last_ = 0;
        std::uint64_t generation_ = 1;
        Reload* pending_ = nullptr;
        std::string required_source_;
        std::string fallback_instance_;
        std::string last_reload_state_;
        bool last_restart_required_ = false;
        std::vector<std::string> last_restart_reasons_;

        static auto generate_instance_id() -> std::string {
            std::array<std::uint8_t, 16> raw{};
            if (!crypto::random_bytes(raw)) {
                static std::atomic<std::uint64_t> seq{0};
                auto now = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
                auto n = seq.fetch_add(1, std::memory_order_relaxed) + 1;
                std::uint64_t a = now ^ (n * 0x9e3779b97f4a7c15ull);
                std::uint64_t b = (now << 17) ^ (n * 0xbf58476d1ce4e5b9ull);
                return std::format("{:016x}{:016x}", a, b);
            }
            std::uint64_t a = 0, b = 0;
            std::memcpy(&a, raw.data(), 8);
            std::memcpy(&b, raw.data() + 8, 8);
            return std::format("{:016x}{:016x}", a, b);
        }

        auto event_name(EventKind kind) const noexcept -> std::string_view {
            switch (kind) {
            case EventKind::reload_queued: return "reload-queued";
            case EventKind::reload_succeeded: return "reload-succeeded";
            case EventKind::reload_failed: return "reload-failed";
            case EventKind::selector_changed: return "selector-changed";
            case EventKind::close_queued: return "connection-close-queued";
            case EventKind::cache_cleared: return "cache-cleared";
            case EventKind::network_changed: return "network-changed";
            case EventKind::probe_triggered: return "probe-triggered";
            case EventKind::endpoint_action: return "endpoint-action";
            case EventKind::mode_changed: return "mode-changed";
            }
            std::unreachable();
        }

    public:
        ControlOperations() : fallback_instance_(generate_instance_id()) {}
        [[nodiscard]] auto resolve_instance(std::string_view local_instance) const noexcept -> std::string_view {
            return local_instance.empty() ? std::string_view(fallback_instance_) : local_instance;
        }
        [[nodiscard]] auto generation() const noexcept -> std::uint64_t { return generation_; }
        [[nodiscard]] auto pending() const noexcept -> bool { return pending_ != nullptr; }
        [[nodiscard]] auto required_source() const noexcept -> std::string_view {
            return pending_ ? std::string_view(required_source_) : std::string_view{};
        }
        auto published() noexcept -> void { ++generation_; }

        [[nodiscard]] auto reload_status() const -> ReloadStatus {
            return {last_, last_reload_state_, last_restart_required_, last_restart_reasons_};
        }

        auto record(EventKind kind, std::uint64_t operation = 0) noexcept -> void {
            events_[++event_sequence_ % events_.size()] = {kind, generation_, operation};
        }

        auto events(std::span<std::string_view const> args, std::string_view instance) const
            -> std::expected<std::string, std::string> {
            auto cursor = args.size() >= 2 ? control_number(args[1]) : std::optional<std::uint64_t>{0};
            if (!cursor) return std::unexpected("invalid-event-cursor");
            if (*cursor > event_sequence_ || (args.size() == 3 && args[2] != instance))
                return std::unexpected("stale-event-cursor");
            auto first = event_sequence_ > events_.size() ? event_sequence_ - events_.size() + 1 : 1;
            auto start = std::max(*cursor + 1, first);
            auto end = std::min(event_sequence_ + 1, start + 32);
            auto result = std::format("instance={} next={} latest={} gap={}\n",
                instance, end - 1, event_sequence_, start != *cursor + 1 ? 1 : 0);
            for (auto id = start; id < end; ++id) {
                auto const& event = events_[id % events_.size()];
                result += std::format("id={} event={} control-generation={}", id, event_name(event.kind), event.generation);
                if (event.operation) result += std::format(" operation={}", event.operation);
                result += '\n';
            }
            return result;
        }

        auto queue_reload(bool preflight_restart_required = false,
            std::span<std::string const> preflight_reasons = {},
            bool include_restart_fields = false, std::string_view required = {}, std::string_view instance = {})
            -> std::expected<std::string, std::string> {
            if (pending_) return std::unexpected("reload-busy");
            if (!required.empty() && (required.size() != 64 || required.find_first_not_of("0123456789abcdef") != required.npos))
                return std::unexpected("invalid-source-id");
            required_source_ = required;
            auto id = last_ + 1;
            auto& operation = reloads_[id % reloads_.size()];
            operation = {id, generation_, State::pending, preflight_restart_required,
                std::vector<std::string>(preflight_reasons.begin(), preflight_reasons.end())};
            pending_ = &operation;
            last_ = id;
            last_reload_state_ = "pending";
            if (preflight_restart_required) {
                last_restart_required_ = true;
                last_restart_reasons_ = operation.restart_reasons;
            }
            record(EventKind::reload_queued, id);
            if (!required.empty()) return std::format("id={} state=pending instance={}\n", id, resolve_instance(instance));
            if (!include_restart_fields) return std::format("id={} state=pending\n", id);
            if (!preflight_restart_required) return std::format("id={} state=pending restart-required=0\n", id);
            return std::format("id={} state=pending restart-required=1 restart-reasons={}\n",
                id, join_restart_reasons(operation.restart_reasons));
        }

        auto finish_reload(ReloadOutcome const& outcome) -> void {
            if (outcome.ok) {
                published();
                last_restart_required_ = false;
                last_restart_reasons_.clear();
                last_reload_state_ = "succeeded";
            } else {
                last_reload_state_ = "failed";
                if (outcome.restart_required) {
                    last_restart_required_ = true;
                    last_restart_reasons_ = outcome.restart_reasons;
                }
            }
            record(outcome.ok ? EventKind::reload_succeeded : EventKind::reload_failed, pending_ ? pending_->id : 0);
            if (!pending_) return;
            pending_->state = outcome.ok ? State::succeeded : State::failed;
            pending_->generation = generation_;
            pending_->rejected = !outcome.ok && !required_source_.empty() && outcome.rejected;
            pending_->restart_required = !outcome.ok && outcome.restart_required;
            pending_->restart_reasons = pending_->restart_required ? outcome.restart_reasons : std::vector<std::string>{};
            pending_ = nullptr;
        }

        auto finish_reload(bool success) noexcept -> void {
            try {
                finish_reload(ReloadOutcome{.ok = success});
            } catch (...) {
                if (success) published();
                record(success ? EventKind::reload_succeeded : EventKind::reload_failed, pending_ ? pending_->id : 0);
                if (pending_) {
                    pending_->state = success ? State::succeeded : State::failed;
                    pending_->generation = generation_;
                    pending_ = nullptr;
                }
            }
        }

        auto track_probe(std::shared_ptr<bool> round) -> std::uint64_t {
            for (auto const& p : probes_) if (p.complete == round) return p.id;
            auto id = ++probe_sequence_;
            probes_[id % probes_.size()] = {id, std::move(round)};
            record(EventKind::probe_triggered, id);
            return id;
        }

        auto operation(std::string_view argument, std::string_view expected_instance = {},
                       std::string_view local_instance = {}) const -> std::expected<std::string, std::string> {
            if (!expected_instance.empty() && expected_instance != resolve_instance(local_instance))
                return std::unexpected("stale-instance");
            auto id = control_number(argument);
            if (!id || !*id) return std::unexpected("invalid-id");
            if (*id > probe_base) {
                auto const& probe = probes_[*id % probes_.size()];
                if (probe.id != *id) return std::unexpected("unknown-operation");
                // Only the history retains the marker if its job was discarded on reload.
                auto state = *probe.complete ? "succeeded" : probe.complete.use_count() == 1 ? "failed" : "pending";
                return std::format("id={} action=probe state={} control-generation={}\n", *id, state, generation_);
            }
            auto const& record = reloads_[*id % reloads_.size()];
            if (record.id != *id) return std::unexpected("unknown-operation");
            auto state = record.state == State::pending ? "pending" :
                record.state == State::succeeded ? "succeeded" : "failed";
            auto response = std::format("id={} action=reload state={} control-generation={}\n",
                record.id, state, record.generation);
            if (record.state == State::failed) response += "reason=reload-failed\n";
            if (record.rejected) response += "rejected=1\n";
            if (record.restart_required) {
                response += "restart-required=1\n";
                if (!record.restart_reasons.empty())
                    response += std::format("restart-reasons={}\n", join_restart_reasons(record.restart_reasons));
            }
            return response;
        }
    };
}
