// Private CLI runtime outbound group health probe, failover & route publication helpers.
export module cli.proxy_group_health;
import std;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_mode;
export import cli.proxy_selector_state;
export import :health;
import cli.route_files;
import config;
import functional;
import relay;
import rules;

export namespace cli::run_detail {
    inline auto publish_group_routes(auto const& listeners, relay::RouteSnapshots& snapshots,
        config::Config const& config, RouteFiles const& files, bool replace_dns_policy = false,
        std::optional<functional::function_ref<std::expected<void, std::string>()>> before_publish = {},
        OutboundGroupHealth const* health = nullptr,
        std::shared_ptr<rules::RuntimeRouteMode const> runtime_mode = {},
        std::uint64_t config_generation = 0, std::span<DnsProtection const> pinned_dns_transports = {},
        relay::SharedOutboundsHandle fallback_outbounds = {}) -> std::expected<void, std::string> {
        auto routes = project_routes(config, files);
        if (health) routes.distribution = health->filter_distribution(config, std::move(routes.distribution));
        auto next = std::make_shared<std::vector<relay::RouteSnapshot>>();
        next->reserve(listeners.size());
        auto active = snapshots.load(std::memory_order_acquire);
        auto generation = active && !active->empty() ? active->front().generation + 1 : 1;
        auto dns = config.dns && active && !active->empty() ? active->front().dns : nullptr;
        auto dns_runtime = active && !active->empty() ? active->front().dns_runtime : nullptr;
        bool dns_disabled = active && !active->empty() && active->front().dns_disabled;
        auto previous = active && !active->empty() ? active->front().dns_transports : nullptr;
        auto active_ob = !listeners.empty() ? listeners.front().server->shared_outbounds_handle() : std::move(fallback_outbounds);
        auto eff_cfg_gen = config_generation ? config_generation : cli::outbounds_config_generation(active_ob);
        auto transports = prepare_dns_transport_snapshot(config, generation, previous, replace_dns_policy, active_ob, eff_cfg_gen, pinned_dns_transports);
        if (!transports) return std::unexpected(std::move(transports.error()));
        if (config.dns && (!dns || replace_dns_policy || *transports != previous)) {
            auto view = config.dns->fakeip ? durable_fakeip_view(config) : generation;
            dns = std::make_shared<relay::DnsRuleSnapshot>(config.dns->rules, view);
        }
        auto group_tags = build_group_tag_map(config);
        for (std::size_t index = 0; index < listeners.size(); ++index) {
            auto candidate = listeners[index].server->compile_route_snapshot({}, routes.default_outbound,
                config.inbounds[index].name, routes.program(config), routes.distribution);
            if (!candidate) return std::unexpected(std::move(candidate.error()));
            if (runtime_mode) candidate->matcher.set_runtime_mode(runtime_mode);
            candidate->dns = dns; candidate->dns_transports = *transports; candidate->dns_runtime = dns_runtime;
            candidate->dns_disabled = dns_disabled; candidate->group_tags = group_tags; candidate->generation = generation;
            next->push_back(std::move(*candidate));
        }
        if (next->empty() && (dns || *transports)) { relay::RouteSnapshot c{}; c.dns = dns; c.dns_transports = *transports; c.dns_runtime = dns_runtime; c.dns_disabled = dns_disabled; c.group_tags = group_tags; c.generation = generation; next->push_back(std::move(c)); }
        if (before_publish) { if (auto ready = (*before_publish)(); !ready) return ready; }
        snapshots.store(std::move(next), std::memory_order_release); return {};
    }

    inline auto apply_group_health_selection(auto const& listeners, relay::RouteSnapshots& snapshots,
        config::Config& running, RouteFiles const& files, OutboundGroupHealth const& health,
        OutboundGroupHealth::Selection const& picked, RuntimeRouteModeController* route_mode = nullptr,
        relay::SharedOutboundsHandle fallback_outbounds = {}) -> std::expected<void, std::string> {
        if (picked.balance_changed) {
            auto rm = route_mode ? std::shared_ptr<rules::RuntimeRouteMode const>(route_mode->shared) : std::shared_ptr<rules::RuntimeRouteMode const>{};
            auto ok = publish_group_routes(listeners, snapshots, running, files, false, {}, &health, std::move(rm), 0, {}, std::move(fallback_outbounds));
            if (ok) (void)interrupt_balance_demoted(listeners, running, picked.group, picked.demoted_members);
            return ok;
        }
        auto prev = running, requested = running;
        requested.selectors[picked.group].selected = picked.member;
        requested.selectors[picked.group].selected_udp = picked.udp_member.empty() ? picked.member : picked.udp_member;
        auto next = config::reselect_outbounds(running, requested);
        if (!next) return std::unexpected(std::move(next.error()));
        std::optional<RuntimeRouteModeController::PreparedSync> staged_mode;
        if (route_mode) staged_mode.emplace(route_mode->prepare(*next, false));
        auto rm = route_mode ? std::shared_ptr<rules::RuntimeRouteMode const>(route_mode->shared) : std::shared_ptr<rules::RuntimeRouteMode const>{};
        auto ok = publish_group_routes(listeners, snapshots, *next, files, false, {}, &health, std::move(rm), 0, {}, std::move(fallback_outbounds));
        if (ok) { if (route_mode && staged_mode) route_mode->commit(std::move(*staged_mode)); running = std::move(*next); (void)interrupt_group_sessions(listeners, prev, running, picked.group); }
        return ok;
    }
}
