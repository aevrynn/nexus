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
import platform.socket_options;
import relay;
import rules;

namespace cli::run_detail {
    auto OutboundGroupHealth::demote(config::Config const& config, Job& job, std::size_t failed_leaf,
        std::string_view member, std::optional<std::uint64_t> network_generation, Clock::time_point now)
        -> std::optional<Selection> {
        if (job.group >= config.selectors.size()) return {};
        auto const& group = config.selectors[job.group];
        if (group.mode == config::OutboundGroupMode::select || group.members.size() != job.members.size()) return {};
        auto const cur_udp = group.selected_udp.empty() ? std::string_view(group.selected) : std::string_view(group.selected_udp);
        bool const balance = group.mode == config::OutboundGroupMode::load_balance;
        bool matched = false, hit_tcp = false, hit_udp = false, hit_override = !job.manual_override;
        std::vector<bool> mask;
        for (std::size_t k = 0; k < group.members.size(); ++k) {
            auto const& name = group.members[k];
            // A dial failure from the relay identifies a physical outbound, not
            // a member. An alias of that same leaf is not a viable alternative.
            if (member.empty() ? config::configured_outbound_index(config, name) != failed_leaf : name != member) continue;
            if (!matched) {
                sync_network(network_generation, now);
                matched = true;
                if (balance) {
                    if (job.last_healthy.empty()) mask.assign(group.members.size(), true);
                    else mask = job.last_healthy;
                }
            }
            auto& entry = job.members[k];
            if (balance && !job.last_healthy.empty() && entry.outbound != failed_leaf) job.last_healthy[k] = true;
            if (entry.outbound != failed_leaf || entry.network_generation != network_generation) entry = {};
            entry.outbound = failed_leaf;
            entry.measurement = 1;
            entry.status_code = 0;
            entry.sampled = now;
            entry.network_generation = network_generation;
            entry.consecutive_failures = static_cast<std::uint8_t>(std::clamp<unsigned>(entry.consecutive_failures + 1u, 3u, 255u));
            entry.breaker_until = now + std::chrono::milliseconds(std::max<std::uint64_t>(group.probe.interval_ms, 5000u));
            if (balance) mask[k] = false;
            else {
                hit_tcp = hit_tcp || group.selected == name;
                hit_udp = hit_udp || cur_udp == name;
                hit_override = hit_override || job.manual_override == name;
            }
            if (!member.empty()) break;
        }
        if (!matched) return {};
        if (cursor_ < jobs_.size() && &job == &jobs_[cursor_]) {
            std::erase_if(inflight_, [&](InFlight const& task) {
                auto const& name = group.members[task.member];
                if (member.empty() ? task.outbound != failed_leaf && config::configured_outbound_index(config, name) != failed_leaf
                                   : name != member) return false;
                task.probe->stop.request_stop();
                return true;
            });
        }
        ++version_;
        job.last_activity = now;
        job.idle_paused = false;
        job.next = std::min(job.next, now + std::chrono::milliseconds(std::min<std::uint32_t>(group.probe.interval_ms, 5000u)));
        if (balance) {
            if (std::ranges::none_of(mask, std::identity{})) std::fill(mask.begin(), mask.end(), true);
            if (mask == job.last_healthy) return {};
            auto demoted = diff_demoted(job.last_healthy, mask);
            job.last_healthy = std::move(mask);
            return Selection{job.group, group.selected, true, std::move(demoted)};
        }
        if (!hit_override || (!hit_tcp && !hit_udp)) return {};
        auto pick_alt = [&](bool udp_only) -> std::optional<std::string_view> {
            if (auto best = best_up_member(config, job.group, network_generation, now, udp_only)) return best;
            for (std::size_t k = 0; k < group.members.size(); ++k) {
                auto const& name = group.members[k];
                auto leaf = config::configured_outbound_index(config, name);
                auto const& sample = job.members[k];
                if (!leaf || *leaf == 1 || *leaf == failed_leaf || (udp_only && !config::outbound_supports_udp(config, name))) continue;
                if (sample.outbound == leaf && sample.network_generation == network_generation &&
                    (now < sample.breaker_until || sample.measurement == 1)) continue;
                return std::string_view(name);
            }
            return {};
        };
        auto next_tcp = hit_tcp ? pick_alt(false).value_or(group.selected) : std::string_view(group.selected);
        auto next_udp = hit_udp ? pick_alt(true).value_or(config::outbound_supports_udp(config, cur_udp) ? cur_udp : next_tcp) : cur_udp;
        if (next_tcp == group.selected && next_udp == cur_udp) return {};
        return Selection{job.group, next_tcp, false, {}, next_udp};
    }

    auto OutboundGroupHealth::reconciled(config::Config const& next_config, config::Config const& previous) const
        -> std::expected<OutboundGroupHealth, std::string> {
        auto next = create(next_config);
        if (!next) return next;
        next->network_generation_ = network_generation_;
        next->network_observed_ = network_observed_;
        next->version_ = version_ + 1;
        for (auto& dst : next->jobs_) {
            auto found = previous.selector_index.find(dst.group_name);
            auto const* old = found != previous.selector_index.end() ? find_job(found->second) : nullptr;
            if (!old && previous.selector_index.size() != previous.selectors.size()) old = find_job_by_name(dst.group_name);
            if (!old || old->group_name != dst.group_name || old->group >= previous.selectors.size()) continue;
            auto const& before = previous.selectors[old->group];
            auto const& after = next_config.selectors[dst.group];
            if (before.mode != after.mode || before.members.size() != old->members.size()) continue;
            if (old->manual_override && std::ranges::contains(after.members, *old->manual_override))
                dst.manual_override = old->manual_override;
            if (before.probe != after.probe) continue;
            dst.last_activity = old->last_activity;
            dst.idle_paused = old->idle_paused;
            bool const published = !old->last_healthy.empty();
            if (published) dst.last_healthy.assign(after.members.size(), true);

            // The original order is common. Build a temporary index only for
            // reordered membership, borrowing names until the staged reload ends.
            containers::FlatHashMap<std::string_view, std::size_t> by_name;
            for (std::size_t i = 0; i < after.members.size(); ++i) {
                auto const& name = after.members[i];
                auto k = i;
                if (k >= before.members.size() || before.members[k] != name) {
                    if (by_name.empty()) {
                        by_name.reserve(before.members.size());
                        for (std::size_t j = 0; j < before.members.size(); ++j)
                            by_name.try_emplace(std::string_view(before.members[j]), j);
                    }
                    auto it = by_name.find(std::string_view(name));
                    if (it == by_name.end()) continue;
                    k = it->second;
                }
                auto const& sample = old->members[k];
                if (!sample.measurement || !sample.outbound || sample.network_generation != network_generation_ ||
                    sample.outbound != config::configured_outbound_index(previous, name) ||
                    sample.outbound != config::configured_outbound_index(next_config, name)) continue;
                // Reusing a tag and slot does not guarantee the same server.
                if (*sample.outbound >= 2) {
                    std::optional<std::size_t> detour, bootstrap;
                    if (!masque_reload_detail::same_hop(previous, next_config, *sample.outbound, detour, bootstrap) ||
                        ((detour || bootstrap) && !masque_reload_detail::same_chain(previous, next_config, detour, bootstrap))) continue;
                } else if (previous.direct_tcp_options != next_config.direct_tcp_options ||
                           previous.direct_network != next_config.direct_network ||
                           previous.direct_connect_timeout_ms != next_config.direct_connect_timeout_ms) continue;
                dst.members[i] = sample;
                if (published) dst.last_healthy[i] = old->last_healthy[k];
            }
        }
        return next;
    }

    auto OutboundGroupHealth::filter_distribution(config::Config const& config,
        std::shared_ptr<rules::OutboundDistribution const> distribution) const
        -> std::shared_ptr<rules::OutboundDistribution const> {
        if (!distribution) return {};
        std::shared_ptr<rules::OutboundDistribution> copy;
        for (auto const& job : jobs_) {
            auto const i = job.group;
            if (job.last_healthy.empty() || i >= config.selectors.size() || i >= distribution->groups.size()) continue;
            auto const& group = config.selectors[i];
            auto const& members = distribution->groups[i];
            if (group.mode != config::OutboundGroupMode::load_balance ||
                members.size() != job.last_healthy.size() || members.size() != group.members.size()) continue;

            // The UDP table is a subsequence of the full table. Project the
            // mask by member position so aliases sharing one leaf stay distinct.
            if (std::ranges::all_of(job.last_healthy, std::identity{})) continue;
            if (!copy) copy = std::make_shared<rules::OutboundDistribution>(*distribution);
            auto& tcp = copy->groups[i];
            auto* udp = i < copy->udp_groups.size() ? &copy->udp_groups[i] : nullptr;
            std::size_t tcp_count = 0, udp_count = 0, udp_read = 0;
            for (std::size_t k = 0; k < members.size(); ++k) {
                bool const has_udp = udp && udp_read < udp->size() && (*udp)[udp_read] == members[k];
                if (has_udp) ++udp_read;
                if (!job.last_healthy[k] && job.members[k].outbound ==
                    config::configured_outbound_index(config, group.members[k])) continue;
                tcp[tcp_count++] = members[k];
                if (has_udp) (*udp)[udp_count++] = members[k];
            }
            // An empty UDP list would route through TCP-only members. Retain the
            // original UDP candidates when every UDP-capable member is down.
            if (tcp_count) tcp.resize(tcp_count);
            if (udp_count) udp->resize(udp_count);
        }
        return copy ? std::move(copy) : distribution;
    }
}

export namespace cli::run_detail {
    inline auto publish_group_routes(auto const& listeners, relay::RouteSnapshots& snapshots,
        config::Config const& config, route_config::RouteFiles const& files, bool replace_dns_policy = false,
        std::optional<functional::function_ref<std::expected<void, std::string>()>> before_publish = {},
        OutboundGroupHealth const* health = nullptr,
        std::shared_ptr<rules::RuntimeRouteMode const> runtime_mode = {},
        std::uint64_t config_generation = 0, std::span<DnsProtection const> pinned_dns_transports = {},
        relay::SharedOutboundsHandle fallback_outbounds = {}) -> std::expected<void, std::string> {
        auto routes = route_config::project_routes(config, files.ordered);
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
                config.inbounds[index].name, cli::route_program(config,routes), routes.distribution);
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
        config::Config& running, route_config::RouteFiles const& files, OutboundGroupHealth const& health,
        OutboundGroupHealth::Selection const& picked, RuntimeRouteModeController* route_mode = nullptr,
        relay::SharedOutboundsHandle fallback_outbounds = {}) -> std::expected<void, std::string> {
        if (picked.balance_changed) {
            auto rm = route_mode ? std::shared_ptr<rules::RuntimeRouteMode const>(route_mode->shared) : std::shared_ptr<rules::RuntimeRouteMode const>{};
            auto ok = publish_group_routes(listeners, snapshots, running, files, false, {}, &health, std::move(rm), 0, {}, std::move(fallback_outbounds));
            if (ok) (void)interrupt_balance_demoted(listeners, running, picked.group, picked.demoted_members);
            return ok;
        }
        if (picked.group >= running.selectors.size()) return std::unexpected("unknown selector group");
        auto member = config::selector_member_index(running.selectors[picked.group], picked.member);
        if (!member) return std::unexpected("unknown selector member");
        config::SelectorUpdate update{picked.group, member, picked.udp_member.empty() ? picked.member : picked.udp_member};
        auto next = config::reselect_outbounds(running, std::span(&update, 1));
        if (!next) return std::unexpected(std::move(next.error()));
        std::optional<RuntimeRouteModeController::PreparedSync> staged_mode;
        if (route_mode) staged_mode.emplace(route_mode->prepare(*next, false));
        auto rm = route_mode ? std::shared_ptr<rules::RuntimeRouteMode const>(route_mode->shared) : std::shared_ptr<rules::RuntimeRouteMode const>{};
        auto ok = publish_group_routes(listeners, snapshots, *next, files, false, {}, &health, std::move(rm), 0, {}, std::move(fallback_outbounds));
        if (ok) {
            if (route_mode && staged_mode) route_mode->commit(std::move(*staged_mode));
            auto prev = std::exchange(running, std::move(*next));
            (void)interrupt_group_sessions(listeners, prev, running, picked.group);
        }
        return ok;
    }
}
