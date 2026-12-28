// Persisted selector choices, probe target parsing, group tag mapping & session interruption.
export module cli.proxy_selector_state;
import std;
import cli.control;
import config;
import http.connect;
import logging;
import logging.cli;
import platform.network_state;
import relay;
import socks5;
import state.core;

export namespace cli::run_detail {
    auto parse_probe_target(std::string_view url, config::OutboundProbeMode mode)
        -> std::expected<relay::OutboundProbeTarget, std::string>;
    auto apply_selector_choices_safely(config::Config const& base, std::span<SelectorChoice const> choices,
        logging::Runtime const* logs = nullptr, std::vector<SelectorChoice>* stale_out = nullptr,
        config::Config const* automatic_source = nullptr) -> config::Config;
    auto initialize_selector_state(SelectorState& state, config::Config& config,
        logging::Runtime const* logs = nullptr) -> std::expected<void, std::string>;
    auto build_group_tag_map(config::Config const& config) -> std::shared_ptr<relay::GroupTagMap const>;
    auto durable_fakeip_view(config::Config const& config) -> std::uint64_t;

    inline auto interrupt_group_sessions(auto const& listeners, config::Config const& prev,
        config::Config const& next, std::optional<std::size_t> only_group = {}) -> std::size_t {
        std::size_t closed = 0;
        for (std::size_t i = 0; i < next.selectors.size() && i < prev.selectors.size(); ++i) {
            if (only_group && *only_group != i) continue;
            auto const& ng = next.selectors[i];
            if (!ng.interrupt_exist_connections || prev.selectors[i].selected_leaf == ng.selected_leaf) continue;
            auto old_ob = config::configured_outbound_index(prev, prev.selectors[i].selected_leaf);
            for (auto const& listener : listeners)
                closed += listener.server->close_group_sessions(ng.name, old_ob);
        }
        return closed;
    }

    inline auto interrupt_balance_demoted(auto const& listeners, config::Config const& cfg,
        std::size_t group_idx, std::span<std::size_t const> demoted_members) -> std::size_t {
        if (group_idx >= cfg.selectors.size()) return 0;
        auto const& group = cfg.selectors[group_idx];
        if (!group.interrupt_exist_connections) return 0;
        std::size_t closed = 0;
        for (auto member_idx : demoted_members) {
            if (member_idx >= group.members.size()) continue;
            auto ob = config::configured_outbound_index(cfg, group.members[member_idx]);
            for (auto const& listener : listeners)
                closed += listener.server->close_group_sessions(group.name, ob);
        }
        return closed;
    }

    // Keep the live handles by reference. A reload can replace any of the listener generations.
    inline auto make_network_notifier(auto& listeners, auto const& retired_tcp, auto const& endpoint, auto& tun, auto& dns) {
        using Snapshot = std::shared_ptr<platform::network::Snapshot const>;
        return [&](Snapshot const& previous, Snapshot const& current) {
            auto notify = [&](auto& active) {
                for (auto& listener : active)
                    if (listener.server) listener.server->request_network_change(previous, current);
            };
            notify(listeners);
            for (auto const& generation : retired_tcp) if (generation) notify(generation->listeners);
            if (endpoint) endpoint->request_network_change(previous, current);
            tun.request_network_change(previous, current);
            dns.reset_network();
        };
    }

    inline auto handle_network_generation_change(auto const& notify, auto& reverse_cache,
        auto& group_health, auto& prober, auto& control_operations, auto const& network,
        ::platform::network::EgressResetTracker& tracker, std::optional<config::Config> const& active_config) -> void {
        auto snap = network ? network->get() : nullptr;
        if (!snap) return;
        ::platform::network::EgressResetScope scope{};
        if (active_config) {
            auto const& b = active_config->direct_tcp_options.binding;
            scope.bind_interface = b.interface_name();
            scope.auto_detect_interface = b.auto_detect_interface;
            scope.routing_mark = b.routing_mark.value_or(0);
            scope.interface_index = b.interface_index;
            scope.network_namespace = b.network_namespace;
        }
        auto delta = tracker.observe_change(snap, scope);
        if (!delta) return;
        if (group_health) group_health->invalidate_network();
        prober.invalidate_network();
        notify(delta->first, delta->second);
        if (reverse_cache) (void)reverse_cache->clear();
        control_operations.record(std::remove_cvref_t<decltype(control_operations)>::EventKind::network_changed);
    }
}

module :private;

namespace cli::run_detail {
    auto parse_probe_target(std::string_view url, config::OutboundProbeMode mode)
        -> std::expected<relay::OutboundProbeTarget, std::string> {
        bool use_tls = url.starts_with("https://");
        if (url.size() > 2048 || (!use_tls && !url.starts_with("http://")) ||
            std::ranges::any_of(url, [](unsigned char c) { return c <= 0x20 || c >= 0x7f || c == '#' || c == '\\'; }))
            return std::unexpected("invalid outbound probe URL");
        url.remove_prefix(use_tls ? 8 : 7);
        auto sep = url.find_first_of("/?");
        auto authority = url.substr(0, sep);
        if (authority.empty() || authority.contains('@')) return std::unexpected("invalid outbound probe authority");
        auto dial = std::string(authority);
        if (!authority.contains(':') || authority.ends_with(']')) dial += use_tls ? ":443" : ":80";
        auto parsed = http::parse_destination_authority(dial);
        if (parsed.status != http::ConnectStatus::accepted) return std::unexpected("invalid outbound probe address");

        socks5::Request request;
        request.status = socks5::Status::accepted;
        request.port = parsed.port;
        std::string host_name;
        if (parsed.kind == http::HostKind::domain) {
            request.address_type = 3;
            request.address_length = static_cast<std::uint8_t>(parsed.host.size());
            std::ranges::copy(parsed.host, request.address.begin());
            host_name = std::string(parsed.host);
        } else {
            request.address_type = parsed.kind == http::HostKind::ipv4 ? 1 : 4;
            request.address_length = parsed.kind == http::HostKind::ipv4 ? 4 : 16;
            std::ranges::copy(parsed.address, request.address.begin());
            auto end = authority.starts_with('[') ? authority.find(']') : authority.rfind(':');
            host_name = authority.starts_with('[') && end != authority.npos ?
                std::string(authority.substr(1, end - 1)) :
                std::string(end != authority.npos ? authority.substr(0, end) : authority);
        }
        auto path = sep == url.npos ? std::string_view("/") : url.substr(sep);
        std::string wire;
        if (mode != config::OutboundProbeMode::h2_ping) {
            wire.reserve(url.size() + 54);
            wire = "HEAD ";
            if (!path.starts_with('/')) wire += '/';
            wire.append(path).append(" HTTP/1.1\r\nHost: ").append(authority);
            wire += mode == config::OutboundProbeMode::http_reuse ?
                "\r\nConnection: keep-alive\r\n\r\n" : "\r\nConnection: close\r\n\r\n";
        }
        return relay::OutboundProbeTarget{request, std::move(wire), use_tls, std::move(host_name), mode, {}, {}};
    }

    auto apply_selector_choices_safely(config::Config const& base, std::span<SelectorChoice const> choices,
        logging::Runtime const* logs, std::vector<SelectorChoice>* stale_out,
        config::Config const* automatic_source) -> config::Config {
        auto requested = base;
        if (automatic_source) {
            for (auto& group : requested.selectors) {
                if (group.mode == config::OutboundGroupMode::select) continue;
                auto active = std::ranges::find(automatic_source->selectors, group.name, [](auto const& x) noexcept -> auto const& { return x.name; });
                if (active != automatic_source->selectors.end()) {
                    if (std::ranges::contains(group.members, active->selected)) group.selected = active->selected;
                    if (!active->selected_udp.empty() && std::ranges::contains(group.members, active->selected_udp))
                        group.selected_udp = active->selected_udp;
                }
            }
        }
        std::vector<SelectorChoice> applied_manual;
        for (auto const& choice : choices) {
            auto group = std::ranges::find(requested.selectors, choice.group, [](auto const& x) noexcept -> auto const& { return x.name; });
            if (group == requested.selectors.end() || group->mode != config::OutboundGroupMode::select ||
                std::ranges::find(group->members, choice.member) == group->members.end()) {
                if (stale_out) stale_out->push_back(choice);
                if (logs) logs->emit(logging::Level::warn, logging::Domain::core, 103, {},
                    "pruning stale persisted selector choice for group '{}' member '{}'",
                    logs->private_text(choice.group), logs->private_text(choice.member));
                continue;
            }
            group->selected = choice.member;
            applied_manual.push_back(choice);
        }
        if (auto next = config::reselect_outbounds(base, requested)) return std::move(*next);
        auto safe = base;
        if (automatic_source) {
            auto auto_only = base;
            for (auto& group : auto_only.selectors) {
                if (group.mode == config::OutboundGroupMode::select) continue;
                auto active = std::ranges::find(automatic_source->selectors, group.name, [](auto const& x) noexcept -> auto const& { return x.name; });
                if (active != automatic_source->selectors.end()) {
                    if (std::ranges::contains(group.members, active->selected)) group.selected = active->selected;
                    if (!active->selected_udp.empty() && std::ranges::contains(group.members, active->selected_udp))
                        group.selected_udp = active->selected_udp;
                }
            }
            if (auto next = config::reselect_outbounds(base, auto_only)) safe = std::move(*next);
        }
        for (auto const& choice : applied_manual) {
            auto trial = safe;
            auto group = std::ranges::find(trial.selectors, choice.group, [](auto const& x) noexcept -> auto const& { return x.name; });
            if (group == trial.selectors.end()) continue;
            group->selected = choice.member;
            if (auto next = config::reselect_outbounds(safe, trial)) {
                safe = std::move(*next);
            } else {
                if (stale_out) stale_out->push_back(choice);
                if (logs) logs->emit(logging::Level::warn, logging::Domain::core, 103, {},
                    "pruning incompatible persisted selector choice for group '{}' member '{}'",
                    logs->private_text(choice.group), logs->private_text(choice.member));
            }
        }
        return safe;
    }

    auto initialize_selector_state(SelectorState& state, config::Config& config,
        logging::Runtime const* logs) -> std::expected<void, std::string> {
        if (config.selector_state_directory.empty()) {
            if (config.state && !config.state->directory.empty())
                return state.open_route_mode_only(config.state->directory);
            return {};
        }
        auto opened = state.open(config.selector_state_directory);
        if (!opened || state.choices().empty()) return opened;
        std::vector<SelectorChoice> stale;
        config = apply_selector_choices_safely(config, state.choices(), logs, &stale);
        if (!stale.empty()) {
            if (auto pruned = state.prune(stale); !pruned && logs)
                logs->emit(logging::Level::warn, logging::Domain::core, 103, {},
                    "cannot persist pruned selector state: {}", logs->private_text(pruned.error()));
        }
        return {};
    }

    auto build_group_tag_map(config::Config const& config) -> std::shared_ptr<relay::GroupTagMap const> {
        if (config.selectors.empty()) return {};
        auto map = std::make_shared<relay::GroupTagMap>();
        map->selector_names.reserve(config.selectors.size());
        auto find_sel = [&](std::string_view name) -> std::optional<std::size_t> {
            auto it = std::ranges::find(config.selectors, name, [](auto const& x) noexcept -> auto const& { return x.name; });
            return it == config.selectors.end() ? std::nullopt :
                std::optional<std::size_t>(static_cast<std::size_t>(it - config.selectors.begin()));
        };
        for (auto const& s : config.selectors) map->selector_names.push_back(s.name);
        map->default_group = find_sel(config.default_outbound_name);
        if (config.ordered_tcp) {
            map->ordered_rule_groups.reserve(config.ordered_tcp->rules.size());
            for (auto const& r : config.ordered_tcp->rules)
                map->ordered_rule_groups.push_back(r.outbound_name ? find_sel(*r.outbound_name) : std::nullopt);
        }
        std::size_t total = 2 + config.tunnel_count();
        map->unique_outbound_group.resize(total);
        std::vector<std::uint8_t> counts(total, 0);
        for (std::size_t i = 0; i < config.selectors.size(); ++i) {
            auto const& sel = config.selectors[i];
            if (sel.mode == config::OutboundGroupMode::load_balance) {
                for (auto const& m : sel.members)
                    if (auto ob = config::configured_outbound_index(config, m); ob && *ob < total) {
                        if (counts[*ob] < 2) ++counts[*ob];
                        if (counts[*ob] == 1) map->unique_outbound_group[*ob] = i;
                        else map->unique_outbound_group[*ob].reset();
                    }
            } else if (auto ob = config::configured_outbound_index(config, sel.selected_leaf); ob && *ob < total) {
                if (counts[*ob] < 2) ++counts[*ob];
                if (counts[*ob] == 1) map->unique_outbound_group[*ob] = i;
                else map->unique_outbound_group[*ob].reset();
            }
        }
        return map;
    }

    auto durable_fakeip_view(config::Config const& config) -> std::uint64_t {
        auto const& routing = *config.dns;
        auto material = routing.message_cache_policy + routing.cache_rule_fingerprints;
        for (auto const& group : config.selectors) {
            material.push_back('\0'); material += group.selected;
            material.push_back('\0'); material += group.selected_leaf;
        }
        auto digest = ::state::fingerprint(std::as_bytes(std::span(material)));
        std::uint64_t view = 0;
        for (auto byte : std::span(digest).first<8>()) view = (view << 8) | std::to_integer<unsigned>(byte);
        return view;
    }
}
