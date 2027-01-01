// Persisted selector choices, probe target parsing, group tag mapping & session interruption.
export module cli.proxy_selector_state;
import std;
import cli.control;
import config;
import http.connect;
import logging;
import logging.cli;
import platform.ip_address;
import platform.network_selection;
import platform.network_state;
import platform.socket_options;
import relay;
import socks5;
import state.core;

export namespace cli::run_detail {
    auto parse_probe_target(std::string_view url, config::OutboundProbeMode mode)
        -> std::expected<relay::OutboundProbeTarget, std::string>;
    auto restore_selector_choices(config::Config& base, std::span<SelectorChoice const> choices,
        logging::Runtime const* logs = nullptr, std::vector<SelectorChoice>* stale_out = nullptr,
        config::Config const* automatic_source = nullptr) -> void;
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

    // The DNS listener shares its executor across many physical outbounds.
    // Retire only affected detours when the direct path did not change.
    auto changed_strict_dns_detours(config::Config const&, platform::network::Snapshot const&,
        platform::network::Snapshot const&) -> std::vector<std::size_t>;

    template<class Notify, class Dns>
    struct NetworkNotifier {
        Notify notify;
        Dns& dns;
        auto operator()(std::shared_ptr<platform::network::Snapshot const> const& previous,
                        std::shared_ptr<platform::network::Snapshot const> const& current) const -> void {
            notify(previous, current);
            dns.reset_network();
        }
        auto retire_idle_detours(std::span<std::size_t const> affected) const -> void {
            if (!affected.empty()) dns.retire_idle_detours(affected);
        }
    };

    // Keep the live handles by reference. A reload can replace any of the listener generations.
    inline auto make_network_notifier(auto& listeners, auto const& retired_tcp, auto const& endpoint,
                                      auto& tun, auto& dns, auto& system_endpoints, auto& services) {
        using Snapshot = std::shared_ptr<platform::network::Snapshot const>;
        return NetworkNotifier{[&](Snapshot const& previous, Snapshot const& current) {
            auto notify = [&](auto& active) {
                for (auto& listener : active)
                    if (listener.server) listener.server->request_network_change(previous, current);
            };
            notify(listeners);
            for (auto const& generation : retired_tcp) if (generation) notify(generation->listeners);
            if (endpoint) endpoint->request_network_change(previous, current);
            tun.request_network_change(previous, current);
            system_endpoints.request_network_change(previous, current);
            services.network_changed();
        }, dns};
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
        auto previous = scope.routing_mark ? tracker.previous_generation(*snap) : nullptr;
        auto delta = tracker.observe_change(snap, scope);
        if (!delta) {
            if (previous && active_config)
                notify.retire_idle_detours(changed_strict_dns_detours(*active_config, *previous, *snap));
            return;
        }
        if (group_health) group_health->invalidate_network();
        prober.invalidate_network();
        notify(delta->first, delta->second);
        if (reverse_cache) (void)reverse_cache->clear();
        control_operations.record(std::remove_cvref_t<decltype(control_operations)>::EventKind::network_changed);
    }
}

module :private;

namespace cli::run_detail {
    namespace {
        struct DnsHop {
            std::string_view host;
            platform::SocketBinding const* binding = nullptr;
            std::optional<std::size_t> detour;
        };

        auto dns_hop(config::Config const& cfg, std::size_t index) noexcept -> DnsHop {
            DnsHop hop{};
            auto read = [&](auto const& node) {
                if constexpr (requires { node.tcp_options; node.detour_index; }) {
                    if constexpr (requires { node.host; }) hop.host = node.host;
                    hop.detour = node.detour_index;
                    if constexpr (requires { node.effective_tcp_options(); })
                        hop.binding = &node.effective_tcp_options().binding;
                    else hop.binding = &node.tcp_options.binding;
                }
            };
            auto offset = index - 2;
            if (cfg.visit_outbound_lists([&](auto const& list, std::string_view) {
                if (offset >= list.size()) { offset -= list.size(); return true; }
                auto const& node = list[offset].config;
                if constexpr (requires { node.connection; }) read(node.connection);
                else read(node);
                return false;
            })) {
                for (auto const& endpoint : cfg.endpoints) if (endpoint.is_routable()) {
                    if (offset) { --offset; continue; }
                    std::visit(read, endpoint.config);
                    break;
                }
            }
            return hop;
        }

        // Select the carrier's address family, independent of the DNS peer.
        // Direct detours inherit the direct socket options at the last hop.
        auto bypass_family(config::Config const& cfg, std::size_t index, std::uint32_t mark, std::size_t hops) noexcept
            -> std::optional<bool> {
            for (; hops && index >= 2; --hops) {
                auto hop = dns_hop(cfg, index);
                if (!hop.binding) break;
                if (hop.detour && *hop.detour) { index = *hop.detour; continue; }
                if (hop.detour && cfg.direct_network) break;
                auto const& b = hop.detour ? cfg.direct_tcp_options.binding : *hop.binding;
                if (b.routing_mark != mark || b.interface_index || !b.interface_name().empty() ||
                    !b.network_namespace.empty() || !b.protect_path.empty() || b.network || b.network_strategy ||
                    b.network_type || b.auto_detect_interface) break;
                auto ip = platform::parse_ip_address(hop.host);
                if (!ip || (ip->size == 4 ? bool(b.inet4_bind_address) : bool(b.inet6_bind_address))) break;
                return ip->size == 16;
            }
            return std::nullopt;
        }

        auto bypass_changed(platform::network::Snapshot const& previous,
            platform::network::Snapshot const& current, bool ipv6) -> bool {
            using namespace platform::network;
            auto const* old = main_default_route(previous, ipv6);
            auto const* next = main_default_route(current, ipv6);
            if (!old || !next) return old != next;
            if (old->index != next->index) return true;
            EgressResetScope scope{.interface_index = next->index};
            return compute_egress_fingerprint(previous, scope, next->family) !=
                   compute_egress_fingerprint(current, scope, next->family);
        }
    }

    auto changed_strict_dns_detours(config::Config const& cfg, platform::network::Snapshot const& previous,
        platform::network::Snapshot const& current) -> std::vector<std::size_t> {
        if (!cfg.dns || !cfg.dns->listen) return {};
        auto const mark = cfg.direct_tcp_options.binding.routing_mark.value_or(0);
        if (!mark) return {};
        // Only strict TUN installs a bypass table mirroring MAIN. A user's
        // arbitrary routing mark can select a completely independent table.
        auto in = std::ranges::find_if(cfg.inbounds, [mark](auto const& item) {
            return item.tun && item.tun->auto_route && item.tun->strict_route && item.tun->socket_mark == mark;
        });
        if (in == cfg.inbounds.end()) return {};

        auto const hops = cfg.tunnel_count();
        std::array<std::optional<bool>, 2> changed{};
        std::vector<std::size_t> affected;
        for (auto const& server : cfg.dns->servers) {
            auto const& upstream = server.upstream;
            if (server.kind != config::DnsServerKind::standard || !upstream || upstream->tcp ||
                upstream->tls || !upstream->detour_index || *upstream->detour_index < 2) continue;
            auto index = *upstream->detour_index;
            auto ipv6 = bypass_family(cfg, index, mark, hops);
            if (!ipv6 || !(*ipv6 ? in->tun->inet6_address : in->tun->inet4_address)) continue;
            auto& moved = changed[*ipv6];
            if (!moved) moved = bypass_changed(previous, current, *ipv6);
            if (*moved && !std::ranges::contains(affected, index)) affected.push_back(index);
        }
        return affected;
    }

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

    auto restore_selector_choices(config::Config& base, std::span<SelectorChoice const> choices,
        logging::Runtime const* logs, std::vector<SelectorChoice>* stale_out,
        config::Config const* automatic_source) -> void {
        std::vector<config::SelectorUpdate> updates;
        updates.reserve(choices.size());
        if (automatic_source) {
            for (std::size_t index = 0; index < base.selectors.size(); ++index) {
                auto const& group = base.selectors[index];
                if (group.mode == config::OutboundGroupMode::select) continue;
                auto prior = config::selector_index(*automatic_source, group.name);
                if (!prior) continue;
                auto const& active = automatic_source->selectors[*prior];
                auto member = config::selector_member_index(group, active.selected);
                std::string_view udp = group.selected_udp;
                if (!active.selected_udp.empty() && std::ranges::contains(group.members, active.selected_udp))
                    udp = active.selected_udp;
                if ((member && group.selected != active.selected) || udp != group.selected_udp)
                    updates.push_back({index, member, udp});
            }
        }
        auto const automatic_count = updates.size();
        for (auto const& choice : choices) {
            if (auto index = config::selector_index(base, choice.group)) {
                auto const& group = base.selectors[*index];
                if (group.mode == config::OutboundGroupMode::select) {
                    if (auto member = config::selector_member_index(group, choice.member)) {
                        updates.push_back({*index, member});
                        continue;
                    }
                }
            }
            if (stale_out) stale_out->push_back(choice);
            if (logs) logs->emit(logging::Level::warn, logging::Domain::core, 103, {},
                "pruning stale persisted selector choice for group '{}' member '{}'",
                logs->private_text(choice.group), logs->private_text(choice.member));
        }
        if (updates.empty()) return;
        if (auto next = config::reselect_outbounds(base, updates)) { base = std::move(*next); return; }

        // Restore automatic choices first. Each manual retry starts at the
        // last valid configuration, so a rejected change never leaks through.
        if (updates.size() == automatic_count) return;
        std::optional<config::Config> safe;
        auto pending = std::span<config::SelectorUpdate const>(updates);
        if (automatic_count) {
            if (auto next = config::reselect_outbounds(base, pending.first(automatic_count)))
                safe.emplace(std::move(*next));
        }
        for (auto const& update : pending.subspan(automatic_count)) {
            if (auto next = config::reselect_outbounds(safe ? *safe : base, std::span(&update, 1))) {
                safe.emplace(std::move(*next));
            } else {
                auto const& group = base.selectors[update.group];
                auto const& member = group.members[*update.member];
                if (stale_out) stale_out->push_back({group.name, member});
                if (logs) logs->emit(logging::Level::warn, logging::Domain::core, 103, {},
                    "pruning incompatible persisted selector choice for group '{}' member '{}'",
                    logs->private_text(group.name), logs->private_text(member));
            }
        }
        if (safe) base = std::move(*safe);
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
        restore_selector_choices(config, state.choices(), logs, &stale);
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
        for (auto const& s : config.selectors) map->selector_names.push_back(s.name);
        map->default_group = config::selector_index(config, config.default_outbound_name);
        if (config.ordered_tcp) {
            map->ordered_rule_groups.reserve(config.ordered_tcp->rules.size());
            for (auto const& r : config.ordered_tcp->rules)
                map->ordered_rule_groups.push_back(r.outbound_name ? config::selector_index(config, *r.outbound_name) : std::nullopt);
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
