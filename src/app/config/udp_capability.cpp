module config;
import std;
import config.kdl_common;

namespace config {
    auto find_selector(Config const&, std::string_view) noexcept -> OutboundSelector const*;

    namespace {
        // Packet forwarding and packet detours have distinct transport requirements.
        enum class UdpSupport { both, neither, route_only, detour_only, shadowsocks_disabled, hysteria2_disabled };

        auto udp_support(Config const& config, std::size_t index) noexcept -> UdpSupport {
            using enum UdpSupport;
            if (index < 2) return index == 0 ? both : neither;
            index -= 2;
            auto support = both;
            auto scan = [&](auto const& entries, std::string_view) {
                if (index >= entries.size()) {
                    index -= entries.size();
                    return true;
                }
                auto const& value = entries[index].config;
                using T = std::remove_cvref_t<decltype(value)>;
                if constexpr (std::same_as<T, ShadowsocksOutbound>) {
                    if (!value.udp_over_tcp && !value.udp_native) support = shadowsocks_disabled;
                } else if constexpr (std::same_as<T, Hysteria2Outbound>) {
                    if (!value.transport.udp) support = hysteria2_disabled;
                } else if constexpr (std::same_as<T, ShadowTlsOutbound> || std::same_as<T, SshOutbound>) {
                    support = neither;
                } else if constexpr (std::same_as<T, NaiveOutbound>) {
                    support = value.protocol == NaiveProtocol::h2 ? neither : route_only;
                } else if constexpr (std::same_as<T, TcpProxyOutbound>) {
                    if (!value.udp) support = neither;
                    else if (value.protocol == TcpProxyProtocol::http_connect) support = detour_only;
                }
                return false;
            };
            if (!config.visit_outbound_lists(scan)) return support;
            return index < config.routable_endpoint_count() ? both : neither;
        }

        auto physical_supports_udp(Config const& config, std::string_view name) noexcept -> bool {
            if (name.empty()) return false;
            if (name == config.direct_outbound_name) return true;
            if (config.block_outbound_name && name == *config.block_outbound_name) return false;
            auto it = config.physical_index.find(name);
            auto index = it == config.physical_index.end() ? configured_outbound_index(config, name)
                                                           : std::optional<std::size_t>{it->second};
            if (!index) return false;
            auto support = udp_support(config, *index);
            return support == UdpSupport::both || support == UdpSupport::route_only;
        }
    }

    auto detour_supports_udp(Config const& config, std::size_t index) noexcept -> bool {
        auto support = udp_support(config, index);
        return support == UdpSupport::both || support == UdpSupport::detour_only;
    }

    auto validate_hysteria2_detour(Config const& config, std::string_view name) -> std::expected<void, std::string> {
        auto it = config.physical_index.find(name);
        if (it == config.physical_index.end()) return {};
        auto support = udp_support(config, it->second);
        if (support == UdpSupport::shadowsocks_disabled)
            return kdl::error("Hysteria2 detour requires a Shadowsocks datagram transport");
        if (support == UdpSupport::hysteria2_disabled)
            return kdl::error("Hysteria2 detour requires UDP on the lower Hysteria2 outbound");
        return {};
    }

    auto selected_udp_outbound(Config const& config, std::string_view name) noexcept -> std::string_view {
        auto const* group = find_selector(config, name);
        if (!group) return name;
        return !group->selected_udp_leaf.empty() ? std::string_view(group->selected_udp_leaf)
                                                 : std::string_view(group->selected_leaf);
    }

    auto outbound_supports_udp(Config const& config, std::string_view name) noexcept -> bool {
        std::string_view cur = name;
        for (std::size_t depth = 0; depth <= config.selectors.size(); ++depth) {
            auto const* group = find_selector(config, cur);
            if (!group) return physical_supports_udp(config, cur);
            if (group->mode == OutboundGroupMode::load_balance) {
                for (auto const& m : group->members) {
                    if (outbound_supports_udp(config, m)) return true;
                }
                return false;
            }
            if (!group->selected_udp_leaf.empty()) return physical_supports_udp(config, group->selected_udp_leaf);
            if (!group->selected_udp.empty()) { cur = group->selected_udp; continue; }
            if (!group->selected_leaf.empty()) return physical_supports_udp(config, group->selected_leaf);
            if (!group->selected.empty()) { cur = group->selected; continue; }
            return false;
        }
        return false;
    }

    auto pick_initial_udp_member(Config const& config, OutboundSelector const& selector) noexcept -> std::string_view {
        if (selector.mode != OutboundGroupMode::fallback && selector.mode != OutboundGroupMode::url_test)
            return selector.selected;
        if (!selector.selected_udp.empty() && std::ranges::contains(selector.members, selector.selected_udp))
            return selector.selected_udp;
        if (!selector.selected.empty() && outbound_supports_udp(config, selector.selected))
            return selector.selected;
        for (auto const& m : selector.members)
            if (outbound_supports_udp(config, m)) return m;
        return selector.selected;
    }

    auto distribution_index(Config const& config, std::string_view direct,
                            std::optional<std::string> const& block, std::string_view name)
        -> std::optional<std::size_t> {
            auto const* group = find_selector(config, name);
            if (group && (group->uses_balance || group->uses_split_udp))
                return config.tunnel_count() + 2 + static_cast<std::size_t>(group - config.selectors.data());
            return outbound_index(config, direct, block, name);
        }

        auto make_outbound_distribution(Config const& config, std::string_view direct,
                                        std::optional<std::string> const& block)
            -> std::shared_ptr<rules::OutboundDistribution const> {
            auto needs_dist = [](OutboundSelector const& s) noexcept { return s.uses_balance || s.uses_split_udp; };
            if (std::ranges::none_of(config.selectors, needs_dist)) return {};
            auto result = std::make_shared<rules::OutboundDistribution>(config.tunnel_count() + 2,
                std::vector<std::vector<std::size_t>>(config.selectors.size()),
                std::vector<std::vector<std::size_t>>(config.selectors.size()));
            for (std::size_t index = 0; index < config.selectors.size(); ++index) {
                auto const& group = config.selectors[index];
                if (!needs_dist(group)) continue;
                auto& members = result->groups[index];
                auto& udp_members = result->udp_groups[index];
                if (group.mode == OutboundGroupMode::load_balance) {
                    for (auto const& member : group.members)
                        if (auto idx = distribution_index(config, direct, block, member)) {
                            members.push_back(*idx);
                            if (outbound_supports_udp(config, member)) udp_members.push_back(*idx);
                        }
                } else {
                    if (auto idx = distribution_index(config, direct, block, group.selected)) members.push_back(*idx);
                    auto const udp_sel = group.selected_udp.empty() ? std::string_view(group.selected) : std::string_view(group.selected_udp);
                    if (auto idx = distribution_index(config, direct, block, udp_sel)) udp_members.push_back(*idx);
                }
            }
            return result;
        }

    auto distributed_outbound_index(Config const& config, std::string_view name) -> std::optional<std::size_t> {
        return distribution_index(config, config.direct_outbound_name, config.block_outbound_name, name);
    }

    auto outbound_distribution(Config const& config) -> std::shared_ptr<rules::OutboundDistribution const> {
        return make_outbound_distribution(config, config.direct_outbound_name, config.block_outbound_name);
    }
}
