module config;
import std;

namespace config {
    namespace {
        auto find_sel(Config const& config, std::string_view name) noexcept -> OutboundSelector const* {
            if (auto it = config.selector_index.find(name); it != config.selector_index.end())
                return &config.selectors[it->second];
            for (auto const& s : config.selectors) if (s.name == name) return &s;
            return nullptr;
        }

        auto physical_supports_udp(Config const& config, std::string_view name) noexcept -> bool {
            if (!config.direct_outbound_name.empty() && name == config.direct_outbound_name) return true;
            if (config.block_outbound_name && name == *config.block_outbound_name) return false;
            if (auto it = config.physical_index.find(name); it != config.physical_index.end()) {
                if (it->second == 0) return true;
                if (it->second == 1) return false;
            }
            for (auto const& x : config.vless_outbounds) if (x.name == name) return true;
            for (auto const& x : config.shadowsocks_outbounds) if (x.name == name) return x.config.udp_over_tcp || x.config.udp_native;
            for (auto const& x : config.trojan_outbounds) if (x.name == name) return true;
            for (auto const& x : config.anytls_outbounds) if (x.name == name) return true;
            for (auto const& x : config.hysteria2_outbounds) if (x.name == name) return x.config.transport.udp;
            for (auto const& x : config.snell_outbounds) if (x.name == name) return true;
            for (auto const& x : config.shadowtls_outbounds) if (x.name == name) return false;
            for (auto const& x : config.tuic_outbounds) if (x.name == name) return true;
            for (auto const& x : config.masque_outbounds) if (x.name == name) return true;
            for (auto const& x : config.ssh_outbounds) if (x.name == name) return false;
            for (auto const& x : config.naive_outbounds) if (x.name == name) return x.config.protocol != NaiveProtocol::h2;
            for (auto const& x : config.tcp_proxy_outbounds) if (x.name == name) return x.config.protocol == TcpProxyProtocol::socks5 && x.config.udp;
            for (auto const& ep : config.endpoints) if (ep.is_routable() && ep.name == name) return true;
            return false;
        }
    }

    auto selected_udp_outbound(Config const& config, std::string_view name) noexcept -> std::string_view {
        auto const* group = find_sel(config, name);
        if (!group) return name;
        return !group->selected_udp_leaf.empty() ? std::string_view(group->selected_udp_leaf)
                                                 : std::string_view(group->selected_leaf);
    }

    auto outbound_supports_udp(Config const& config, std::string_view name) noexcept -> bool {
        std::string_view cur = name;
        for (std::size_t depth = 0; depth <= config.selectors.size(); ++depth) {
            auto const* group = find_sel(config, cur);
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
            auto const* group = find_sel(config, name);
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
