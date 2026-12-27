// Stateless policy compilation and direct outbound resolution on unified RouteProgram.
module rules;
import std;

namespace rules {
    namespace {
        auto to_program_input(MatchInput const& in) noexcept -> ProgramInput {
            return ProgramInput{
                .explicit_domain = in.domain,
                .ip = in.ip,
                .port = in.port,
                .network = in.network,
                .source_ip = in.source_ip,
                .source_port = in.source_port,
                .source_ip_bytes = in.source_ip_bytes,
                .inbound = in.inbound,
                .auth_user = in.auth_user,
                .domain_absent = {in.domain_absent, false, false, false},
                .protocol = in.protocol,
                .source_uid = in.source_uid,
                .process_path = in.process_path,
                .source_interface = in.source_interface,
                .tls_ech = in.tls_ech,
                .dscp = in.dscp,
                .source_mac = in.source_mac,
                .gateway_mac = in.gateway_mac,
                .route_mode = in.route_mode,
                .network_type = in.network_type,
                .network_is_expensive = in.network_is_expensive,
                .network_is_constrained = in.network_is_constrained,
                .wifi_ssid = in.wifi_ssid,
                .wifi_bssid = in.wifi_bssid,
                .default_interface_addresses = in.default_interface_addresses,
                .network_interface_addresses = in.network_interface_addresses,
                .dns_server_addresses = in.dns_server_addresses,
                .dns_search_domains = in.dns_search_domains,
                .source_gid = in.source_gid,
                .source_user = in.source_user,
                .package_name = in.package_name,
                .client = in.client,
                .ip_bytes = in.ip_bytes,
                .process_paths = in.process_paths,
            };
        }

        auto action_outbound(ProgramAction const& action) noexcept -> std::size_t {
            return action.kind == ProgramActionKind::reject ? std::size_t{1} : action.outbound;
        }
    }

    auto RouteProgram::compile_policy(std::span<ProgramRule const> rules, std::size_t default_outbound,
        std::size_t outbound_count, SourceMetadata source, std::optional<std::string_view> inbound,
        AuthMetadata auth) -> std::expected<RouteProgram, Error> {
        if (!outbound_count || default_outbound >= outbound_count || rules.size() > max_program_nodes)
            return std::unexpected(Error{ErrorCode::invalid_rule, "invalid route action or rule count"});
        std::optional<std::string> bound_inbound;
        if (inbound) {
            if (inbound->empty() || inbound->size() > 255 || inbound->find('\0') != std::string_view::npos)
                return std::unexpected(Error{ErrorCode::invalid_rule, "invalid inbound metadata"});
            bound_inbound = std::string(*inbound);
        }
        bool needs_source = false, needs_auth = false;
        auto scan_tree = [&](RuleSet const& set) -> std::expected<void, Error> {
            bool ns = false, na = false, ni = false;
            auto visit = [&](auto&& self, Rule const& node) -> void {
                ns |= (node.type.starts_with("source-") && node.type != "source-mac") ||
                    node.type == "process-name" || node.type == "process-path" ||
                    node.type == "process-path-regex" || node.type == "package-name" ||
                    node.type == "package-name-regex";
                na |= node.type == "auth-user";
                ni |= node.type == "inbound";
                for (auto const& c : node.children) self(self, c);
            };
            for (auto const& n : set.rules) visit(visit, n);
            if (source != SourceMetadata::provided && ns)
                return std::unexpected(Error{ErrorCode::invalid_rule, "source metadata is not available in this routing context"});
            if (auth != AuthMetadata::provided && na)
                return std::unexpected(Error{ErrorCode::invalid_rule, "authenticated user metadata is not available"});
            if (ni && !bound_inbound)
                return std::unexpected(Error{ErrorCode::invalid_rule, "inbound metadata is not available"});
            needs_source |= ns;
            needs_auth |= na;
            return {};
        };
        for (auto const& rule : rules) {
            if (rule.mmap) {
                bool match_src = rule.mmap_match_source || rule.mmap->ip_cidr_match_source();
                if (source != SourceMetadata::provided && match_src && rule.mmap->has_ip())
                    return std::unexpected(Error{ErrorCode::invalid_rule, "source metadata is not available in this routing context"});
                needs_source |= match_src && rule.mmap->has_ip();
                if (rule.mmap->tail_beve_bytes() > 0) {
                    auto dec = parse_beve(rule.mmap->tail_beve());
                    if (!dec) return std::unexpected(std::move(dec.error()));
                    if (auto ok = scan_tree(*dec); !ok) return std::unexpected(std::move(ok.error()));
                }
            }
            if (auto ok = scan_tree(rule.predicates); !ok) return std::unexpected(std::move(ok.error()));
        }
        auto compiled = compile(rules, outbound_count);
        if (!compiled) return std::unexpected(std::move(compiled.error()));
        compiled->default_outbound_ = default_outbound;
        compiled->inbound_ = std::move(bound_inbound);
        compiled->needs_source_ = needs_source;
        compiled->needs_auth_user_ = needs_auth;
        return compiled;
    }

    auto RouteProgram::preflight(std::string_view domain) const
        -> std::expected<std::optional<std::size_t>, Error> {
        return preflight(MatchInput{.domain = domain});
    }

    auto RouteProgram::preflight(MatchInput input) const
        -> std::expected<std::optional<std::size_t>, Error> {
        if (inbound_) {
            if (input.inbound && *input.inbound != *inbound_)
                return std::unexpected(Error{ErrorCode::invalid_query, "conflicting inbound name"});
            input.inbound = *inbound_;
        }
        auto host = input.domain.value_or(input.ip.value_or(""));
        bool const is_udp = input.network && *input.network == Network::udp;
        if (mode_state_) {
            auto m = mode_state_->mode.load(std::memory_order_acquire);
            if (!input.route_mode) input.route_mode = m;
            if (m == RouteMode::direct) return std::optional<std::size_t>{0};
            if (m == RouteMode::global) {
                auto target = mode_state_->global_outbound.load(std::memory_order_acquire);
                if (distribution_ && !distribution_->deterministic(target, is_udp) && host.empty())
                    return std::optional<std::size_t>{};
                return std::optional<std::size_t>(choose_outbound(target, host, is_udp));
            }
        }
        if (empty_rules()) {
            auto valid = Matcher::prepare(input);
            if (!valid) return std::unexpected(std::move(valid.error()));
            if (distribution_ && !distribution_->deterministic(default_outbound_, is_udp) && host.empty())
                return std::optional<std::size_t>{};
            return std::optional<std::size_t>(choose_outbound(default_outbound_, host, is_udp));
        }
        auto prog_in = to_program_input(input);
        std::optional<std::size_t> uncertain;
        for (std::size_t pos = 0; pos < instructions_.size();) {
            auto pf = preflight(prog_in, pos);
            if (!pf) return std::unexpected(std::move(pf.error()));
            if (pf->kind == ProgramPreflightKind::exhausted) break;
            if (pf->kind == ProgramPreflightKind::uncertain) {
                auto const& act = instructions_[pf->rule_index].action;
                if (act.kind != ProgramActionKind::route && act.kind != ProgramActionKind::bypass &&
                    act.kind != ProgramActionKind::reject)
                    return std::optional<std::size_t>{};
                auto out = action_outbound(act);
                if (uncertain && *uncertain != out) return std::optional<std::size_t>{};
                uncertain = out;
                pos = pf->rule_index + 1;
                continue;
            }
            auto const& step = *pf->step;
            if (step.action.kind != ProgramActionKind::route && step.action.kind != ProgramActionKind::bypass &&
                step.action.kind != ProgramActionKind::reject)
                return std::optional<std::size_t>{};
            auto out = action_outbound(step.action);
            if (uncertain && *uncertain != out) return std::optional<std::size_t>{};
            if (distribution_ && !distribution_->deterministic(out, is_udp) && host.empty())
                return std::optional<std::size_t>{};
            return std::optional<std::size_t>(choose_outbound(out, host, is_udp));
        }
        if (uncertain && *uncertain != default_outbound_) return std::optional<std::size_t>{};
        if (distribution_ && !distribution_->deterministic(default_outbound_, is_udp) && host.empty())
            return std::optional<std::size_t>{};
        return std::optional<std::size_t>(choose_outbound(default_outbound_, host, is_udp));
    }

    auto RouteProgram::match_with_rule(MatchInput input) const -> std::expected<MatchedRoute, Error> {
        if (inbound_) {
            if (input.inbound && *input.inbound != *inbound_)
                return std::unexpected(Error{ErrorCode::invalid_query, "conflicting inbound name"});
            input.inbound = *inbound_;
        }
        auto host = input.domain.value_or(input.ip.value_or(""));
        bool const is_udp = input.network && *input.network == Network::udp;
        if (mode_state_) {
            auto m = mode_state_->mode.load(std::memory_order_acquire);
            if (!input.route_mode) input.route_mode = m;
            if (m == RouteMode::direct) return MatchedRoute{0, {}, {}};
            if (m == RouteMode::global) {
                return MatchedRoute{
                    choose_outbound(mode_state_->global_outbound.load(std::memory_order_acquire), host, is_udp), {}, {}};
            }
        }
        if (empty_rules()) {
            auto valid = Matcher::prepare(input);
            if (!valid) return std::unexpected(std::move(valid.error()));
            return MatchedRoute{choose_outbound(default_outbound_, host, is_udp), {}, {}};
        }
        auto prog_in = to_program_input(input);
        for (std::size_t pos = 0; pos < instructions_.size();) {
            auto step = next(prog_in, pos);
            if (!step) return std::unexpected(std::move(step.error()));
            if (!*step) break;
            auto const& act = (*step)->action;
            if (act.kind == ProgramActionKind::route || act.kind == ProgramActionKind::bypass ||
                act.kind == ProgramActionKind::reject) {
                auto out = action_outbound(act);
                return MatchedRoute{choose_outbound(out, host, is_udp), instructions_[(*step)->rule_index].source_index, 0,
                    act.kind == ProgramActionKind::bypass};
            }
            pos = (*step)->next_index;
        }
        return MatchedRoute{choose_outbound(default_outbound_, host, is_udp), {}, {}};
    }

    auto OutboundDistribution::deterministic(std::size_t outbound, bool udp) const noexcept -> bool {
        for (std::size_t depth = 0; outbound >= physical_count; ++depth) {
            if (depth == groups.size()) return true;
            auto index = outbound - physical_count;
            if (index >= groups.size()) return true;
            auto const& members = (udp && index < udp_groups.size() && !udp_groups[index].empty())
                ? udp_groups[index] : groups[index];
            if (members.size() != 1) return false;
            outbound = members[0];
        }
        return true;
    }

    auto OutboundDistribution::choose(std::size_t outbound, std::string_view host, bool udp) const noexcept -> std::size_t {
        if (outbound < physical_count) return outbound;
        if (host.ends_with('.')) host.remove_suffix(1);
        auto mix64 = [](std::uint64_t x) noexcept -> std::uint64_t {
            x ^= x >> 30;
            x *= 0xbf58476d1ce4e5b9ull;
            x ^= x >> 27;
            x *= 0x94d049bb133111ebull;
            return x ^ (x >> 31);
        };
        auto fold_lower8 = [](std::uint64_t w) noexcept -> std::uint64_t {
            constexpr std::uint64_t hi = 0x8080808080808080ull;
            std::uint64_t const lo = w & ~hi;
            std::uint64_t const upper = (~w & hi) & ((lo + 0x3f3f3f3f3f3f3f3full) & hi) &
                                        (((lo + 0x2525252525252525ull) & hi) ^ hi);
            return w | (upper >> 2);
        };
        std::uint64_t hash = 0x9e3779b97f4a7c15ull ^ host.size();
        char const* p = host.data();
        std::size_t rem = host.size();
        while (rem >= 8) {
            std::uint64_t w = 0;
            std::memcpy(&w, p, 8);
            hash = mix64(hash ^ fold_lower8(w));
            p += 8; rem -= 8;
        }
        if (rem > 0) {
            std::uint64_t tail = 0;
            std::memcpy(&tail, p, rem);
            hash = mix64(hash ^ fold_lower8(tail));
        }
        for (std::size_t depth = 0; outbound >= physical_count; ++depth) {
            if (depth == groups.size()) return 1;
            auto index = outbound - physical_count;
            if (index >= groups.size()) return 1;
            auto const& members = (udp && index < udp_groups.size() && !udp_groups[index].empty())
                ? udp_groups[index] : groups[index];
            if (members.empty()) return 1;
            if (members.size() == 1) { outbound = members[0]; continue; }
            hash = mix64(hash ^ static_cast<std::uint64_t>(outbound));
            outbound = members[hash % members.size()];
        }
        return outbound;
    }
}

namespace policy {
    namespace {
        // Nodes, offsets and degrees are bounded by the existing graph limits.
        // The queue doubles as the order when a caller needs it.
        auto traverse(std::size_t count, std::span<DependencyEdge const> edges,
                      std::vector<std::size_t>* order) -> std::expected<void, DependencyError> {
            if (count > max_dependency_nodes || edges.size() > max_dependency_edges)
                return std::unexpected(DependencyError::limit);
            if (edges.empty()) {
                if (order) {
                    order->reserve(count);
                    for (auto i=count; i; --i) order->push_back(i-1);
                }
                return {};
            }

            using Index = std::uint32_t;
            static_assert(std::max(max_dependency_nodes, max_dependency_edges) <= std::numeric_limits<Index>::max());
            auto storage = std::make_unique_for_overwrite<Index[]>(3 * count + 1 + edges.size());
            auto* offsets = storage.get();
            auto* indegree = offsets + count + 1;
            auto* queue = indegree + count;
            auto* adjacent = queue + count;
            std::fill(offsets, queue, 0u);
            for (auto edge : edges) {
                if (edge.consumer >= count || edge.prerequisite >= count)
                    return std::unexpected(DependencyError::invalid_edge);
                ++offsets[edge.consumer];
                ++indegree[edge.prerequisite];
            }
            // Fill backwards from each range end. This restores the starts and
            // keeps equal-priority dependencies in their original input order.
            for (std::size_t i=1; i<=count; ++i) offsets[i] += offsets[i-1];
            for (auto edge : edges | std::views::reverse)
                adjacent[--offsets[edge.consumer]] = static_cast<Index>(edge.prerequisite);
            std::size_t end=0;
            for (Index i=0; i<count; ++i) if (!indegree[i]) queue[end++]=i;
            for (std::size_t next=0; next<end; ++next) {
                auto node=queue[next];
                for (auto i=offsets[node]; i<offsets[node+1]; ++i) {
                    auto target=adjacent[i];
                    if (--indegree[target]==0) queue[end++]=target;
                }
            }
            if (end!=count) return std::unexpected(DependencyError::cycle);
            if (order) order->assign(std::make_reverse_iterator(queue+end),std::make_reverse_iterator(queue));
            return {};
        }
    }

    auto validate_dependencies(std::size_t count, std::span<DependencyEdge const> edges)
        -> std::expected<void, DependencyError> {
        return traverse(count,edges,nullptr);
    }

    auto dependency_order(std::size_t count, std::span<DependencyEdge const> edges)
        -> std::expected<std::vector<std::size_t>, DependencyError> {
        std::vector<std::size_t> order;
        if (auto result=traverse(count,edges,&order); !result) return std::unexpected(result.error());
        return order;
    }
}
