export module platform.network_selection;
import std;
import containers.inplace_vector;
import platform.network_state;
import platform.socket_options;

export namespace platform::network {
    [[nodiscard]] inline auto map_network_type(Link const& link) noexcept -> Type {
        if (link.kind == "wireguard" || link.kind == "tun") return Type::vpn;
        switch (infer_network_type(link)) {
        case NetworkType::ethernet: return Type::ethernet;
        case NetworkType::wifi: return Type::wifi;
        case NetworkType::cellular: return Type::cellular;
        case NetworkType::other: return Type::other;
        }
        return Type::other;
    }

    // Keep the family-specific route available to observers. A fallback
    // index may belong to a different address family when this route vanishes.
    [[nodiscard]] inline auto main_default_route(Snapshot const& snapshot, bool ipv6) noexcept -> Route const* {
        namespace abi = platform::network::constants;
        auto const family = ipv6 ? abi::af_inet6 : abi::af_inet;
        Route const* best = nullptr;
        for (auto const& route : snapshot.routes) {
            if (route.family != family || !route.index || route.multiple_hops ||
                route.table != abi::rt_table_main || route.type != abi::rtn_unicast ||
                (route.flags & abi::rtnh_f_linkdown) || !route.default_route()) continue;
            auto const* link = snapshot.find_link(route.index);
            if (!link || !link->up() || !link->carrier() || link->name == "lo") continue;
            if (!best || std::tie(route.priority, route.index) < std::tie(best->priority, best->index)) best = &route;
        }
        return best;
    }

    [[nodiscard]] inline auto select_default_egress_interface(Snapshot const& snapshot, bool ipv6) noexcept
        -> std::uint32_t {
        if (auto* best = main_default_route(snapshot, ipv6)) return best->index;
        if (snapshot.default_interface_index) {
            auto const* link = snapshot.find_link(snapshot.default_interface_index);
            if (!link || (link->up() && link->name != "lo")) return snapshot.default_interface_index;
        }
        return 0;
    }

    // Resolve against one immutable view. Never substitute an unbound socket on a miss.
    template<std::size_t N>
    [[nodiscard]] auto source_in_prefix(Snapshot const& snapshot, SocketBinding const& binding,
        std::array<std::uint8_t,N> const& prefix, unsigned bits) noexcept -> std::optional<std::array<std::uint8_t,N>> {
        static_assert(N == 4 || N == 16);
        if (bits > N * 8) return {};
        auto preferred = select_default_egress_interface(snapshot, N == 16);
        Address const* best = nullptr;
        auto rank = [preferred](Address const& a) { return std::tuple{a.index != preferred, a.index, a.local}; };
        for (auto const& addr : snapshot.addresses) {
            if (addr.family != (N == 16 ? constants::af_inet6 : constants::af_inet) || !addr.usable() ||
                (binding.interface_index && addr.index != binding.interface_index)) continue;
            auto link = snapshot.find_link(addr.index);
            if (!link || !link->up() || !link->carrier() ||
                (binding.bind_interface.front() && link->name != binding.interface_name())) continue;
            if (!std::equal(prefix.begin(), prefix.begin() + bits / 8, addr.local.begin())) continue;
            if (bits % 8 && ((prefix[bits/8] ^ addr.local[bits/8]) >> (8 - bits % 8))) continue;
            if (!best || rank(addr) < rank(*best)) best = &addr;
        }
        if (!best) return {};
        std::array<std::uint8_t,N> result;
        std::copy_n(best->local.begin(), N, result.begin());
        return result;
    }

    template<std::size_t N>
    [[nodiscard]] auto bind_source(SocketBinding const* binding) noexcept
        -> std::expected<std::array<std::uint8_t,N>,std::error_code> {
        if (!binding) return std::array<std::uint8_t,N>{};
        auto const& addr = [&]() -> auto const& {
            if constexpr (N == 4) return binding->inet4_bind_address;
            else return binding->inet6_bind_address;
        }();
        auto bits = N == 4 ? binding->inet4_prefix : binding->inet6_prefix;
        if (bits == N * 8) return addr.value_or(std::array<std::uint8_t,N>{});
        if (addr && binding->source_monitor) if (auto view = binding->source_monitor->get())
            if (auto selected = source_in_prefix(*view, *binding, *addr, bits)) return *selected;
        return std::unexpected(std::make_error_code(std::errc::address_not_available));
    }

    // The declared type is local policy. Route suitability and link state
    // come from the retained snapshot of the same namespace as the dials.
    [[nodiscard]] auto select_interfaces(Snapshot const& snapshot,Policy const& policy,bool ipv6,
        std::span<std::uint8_t const> explicit_source={}) noexcept -> InterfaceCandidates {
        namespace abi=platform::network::constants;
        auto family=ipv6 ? abi::af_inet6 : abi::af_inet;
        bool const allow_all = policy.strategy == Strategy::fallback || policy.strategy == Strategy::hybrid;
        using Candidate=std::tuple<unsigned,std::uint32_t,std::size_t,std::uint32_t>;
        containers::inplace_vector<Candidate,16> ranked;
        auto consider_link = [&](Link const& link, Type kind, std::size_t order) {
            unsigned tier = 0;
            if (kind != policy.preferred) {
                if (policy.strategy == Strategy::require) return;
                if (policy.fallback && kind == *policy.fallback) tier = 1;
                else if (allow_all) tier = 2;
                else return;
            }
            if (!link.up() || !link.carrier()) return;
            auto addressed = std::ranges::any_of(snapshot.addresses, [&](auto const& address) {
                return address.index == link.index && address.family == family && address.scope == abi::rt_scope_universe &&
                    address.usable() && (explicit_source.empty() ||
                        std::ranges::equal(explicit_source, std::span(address.local).first(ipv6 ? 16 : 4)));
            });
            if (!addressed) return;
            std::optional<std::uint32_t> metric;
            for (auto const& route : snapshot.routes) {
                if (route.family != family || route.index != link.index || route.multiple_hops ||
                    route.table != abi::rt_table_main || route.type != abi::rtn_unicast ||
                    (route.flags & abi::rtnh_f_linkdown) || !route.default_route()) continue;
                if (!metric || route.priority < *metric) metric = route.priority;
            }
            if (metric) (void)ranked.try_emplace_back(tier, *metric, order, link.index);
        };
        if (!policy.interfaces.empty()) {
            for (std::size_t i = 0; i < policy.interfaces.size(); ++i) {
                auto const& allowed = policy.interfaces[i];
                auto link = std::ranges::find(snapshot.links, allowed.name, [](auto const& x) noexcept -> auto const& { return x.name; });
                if (link != snapshot.links.end()) consider_link(*link, allowed.type, i);
            }
        } else {
            for (std::size_t i = 0; i < snapshot.links.size(); ++i) {
                auto const& link = snapshot.links[i];
                if (link.name == "lo") continue;
                consider_link(link, map_network_type(link), i);
            }
        }
        std::ranges::sort(ranked);
        InterfaceCandidates result{
            .fallback_delay=policy.fallback_delay,
            .parallel_fallback=allow_all,
            .hybrid_race=policy.strategy==Strategy::hybrid,
        };
        for (auto const& candidate:ranked) {
            result.indices.push_back(std::get<3>(candidate));
            result.tiers.push_back(static_cast<std::uint8_t>(std::get<0>(candidate)));
        }
        return result;
    }

    class SystemInterfaceSelection {
        std::shared_ptr<Monitor const> monitor_;
        Policy policy_;
        std::optional<std::array<std::uint8_t,4>> ipv4_;
        std::optional<std::array<std::uint8_t,16>> ipv6_;
        std::shared_ptr<FallbackMemory> memory_;
    public:
        SystemInterfaceSelection(std::shared_ptr<Monitor const> monitor,Policy policy,SocketBinding const& binding)
            : monitor_(std::move(monitor)),policy_(std::move(policy)),ipv4_(binding.inet4_bind_address),
              ipv6_(binding.inet6_bind_address),memory_(std::make_shared<FallbackMemory>()) {}
        [[nodiscard]] auto operator()(bool ipv6) const noexcept -> InterfaceCandidates {
            auto view=monitor_->get();
            if (!view) return {};
            std::span<std::uint8_t const> source;
            if (ipv6 && ipv6_) source=*ipv6_;
            else if (!ipv6 && ipv4_) source=*ipv4_;
            auto result=select_interfaces(*view,policy_,ipv6,source);
            result.fallback_memory=memory_;
            if (result.parallel_fallback && result.indices.size()>=2 && memory_) {
                auto now_ms=std::chrono::duration_cast<std::chrono::milliseconds>(
                    Clock::now().time_since_epoch()).count();
                if (memory_->is_degraded(result.indices.front(),now_ms,ipv6)) {
                    std::rotate(result.indices.begin(),result.indices.begin()+1,result.indices.end());
                    if (result.tiers.size()==result.indices.size())
                        std::rotate(result.tiers.begin(),result.tiers.begin()+1,result.tiers.end());
                }
            }
            return result;
        }
    };
}
