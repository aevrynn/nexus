module cli.dns_endpoint_transports;
import std;
import config;
import cli.mesh_outbound;
import platform.ip_address;
import rules;

namespace cli {
    namespace {
        struct VpnDnsRegistry {
            mutable std::mutex mu;
            VpnDnsGenLookup lookup;
            VpnDnsRevisionFn rev_fn = nullptr;
            bool custom_hook = false;
            std::atomic<std::uint64_t> hook_epoch{1};
        };

        auto vpn_dns_registry() -> VpnDnsRegistry& {
            static VpnDnsRegistry reg;
            return reg;
        }
    }

    auto ensure_mesh_dns_metadata_hook() noexcept -> void { static std::once_flag once; std::call_once(once, []() noexcept { mesh_outbound::set_dns_metadata_change_hook(&notify_endpoint_dns_metadata_changed); }); }
    auto register_vpn_dns_lookup(VpnDnsLookup lookup) -> void {
        { auto& reg = vpn_dns_registry(); std::lock_guard lk(reg.mu); reg.lookup = [fn = std::move(lookup)](config::DnsServerKind k, std::string_view t, std::uint64_t, void const*, bool) mutable { return fn ? fn(k, t) : std::nullopt; }; reg.rev_fn = nullptr; reg.custom_hook = true; reg.hook_epoch.fetch_add(1, std::memory_order_release); }
        notify_endpoint_dns_metadata_changed();
    }
    auto register_vpn_dns_bridge_lookup(VpnDnsGenLookup lookup, VpnDnsRevisionFn rev_fn) -> void {
        { auto& reg = vpn_dns_registry(); std::lock_guard lk(reg.mu); reg.lookup = std::move(lookup); reg.rev_fn = rev_fn; reg.custom_hook = false; reg.hook_epoch.fetch_add(1, std::memory_order_release); }
        notify_endpoint_dns_metadata_changed();
    }
    auto clear_vpn_dns_lookup() noexcept -> void {
        { auto& reg = vpn_dns_registry(); std::lock_guard lk(reg.mu); reg.lookup = {}; reg.rev_fn = nullptr; reg.custom_hook = false; reg.hook_epoch.fetch_add(1, std::memory_order_release); }
        notify_endpoint_dns_metadata_changed();
    }
    auto lookup_vpn_dns(config::DnsServerKind kind, std::string_view endpoint_tag, std::uint64_t config_generation,
                        void const* executor_id, bool allow_fallback) -> std::optional<VpnDnsSnapshotData> {
        VpnDnsGenLookup fn; { auto& reg = vpn_dns_registry(); std::lock_guard lk(reg.mu); fn = reg.lookup; }
        return fn ? fn(kind, endpoint_tag, config_generation, executor_id, allow_fallback) : std::nullopt;
    }

    auto endpoint_dns_metadata_epoch() noexcept -> std::uint64_t {
        auto& reg = vpn_dns_registry();
        VpnDnsRevisionFn rev_fn = nullptr;
        { std::lock_guard lk(reg.mu); if (reg.custom_hook) return 0; rev_fn = reg.rev_fn; }
        std::uint64_t const h = reg.hook_epoch.load(std::memory_order_acquire);
        std::uint64_t const v = rev_fn ? rev_fn() : 0u;
        std::uint64_t const t = mesh_outbound::dns_metadata_epoch();
        std::uint64_t mixed = (h * 0x9e3779b97f4a7c15ull) ^ (v * 0xbf58476d1ce4e5b9ull) ^ (t * 0x94d049bb133111ebull);
        return mixed == 0 ? 1u : mixed;
    }

    auto collect_active_dns_context(config::DnsRouting const& routing, std::uint64_t config_generation)
        -> ActiveDnsContextSnapshot {
        ActiveDnsContextSnapshot out;
        struct PendingAddr { std::size_t name_idx; rules::ProgramAddress addr; };
        struct PendingDomain { std::size_t name_idx; std::size_t domain_idx; };
        std::vector<PendingAddr> addrs;
        std::vector<PendingDomain> domains;
        auto push_str = [&](std::string s) -> std::size_t {
            out.owned_strings.push_back(std::move(s));
            return out.owned_strings.size() - 1;
        };
        for (auto const& srv : routing.servers) {
            auto name_idx = push_str(srv.name);
            if (srv.kind == config::DnsServerKind::standard && srv.upstream && srv.upstream->host.empty()) {
                rules::ProgramAddress pa{};
                pa.bytes = srv.upstream->address;
                pa.size = srv.upstream->ipv6 ? 16 : 4;
                addrs.push_back({name_idx, pa});
            } else if (srv.kind == config::DnsServerKind::mesh) {
                auto meta = mesh_outbound::dns_metadata(srv.endpoint_tag, config_generation);
                for (auto const& ip_text : meta.server_addresses) {
                    std::string_view host = ip_text;
                    if (auto hp = platform::split_host_port(ip_text, false)) host = hp->host;
                    if (auto ip = platform::parse_ip_address(host))
                        addrs.push_back({name_idx, rules::ProgramAddress{ip->bytes, ip->size}});
                }
                for (auto const& dom : meta.search_domains)
                    if (!dom.empty()) domains.push_back({name_idx, push_str(dom)});
            } else if (config::uses_ip_lease(srv.kind)) {
                if (auto snap = lookup_vpn_dns(srv.kind, srv.endpoint_tag, config_generation)) {
                    for (auto const& ep : snap->servers)
                        if (ep.address.size == 4 || ep.address.size == 16)
                            addrs.push_back({name_idx, rules::ProgramAddress{ep.address.bytes, ep.address.size}});
                    for (auto const& dom : snap->search_domains)
                        if (!dom.empty()) domains.push_back({name_idx, push_str(dom)});
                }
            }
        }
        out.server_addresses.reserve(addrs.size());
        for (auto const& item : addrs) out.server_addresses.push_back({out.owned_strings[item.name_idx], item.addr});
        out.search_domains.reserve(domains.size());
        for (auto const& item : domains)
            out.search_domains.push_back({out.owned_strings[item.name_idx], out.owned_strings[item.domain_idx]});
        return out;
    }
}
