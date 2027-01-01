// Enabled VPN DNS bridge translating canonical relay::endpoints::VpnDnsRegistry snapshots into CLI DNS data.
module cli.vpn_dns_bridge;
import std;
import config;
import cli.dns_endpoint_transports;
import platform.ip_address;
import relay.endpoints.vpn_dns_registry;

namespace cli {
    namespace {
        auto to_vpn_kind(config::DnsServerKind kind) noexcept -> std::optional<relay::endpoints::VpnDnsKind> {
            if (kind == config::DnsServerKind::plugin) return relay::endpoints::VpnDnsKind::plugin;
            if (kind == config::DnsServerKind::openvpn) return relay::endpoints::VpnDnsKind::openvpn;
            if (kind == config::DnsServerKind::openconnect) return relay::endpoints::VpnDnsKind::openconnect;
            return std::nullopt;
        }

        auto parse_vpn_dns_endpoint(std::string_view raw) noexcept -> std::optional<VpnDnsEndpoint> {
            if (raw.empty()) return std::nullopt;
            if (auto ip = platform::parse_ip_address(raw))
                return VpnDnsEndpoint{*ip, 53};
            if (auto hp = platform::split_host_port(raw, false)) {
                if (auto ip = platform::parse_ip_address(hp->host))
                    return VpnDnsEndpoint{*ip, hp->port ? hp->port : std::uint16_t{53}};
            }
            return std::nullopt;
        }

        auto lookup_bridged_vpn_dns(config::DnsServerKind kind, std::string_view endpoint_tag,
                                    std::uint64_t config_generation, void const* executor_id,
                                    bool allow_fallback) -> std::optional<VpnDnsSnapshotData> {
            auto vpn_kind = to_vpn_kind(kind);
            if (!vpn_kind || endpoint_tag.empty()) return std::nullopt;
            auto snap = relay::endpoints::lookup_vpn_dns(
                *vpn_kind, endpoint_tag, config_generation, executor_id, allow_fallback);
            if (!snap) return std::nullopt;

            VpnDnsSnapshotData out;
            out.servers.reserve(snap->servers.size());
            for (auto const& raw : snap->servers) {
                if (auto ep = parse_vpn_dns_endpoint(raw))
                    out.servers.push_back(*ep);
            }
            out.search_domains = snap->search_domains;
            out.is_default = snap->is_default || !endpoint_dns_wire::has_nonempty_search_domains(out.search_domains);
            if (out.servers.empty() && out.search_domains.empty()) return std::nullopt;
            return out;
        }

        auto bridge_revision() noexcept -> std::uint64_t {
            return relay::endpoints::vpn_dns_registry_revision();
        }
    }

    auto install_vpn_dns_bridge() -> void {
        relay::endpoints::set_vpn_dns_change_hook(&notify_endpoint_dns_metadata_changed);
        register_vpn_dns_bridge_lookup(VpnDnsGenLookup{&lookup_bridged_vpn_dns}, &bridge_revision);
    }

    auto ensure_vpn_dns_bridge_registered() noexcept -> void {
        static std::once_flag once;
        std::call_once(once, []() noexcept {
            try { install_vpn_dns_bridge(); } catch (...) {}
        });
    }

    auto retire_vpn_dns_generation(std::uint64_t config_generation) noexcept -> void {
        try { relay::endpoints::clear_vpn_dns_config_generation(config_generation); } catch (...) {}
    }

    auto swap_vpn_dns_config_generation(std::uint64_t config_generation) noexcept -> std::uint64_t {
        auto& cur = relay::endpoints::vpn_dns_gen_detail::current();
        return std::exchange(cur, config_generation);
    }

    auto swap_vpn_dns_executor(void const* executor_id) noexcept -> void const* {
        auto& cur = relay::endpoints::vpn_dns_gen_detail::current_executor();
        return std::exchange(cur, executor_id);
    }

    auto vpn_dns_bridge_available() noexcept -> bool { return true; }
}
