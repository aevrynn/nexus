export module cli.tun_strict_network;
import std;
import packet.tun_network;
import packet.tun_network_types;
import packet.tun_default_policy;
import platform.nftables;
import platform.unique_fd;
#ifdef NEXUS_TUN_HOST_DNS
import cli.tun_resolved;
#endif

export namespace cli::tun_enabled {
    struct StrictTunRequest {
        packet::TunNetworkOptions network{};
        packet::TunDefaultOptions policy{};
        packet::TunRedirectOptions redirect{};
        std::vector<packet::TunAddress> excludes, includes;
        std::string dns_stub;
    };

    class StrictTunNetwork {
        packet::TunDefaultPolicy<> policy_;
        platform::nftables::Table firewall_;
        std::unique_ptr<StrictTunRequest> redirect_;
#ifdef NEXUS_TUN_HOST_DNS
        TunResolvedLease resolver_;
#endif
        platform::UniqueFd recovery_dir_;
        std::filesystem::path recovery_path_;
        bool failed_ = false, stopped_ = false;
        auto prepare_recovery() -> bool;
        auto save_recovery() const -> bool;
        auto clear_recovery() noexcept -> bool;
    public:
        StrictTunNetwork() = default;
        StrictTunNetwork(StrictTunNetwork const&) = delete;
        auto operator=(StrictTunNetwork const&) -> StrictTunNetwork& = delete;
        ~StrictTunNetwork();
        auto start(packet::TunNetworkLease<>& lease, StrictTunRequest&& request) -> std::expected<void, std::string>;
        auto update_routes(std::vector<packet::TunAddress> excludes,
            std::vector<packet::TunAddress> includes) -> std::expected<void, std::string>;
        [[nodiscard]] auto native_handle() const noexcept -> int { return policy_.native_handle(); }
        [[nodiscard]] auto poll(bool incremental = true) -> std::expected<bool, std::string_view>;
        auto stop() noexcept -> bool;
    };

    auto cleanup_tun() -> int;
}
