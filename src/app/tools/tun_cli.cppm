export module cli.tun_enabled;
import std;
import logging.cli;
import platform.network_state;
import config;
import relay;
import relay.dns_routing;
import cli.tun_host;
import cli.masque_tun;
import cli.tun_redirect_config;
export import cli.tun_strict_network;

namespace cli::tun_enabled {
    auto receive_tun_fd_from_env_socket() -> std::expected<std::optional<int>, std::string>;
    auto close_adopted_override_fd(int fd) noexcept -> void;
}

export namespace cli::tun_enabled {
    [[nodiscard]] inline auto update_active_tun_route_sets(relay::Server const* server,
        config::TunInbound const& next_tun) -> std::expected<bool, std::string> {
        return update_active_tun_host_route_sets(server, next_tun);
    }
    class Runtime {
        struct Entry {
            config::TunInbound config;
            std::unique_ptr<TunHost> host;
            std::unique_ptr<MasqueTunHost> masque;
            bool device_adopted = false;
            TunRedirectConfig redirect;
            std::optional<relay::DnsRouting> initial_dns;
        };
        std::vector<std::optional<Entry>> entries_;
        std::vector<std::unique_ptr<MasqueTunHost>> endpoint_tuns_;
        std::optional<std::string> failure_;
        logging::Runtime const* logs_;
    public:
        explicit Runtime(logging::Runtime const* logs = nullptr) noexcept : logs_(logs) {}
        Runtime(Runtime const&) = delete;
        auto operator=(Runtime const&) -> Runtime& = delete;
        ~Runtime();
        auto resize(std::size_t) -> void;
        auto configure(std::size_t, config::InboundConfig const&, config::Config const&, std::uint64_t = 1) -> std::expected<void, std::string>;
        auto configure_endpoint(config::NamedEndpoint const&, config::Config const&) -> std::expected<void, std::string>;
        auto start(std::size_t, relay::Server&) -> std::expected<std::string, std::string>;
        auto start_endpoints(std::shared_ptr<relay::Server>) -> std::expected<std::vector<std::string>, std::string>;
        [[nodiscard]] auto has_endpoints() const noexcept -> bool { return !endpoint_tuns_.empty(); }
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t { return endpoint_tuns_.size(); }
        [[nodiscard]] auto endpoint_healthy(std::size_t idx) const noexcept -> bool;
        [[nodiscard]] auto endpoint_device_name(std::size_t idx) const -> std::string;
        auto request_memory_reclaim(std::uint8_t level) noexcept -> void;
        auto request_network_change(std::shared_ptr<platform::network::Snapshot const> const& previous,
            std::shared_ptr<platform::network::Snapshot const> const& current) noexcept -> void;
        [[nodiscard]] auto queue_outbound_probe(std::size_t,std::shared_ptr<relay::OutboundProbe>) -> bool;
        auto healthy() const noexcept -> bool;
        auto owns_dns_listener() const noexcept -> bool {
            return std::ranges::any_of(entries_,[](auto const& entry) {return entry && !entry->config.dns_listener_address.empty();});
        }
        auto failure() const -> std::optional<std::string>;
        auto begin_drain() noexcept -> void;
        [[nodiscard]] auto drained() const noexcept -> bool;
        auto stop() noexcept -> void;
    };
}
