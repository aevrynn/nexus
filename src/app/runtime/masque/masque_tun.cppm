export module cli.masque_tun;
import std;
import capy;
import config;
import corosio;
import relay.http3_datagrams.client;
import packet.tun_network_plan;
import quic.ech_config;
import relay;

namespace cli::tun_enabled {
    struct MasqueTunBridgeOps;
}

export namespace cli::tun_enabled {
    class MasqueTunHost {
        friend struct MasqueTunBridgeOps;

        config::TunInbound options_;
        config::Http3TunnelPlan outbound_;
        std::optional<std::string> lower_host_;
        std::optional<std::string> config_error_;
        std::vector<std::string> static_local_addresses_;
        std::unique_ptr<relay::http3_datagrams::ClientProfile> profile_;
        std::optional<quic::EchConfig> ech_;
        std::vector<packet::TunCidr> routes_;
        std::array<packet::TunCidr, 2> outer_hosts_{};
        std::size_t outer_count_ = 0;
        corosio::endpoint peer_;
        corosio::io_context* active_context_ = nullptr;
        std::shared_ptr<relay::Server> accounting_owner_;
        std::unique_ptr<relay::Server> routing_;
        std::jthread worker_;
        mutable std::mutex mutex_;
        std::condition_variable stop_cv_;
        std::optional<std::string> error_;
        std::string live_device_name_;
        std::atomic_bool stopped_{false}, failed_{false};

        [[nodiscard]] auto use_detour() const noexcept -> bool;
        auto fail(std::string reason) -> void;
        auto prepare() -> std::expected<void, std::string>;
        auto drive_direct(corosio::io_context& context, relay::Server& server,
            std::chrono::steady_clock::time_point deadline) -> capy::task<>;
        auto drive_detour(relay::Server& server, std::chrono::steady_clock::time_point deadline) -> capy::task<>;
        auto run(relay::Server& server) -> void;
    public:
        MasqueTunHost(config::Http3ClientEndpoint const& endpoint, std::optional<std::string> lower_host);
        ~MasqueTunHost();
        MasqueTunHost(MasqueTunHost const&) = delete;
        auto operator=(MasqueTunHost const&) -> MasqueTunHost& = delete;
        auto start(relay::Server&) -> std::expected<std::string, std::string>;
        auto start(std::shared_ptr<relay::Server>) -> std::expected<std::string, std::string>;
        auto healthy() const noexcept -> bool;
        [[nodiscard]] auto device_name() const -> std::string;
        auto failure() const -> std::optional<std::string>;
        auto stop() noexcept -> void;
    };
}
