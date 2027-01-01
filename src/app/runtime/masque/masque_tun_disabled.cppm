export module cli.masque_tun;
import std;
import config;
import relay;

export namespace cli::tun_enabled {
    class MasqueTunHost {
    public:
        MasqueTunHost(config::Http3ClientEndpoint const&, std::optional<std::string>) {}
        ~MasqueTunHost() = default;
        MasqueTunHost(MasqueTunHost const&) = delete;
        auto operator=(MasqueTunHost const&) -> MasqueTunHost& = delete;
        auto start(relay::Server&) -> std::expected<std::string, std::string> {
            return std::unexpected("MASQUE CONNECT-IP endpoint is unavailable in this build");
        }
        auto start(std::shared_ptr<relay::Server>) -> std::expected<std::string, std::string> {
            return std::unexpected("MASQUE CONNECT-IP endpoint is unavailable in this build");
        }
        auto healthy() const noexcept -> bool { return true; }
        [[nodiscard]] auto device_name() const -> std::string { return {}; }
        auto failure() const -> std::optional<std::string> { return {}; }
        auto stop() noexcept -> void {}
    };
}
