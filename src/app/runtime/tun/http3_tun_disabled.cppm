export module cli.http3_tun;
import std;
import config;
import relay;

export namespace cli::tun_enabled {
    class Http3TunHost {
    public:
        Http3TunHost(config::Http3ClientEndpoint const&, std::optional<std::string>) {}
        ~Http3TunHost() = default;
        Http3TunHost(Http3TunHost const&) = delete;
        auto operator=(Http3TunHost const&) -> Http3TunHost& = delete;
        auto start(std::shared_ptr<relay::Server>) -> std::expected<std::string, std::string> {
            return std::unexpected("HTTP/3 system TUN endpoint is unavailable in this build");
        }
        auto healthy() const noexcept -> bool { return true; }
        [[nodiscard]] auto device_name() const -> std::string { return {}; }
        auto failure() const -> std::optional<std::string> { return {}; }
        auto stop() noexcept -> void {}
    };
}
