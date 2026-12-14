export module cli.masque_enabled;
import std;
import config;
import relay;
import cli.cert_reloader;
import logging.cli;
export namespace cli::masque_enabled {
    class Runtime {
    public:
        explicit Runtime(bool) noexcept {}
        auto resize(std::size_t) noexcept -> void {}
        auto configure(std::size_t,config::InboundConfig const& entry,std::shared_ptr<void> const& ={},
            cli::CertReloaderHub* =nullptr,logging::Runtime const* =nullptr) -> std::expected<void,std::string> {
            if(entry.masque)return std::unexpected("MASQUE is unavailable in this build");return {};
        }
        auto configure_endpoint(std::string_view,config::MasqueServerEndpoint const&,std::shared_ptr<void> const& ={},
            cli::CertReloaderHub* =nullptr,logging::Runtime const* =nullptr) -> std::expected<std::size_t,std::string> {
            return std::unexpected("MASQUE server endpoint is unavailable in this build");
        }
        auto start(std::size_t,relay::Server&,std::uint16_t,unsigned) -> std::expected<std::uint16_t,std::string> {return std::unexpected("MASQUE is unavailable in this build");}
        auto start_endpoints(std::shared_ptr<relay::Server>,unsigned) -> std::expected<std::vector<std::uint16_t>,std::string> {return {};}
        [[nodiscard]] auto has_endpoints() const noexcept -> bool {return false;}
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t {return 0;}
        [[nodiscard]] auto endpoint_bound_port(std::size_t) const noexcept -> std::uint16_t {return 0;}
        [[nodiscard]] auto endpoint_device_name(std::size_t) const -> std::string {return {};}
        [[nodiscard]] auto endpoint_healthy(std::size_t) const noexcept -> bool {return false;}
        [[nodiscard]] auto queue_outbound_probe(std::size_t,std::shared_ptr<relay::OutboundProbe>) noexcept -> bool {return false;}
        auto healthy() const noexcept -> bool {return true;}
        auto failure() const -> std::optional<std::string> {return {};}
        auto stop() noexcept -> void {}
    };
}
