export module cli.quic_application;
import std;
import config;
import relay;
import cli.cert_reloader;
import logging.cli;
export namespace cli::quic_application {
    class Runtime {
    public:
        auto resize(std::size_t) noexcept -> void {}
        auto configure(std::size_t,config::InboundConfig const& entry,
            cli::CertReloaderHub* =nullptr,logging::Runtime const* =nullptr) -> std::expected<void,std::string> {
            if(entry.quic_app || entry.http3_datagrams)return std::unexpected("QUIC application transport is unavailable in this build");return {};
        }
        auto start(std::size_t,relay::Server&,std::uint16_t,bool,unsigned) -> std::expected<std::uint16_t,std::string> {
            return std::unexpected("QUIC application transport is unavailable in this build");
        }
        auto configure_endpoint(std::string_view, config::Http3ServerEndpoint const&,
            CertReloaderHub* = nullptr, logging::Runtime const* = nullptr)
            -> std::expected<std::size_t, std::string> {
            return std::unexpected("HTTP/3 tunnel endpoint is unavailable in this build");
        }
        auto start_endpoints(std::shared_ptr<relay::Server>, unsigned)
            -> std::expected<std::vector<std::uint16_t>, std::string> { return {}; }
        auto has_endpoints() const noexcept -> bool { return false; }
        auto endpoint_count() const noexcept -> std::size_t { return 0; }
        auto endpoint_bound_port(std::size_t) const noexcept -> std::uint16_t { return 0; }
        auto endpoint_device_name(std::size_t) const -> std::string { return {}; }
        auto endpoint_healthy(std::size_t) const noexcept -> bool { return false; }
        auto healthy()const noexcept -> bool {return true;}
        [[nodiscard]] auto queue_outbound_probe(std::size_t,std::shared_ptr<relay::OutboundProbe>) noexcept -> bool {return false;}
        auto failure()const ->std::optional<std::string>{return {};}
        auto stop()noexcept ->void {}
    };
}
