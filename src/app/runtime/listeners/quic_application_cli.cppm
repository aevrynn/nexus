export module cli.quic_application;
import std;
import config;
import relay;
import relay.quic_application_host;
import cli.cert_reloader;
import logging.cli;

export namespace cli::quic_application {
    class Runtime {
        struct Listener {
            relay::quic_app::ServerProfile profile;
            std::array<std::uint8_t, 16> address{};
            std::unique_ptr<relay::quic_app::Host> host;
        };
        std::vector<std::unique_ptr<Listener>> listeners_;
        std::optional<std::string> failure_;
    public:
        Runtime() = default;
        Runtime(Runtime const&) = delete;
        auto operator=(Runtime const&) -> Runtime& = delete;
        ~Runtime();
        auto resize(std::size_t count) -> void { listeners_.resize(count); }
        auto configure(std::size_t, config::InboundConfig const&, std::shared_ptr<void> const& = {},
                       cli::CertReloaderHub* = nullptr, logging::Runtime const* = nullptr)
            -> std::expected<void, std::string>;
        auto start(std::size_t, relay::Server&, std::uint16_t, bool, unsigned)
            -> std::expected<std::uint16_t, std::string>;
        auto healthy() const noexcept -> bool;
        [[nodiscard]] auto queue_outbound_probe(std::size_t, std::shared_ptr<relay::OutboundProbe>) -> bool;
        auto failure() const -> std::optional<std::string>;
        auto stop() noexcept -> void;
    };
}
