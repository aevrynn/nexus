export module cli.quic_application;
import std;
import config;
import corosio;
import relay;
import relay.quic_application_host;
import cli.cert_reloader;
import logging.cli;
#ifdef NEXUS_ENABLE_MASQUE
import cli.http3_listener_profile;
export import cli.http3_listener_ip;
#endif

export namespace cli::quic_application {
    class Runtime {
#ifdef NEXUS_ENABLE_MASQUE
        std::vector<std::unique_ptr<Http3Profile>> http3_endpoints_;
#endif
        struct Listener {
            std::optional<relay::quic_app::ServerProfile> profile;
#ifdef NEXUS_ENABLE_MASQUE
            std::unique_ptr<Http3Profile> http3;
#endif
            std::array<std::uint8_t, 16> address{};
            std::unique_ptr<relay::quic_app::Host> host;
        };
        std::vector<std::unique_ptr<Listener>> listeners_;
        std::optional<std::string> failure_;
        static auto local_endpoint(std::array<std::uint8_t, 16> const&, std::uint16_t, bool)
            -> corosio::endpoint;
#ifdef NEXUS_ENABLE_MASQUE
        static auto configure_http3(Listener&, config::Http3ListenerPlan const&,
            CertReloaderHub*, logging::Runtime const*) -> std::expected<void, std::string>;
        static auto start_http3(Http3Profile&, relay::Server&, corosio::endpoint, unsigned)
            -> std::expected<std::uint16_t, std::string>;
        static auto stop_http3(Http3Profile&) noexcept -> void;
#endif
    public:
        Runtime() = default;
        Runtime(Runtime const&) = delete;
        auto operator=(Runtime const&) -> Runtime& = delete;
        ~Runtime();
        auto resize(std::size_t count) -> void { listeners_.resize(count); }
        auto configure(std::size_t, config::InboundConfig const&,
                       cli::CertReloaderHub* = nullptr, logging::Runtime const* = nullptr)
            -> std::expected<void, std::string>;
        auto start(std::size_t, relay::Server&, std::uint16_t, bool, unsigned)
            -> std::expected<std::uint16_t, std::string>;
        auto configure_endpoint(std::string_view, config::Http3ServerEndpoint const&,
            CertReloaderHub* = nullptr, logging::Runtime const* = nullptr
#ifdef NEXUS_ENABLE_MASQUE
            , std::shared_ptr<Http3UserspacePortHooks> = {}
#endif
            ) -> std::expected<std::size_t, std::string>;
        auto start_endpoints(std::shared_ptr<relay::Server>, unsigned)
            -> std::expected<std::vector<std::uint16_t>, std::string>;
        [[nodiscard]] auto has_endpoints() const noexcept -> bool { return endpoint_count() != 0; }
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t;
        [[nodiscard]] auto endpoint_bound_port(std::size_t) const noexcept -> std::uint16_t;
        [[nodiscard]] auto endpoint_device_name(std::size_t) const -> std::string;
        [[nodiscard]] auto endpoint_healthy(std::size_t) const noexcept -> bool;
        auto healthy() const noexcept -> bool;
        [[nodiscard]] auto queue_outbound_probe(std::size_t, std::shared_ptr<relay::OutboundProbe>) -> bool;
        auto failure() const -> std::optional<std::string>;
        auto stop() noexcept -> void;
    };
}
