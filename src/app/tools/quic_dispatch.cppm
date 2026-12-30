// Only lifecycle and control calls cross this boundary. Each module owns its
// workers, credentials and per-packet processing for the listener's lifetime.
export module cli.quic_dispatch;
import std;
import config;
import relay;
import relay.module_loader;
import cli.cert_reloader;
import logging.cli;

export namespace cli::quic_dispatch {
    using Configured = std::expected<void, std::string>;
    using Bound = std::expected<std::uint16_t, std::string>;
    using EndpointIndex = std::expected<std::size_t, std::string>;
    using Ports = std::expected<std::vector<std::uint16_t>, std::string>;

    struct Listener {
        virtual ~Listener() = default;
        virtual auto configure(std::size_t, config::InboundConfig const&, std::shared_ptr<void> const&,
                               CertReloaderHub*, logging::Runtime const*) -> Configured = 0;
        virtual auto start(std::size_t, relay::Server&, std::uint16_t, bool, unsigned) -> Bound = 0;
        virtual auto queue_outbound_probe(std::size_t, std::shared_ptr<relay::OutboundProbe>) -> bool = 0;
        virtual auto healthy() const noexcept -> bool = 0;
        virtual auto failure() const -> std::optional<std::string> = 0;
        virtual auto stop() noexcept -> void = 0;
    };
    struct Server : Listener {
        virtual auto configure_endpoint(std::string_view, config::MasqueServerEndpoint const&,
            std::shared_ptr<void> const&, CertReloaderHub*, logging::Runtime const*) -> EndpointIndex = 0;
        virtual auto start_endpoints(std::shared_ptr<relay::Server>, unsigned) -> Ports = 0;
        virtual auto endpoint_count() const noexcept -> std::size_t = 0;
        virtual auto endpoint_bound_port(std::size_t) const noexcept -> std::uint16_t = 0;
        virtual auto endpoint_device_name(std::size_t) const -> std::string = 0;
        virtual auto endpoint_healthy(std::size_t) const noexcept -> bool = 0;
    };

    template<class Runtime, class Base = Listener>
    struct Adapter : Base {
        Runtime runtime;
        template<class... Args>
        explicit Adapter(std::size_t count, Args... args) : runtime(args...) { runtime.resize(count); }
        auto configure(std::size_t index, config::InboundConfig const& entry, std::shared_ptr<void> const& credential,
                       CertReloaderHub* hub, logging::Runtime const* logs) -> Configured override {
            return runtime.configure(index, entry, credential, hub, logs);
        }
        auto start(std::size_t index, relay::Server& server, std::uint16_t port, bool ipv6, unsigned workers) -> Bound override {
            if constexpr (std::same_as<Base, Server>) return runtime.start(index, server, port, workers);
            else return runtime.start(index, server, port, ipv6, workers);
        }
        auto queue_outbound_probe(std::size_t index, std::shared_ptr<relay::OutboundProbe> probe) -> bool override {
            return runtime.queue_outbound_probe(index, std::move(probe));
        }
        auto healthy() const noexcept -> bool override { return runtime.healthy(); }
        auto failure() const -> std::optional<std::string> override { return runtime.failure(); }
        auto stop() noexcept -> void override { runtime.stop(); }
    };

    enum class Protocol { tuic, hysteria2, masque };

    template<Protocol Kind>
    class Dispatch {
        using Base = std::conditional_t<Kind == Protocol::masque, Server, Listener>;
        using Factory = std::unique_ptr<Base>(std::size_t);
        std::size_t count_ = 0;
    protected:
        std::unique_ptr<Base> runtime_;
        auto load() -> Configured {
            if (runtime_) return {};
            static auto const factory = [] {
                if constexpr (Kind == Protocol::tuic)
                    return relay::module_entry<Factory, "tuic">("nx_tuic_inbound");
                else if constexpr (Kind == Protocol::hysteria2)
                    return relay::module_entry<Factory, "hysteria2">("nx_hysteria2_inbound");
                else return relay::module_entry<Factory, "masque">("nx_masque_inbound");
            }();
            if (!factory) return std::unexpected(factory.error());
            runtime_ = (*factory)(count_);
            return {};
        }
    public:
        auto resize(std::size_t count) noexcept -> void { count_ = count; }
        auto configure(std::size_t index, config::InboundConfig const& entry, std::shared_ptr<void> const& credential,
                       CertReloaderHub* hub, logging::Runtime const* logs) -> Configured {
            if (auto ok = load(); !ok) return ok;
            return runtime_->configure(index, entry, credential, hub, logs);
        }
        auto start(std::size_t index, relay::Server& server, std::uint16_t port, bool ipv6, unsigned workers) -> Bound {
            if (!runtime_) return std::unexpected("QUIC listener was not configured");
            return runtime_->start(index, server, port, ipv6, workers);
        }
        auto queue_outbound_probe(std::size_t index, std::shared_ptr<relay::OutboundProbe> probe) -> bool {
            return runtime_ && runtime_->queue_outbound_probe(index, std::move(probe));
        }
        auto healthy() const noexcept -> bool { return !runtime_ || runtime_->healthy(); }
        auto failure() const -> std::optional<std::string> { return runtime_ ? runtime_->failure() : std::nullopt; }
        auto stop() noexcept -> void { if (runtime_) runtime_->stop(); }
    };

    class Masque : public Dispatch<Protocol::masque> {
    public:
        explicit Masque(bool) noexcept {}
        auto start(std::size_t index, relay::Server& server, std::uint16_t port, unsigned workers) -> Bound {
            return Dispatch::start(index, server, port, false, workers);
        }
        auto configure_endpoint(std::string_view name, config::MasqueServerEndpoint const& ep,
            std::shared_ptr<void> const& credential, CertReloaderHub* hub, logging::Runtime const* logs) -> EndpointIndex {
            if (auto ok = load(); !ok) return std::unexpected(ok.error());
            return runtime_->configure_endpoint(name, ep, credential, hub, logs);
        }
        auto start_endpoints(std::shared_ptr<relay::Server> server, unsigned workers) -> Ports {
            if (!runtime_) return {};
            return runtime_->start_endpoints(std::move(server), workers);
        }
        auto has_endpoints() const noexcept -> bool { return endpoint_count() != 0; }
        auto endpoint_count() const noexcept -> std::size_t { return runtime_ ? runtime_->endpoint_count() : 0; }
        auto endpoint_bound_port(std::size_t i) const noexcept -> std::uint16_t { return runtime_ ? runtime_->endpoint_bound_port(i) : 0; }
        auto endpoint_device_name(std::size_t i) const -> std::string { return runtime_ ? runtime_->endpoint_device_name(i) : std::string{}; }
        auto endpoint_healthy(std::size_t i) const noexcept -> bool { return runtime_ && runtime_->endpoint_healthy(i); }
    };
}
