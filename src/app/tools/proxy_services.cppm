export module cli.proxy_services;
import std;
import config;
import corosio;
import functional;
import logging;
import logging.cli;
import platform.ip_address;

export namespace cli::svc_detail {
    [[nodiscard]] inline auto parse_ip_ep(std::string_view host, std::uint16_t port, std::string_view err_prefix)
        -> std::expected<corosio::endpoint, std::string> {
        auto ip = platform::parse_ip_address(host);
        if (!ip) return std::unexpected(std::string(err_prefix) + std::string(host));
        if (ip->size == 4) {
            corosio::ipv4_address::bytes_type b{};
            std::copy_n(ip->bytes.begin(), 4, b.begin());
            return corosio::endpoint(corosio::ipv4_address(b), port);
        }
        return corosio::endpoint(corosio::ipv6_address(ip->bytes), port);
    }
}

namespace cli::cert_provider_detail {
    struct IssuedCertBundle {
        std::string cert_pem;
        std::string key_pem;
        std::int64_t not_before_epoch = 0;
        std::int64_t not_after_epoch = 0;
        std::vector<std::string> domains;
    };
    auto make_credential_erased() -> std::shared_ptr<void>;
    auto validate_credential_pem(std::string_view cert_pem, std::string_view key_pem)
        -> std::expected<void, std::string>;
    auto update_credential_pem(std::shared_ptr<void> const&, std::string_view cert_pem, std::string_view key_pem)
        -> std::expected<std::uint64_t, std::string>;
    auto credential_generation(std::shared_ptr<void> const&) noexcept -> std::uint64_t;
    auto load_persisted_cert_bundle(std::string_view dir) -> std::optional<IssuedCertBundle>;
    auto save_persisted_cert_bundle(std::string_view dir, IssuedCertBundle const& bundle)
        -> std::expected<void, std::string>;
    auto issue_dns01_cert_bundle(
        std::string_view directory_url, std::string_view state_dir, std::string_view ca_file,
        std::vector<std::string> const& domains, std::int64_t renew_before_seconds,
        functional::function_ref<bool(std::string_view domain, std::string_view txt)> publish_dns01,
        std::stop_token stop) -> std::expected<IssuedCertBundle, std::string>;
}

export namespace cli {
    using ServiceTickFn = void (*)(void*, std::uint64_t, logging::Runtime&) noexcept;

    struct ServiceHandle {
        using Deleter = void (*)(void*) noexcept;
        std::unique_ptr<void, Deleter> state{nullptr, +[](void*) noexcept {}};
        ServiceTickFn tick = nullptr;

        ServiceHandle() = default;
        ServiceHandle(std::unique_ptr<void, Deleter> s, ServiceTickFn t = nullptr) noexcept
            : state(std::move(s)), tick(t) {}
        ~ServiceHandle() = default;
        ServiceHandle(ServiceHandle const&) = delete;
        auto operator=(ServiceHandle const&) -> ServiceHandle& = delete;
        ServiceHandle(ServiceHandle&&) noexcept = default;
        auto operator=(ServiceHandle&&) noexcept -> ServiceHandle& = default;

        template<class T>
        static auto create(std::unique_ptr<T> owned, ServiceTickFn tick_fn = nullptr) noexcept -> ServiceHandle {
            return ServiceHandle{
                std::unique_ptr<void, Deleter>{owned.release(), +[](void* p) noexcept { delete static_cast<T*>(p); }},
                tick_fn};
        }
    };

    struct WatchdogHooks {
        std::shared_ptr<std::atomic_bool> shed_new_sessions;
        functional::move_only_function<void(std::uint8_t) noexcept> on_reclaim;
    };

    struct AcmeHooks {
        functional::move_only_function<void(std::string_view cert_pem, std::string_view key_pem) noexcept> on_credential_updated;
        std::shared_ptr<void> shared_credential{};
    };

    struct TorHooks {
        functional::move_only_function<std::expected<std::size_t, std::string>(config::TorServiceConfig const&)> register_outbound;
    };

    struct ServiceHooks {
        WatchdogHooks watchdog;
        AcmeHooks acme;
        TorHooks tor;
    };

    struct BridgeStatsSnapshot {
        std::uint64_t forwarded_v4 = 0;
        std::uint64_t forwarded_v6 = 0;
        std::uint64_t dropped_ttl = 0;
        std::uint64_t dropped_mtu = 0;
        std::uint64_t dropped_loop = 0;
        std::uint64_t dropped_filtered = 0;
        std::uint64_t dropped_tx = 0;
    };

    // Scoped named certificate-provider registry bridging Tailscale/ACME providers to TLS listeners.
    class CertificateProviderScope {
        std::vector<std::pair<std::string, std::shared_ptr<void>>> owned_;
    public:
        CertificateProviderScope() = default;
        ~CertificateProviderScope() { clear(); }
        CertificateProviderScope(CertificateProviderScope const&) = delete;
        auto operator=(CertificateProviderScope const&) -> CertificateProviderScope& = delete;
        CertificateProviderScope(CertificateProviderScope&&) noexcept = default;
        auto operator=(CertificateProviderScope&&) noexcept -> CertificateProviderScope& = default;

        [[nodiscard]] auto prepare(std::span<config::CertificateProviderConfig const> providers)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto find(std::string_view name) const -> std::shared_ptr<void>;
        auto clear() noexcept -> void;
    };

    [[nodiscard]] auto resolve_certificate_provider(std::string_view name,
        std::shared_ptr<void> const& acme_credential = {}) -> std::shared_ptr<void>;

    class OptionalServicesRuntime {
        std::vector<ServiceHandle> services_;
    public:
        OptionalServicesRuntime() = default;
        ~OptionalServicesRuntime() { stop(); }
        OptionalServicesRuntime(OptionalServicesRuntime const&) = delete;
        auto operator=(OptionalServicesRuntime const&) -> OptionalServicesRuntime& = delete;
        OptionalServicesRuntime(OptionalServicesRuntime&&) noexcept = default;
        auto operator=(OptionalServicesRuntime&&) noexcept -> OptionalServicesRuntime& = default;

        [[nodiscard, gnu::cold]] auto start(config::ServicesConfig const&, logging::Runtime&, ServiceHooks hooks = {})
            -> std::expected<void, std::string>;
        [[nodiscard]] auto start_certificate_providers(
            std::span<config::CertificateProviderConfig const> providers,
            CertificateProviderScope const& scope,
            logging::Runtime&) -> std::expected<void, std::string>;
        auto push_handle(ServiceHandle handle) -> void { services_.push_back(std::move(handle)); }
        auto poll(std::uint64_t now_ms, logging::Runtime&) noexcept -> void;
        auto stop() noexcept -> void;
        [[nodiscard]] auto active_count() const noexcept -> std::size_t { return services_.size(); }
    };

    auto init_watchdog_service(config::MemoryWatchdogConfig const&, logging::Runtime&, WatchdogHooks hooks = {})
        -> std::expected<ServiceHandle, std::string>;
    auto init_sni_demux_service(config::SniDemuxConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    auto init_acme_service(config::AcmeServiceConfig const&, logging::Runtime&, AcmeHooks hooks = {})
        -> std::expected<ServiceHandle, std::string>;
    auto init_tailscale_certificate_provider(config::CertificateProviderConfig const&, logging::Runtime&,
        std::shared_ptr<void> shared_credential = {}) -> std::expected<ServiceHandle, std::string>;
    auto init_reverse_tunnel_service(config::ReverseTunnelServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    auto init_bridge_service(config::BridgeServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    auto init_bridge_service_with_fds(config::BridgeServiceConfig const&, int tun_fd, int phys_fd, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    auto init_tor_service(config::TorServiceConfig const&, logging::Runtime&, TorHooks hooks = {})
        -> std::expected<ServiceHandle, std::string>;
    auto init_derp_server_service(config::DerpServerServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;

    // Runtime inspection & control hooks for active service handles.
    [[nodiscard]] auto sni_demux_bound_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto acme_http01_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto acme_alpn01_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto acme_credential_generation(ServiceHandle const&) noexcept -> std::uint64_t;
    [[nodiscard]] auto acme_has_valid_credential(ServiceHandle const&) noexcept -> bool;
    [[nodiscard]] auto acme_dns01_record(ServiceHandle const&, std::string_view domain) -> std::optional<std::string>;
    [[nodiscard]] auto tailscale_cert_provider_generation(ServiceHandle const&) noexcept -> std::uint64_t;
    [[nodiscard]] auto tailscale_cert_provider_domains(ServiceHandle const&) -> std::vector<std::string>;
    [[nodiscard]] auto tailscale_cert_provider_install_pem(
        ServiceHandle&, std::string_view domain, std::string_view cert_pem, std::string_view key_pem,
        std::int64_t not_before_epoch, std::int64_t not_after_epoch) -> std::expected<std::uint64_t, std::string>;
    auto tailscale_cert_provider_set_dns01(
        ServiceHandle&, std::string_view domain, std::string_view txt_value,
        std::chrono::steady_clock::time_point deadline,
        functional::move_only_function<void(std::expected<void, std::string>)> done) -> void;
    auto tailscale_cert_provider_configure_acme(
        ServiceHandle&, std::string directory_url, std::string ca_file = {},
        std::int64_t renew_before_seconds = 30 * 24 * 3600) -> void;
    [[nodiscard]] auto tor_signal_newnym(ServiceHandle&) -> std::expected<void, std::string>;
    [[nodiscard]] auto tor_query_bootstrap(ServiceHandle&) -> std::expected<int, std::string>;
    [[nodiscard]] auto derp_bound_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto derp_stun_bound_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto derp_public_key(ServiceHandle const&) noexcept -> std::array<std::uint8_t, 32>;
    [[nodiscard]] auto reverse_tunnel_control_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto reverse_tunnel_expose_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto bridge_stats(ServiceHandle const&) noexcept -> BridgeStatsSnapshot;
}
