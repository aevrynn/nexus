module;
#include "../../../../include/nexus/protocol_control.h"
#include "../../../../include/nexus/protocol_services.h"
export module cli.proxy_services;
import std;
import capy;
import config;
import corosio;
import functional;
import logging;
import logging.cli;
import platform.ip_address;
import relay.plugin;
import utility;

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

    private:
        template<class T>
        static auto destroy(void* data) noexcept -> void { delete static_cast<T*>(data); }

    public:
        template<class T>
        static auto create(std::unique_ptr<T> owned, ServiceTickFn tick_fn = nullptr) noexcept -> ServiceHandle {
            return ServiceHandle{std::unique_ptr<void, Deleter>{owned.release(), destroy<T>}, tick_fn};
        }

        template<class T>
        [[nodiscard]] auto get_if(this ServiceHandle const& self) noexcept -> T const* {
            return self.state.get_deleter() == destroy<T> ? static_cast<T const*>(self.state.get()) : nullptr;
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

    struct ServiceHooks {
        WatchdogHooks watchdog;
        AcmeHooks acme;
        corosio::io_context* executor{};
        bool defer_admission{};
    };

    // On hosts without a retained generation, keep the parsed service
    // settings alive only through synchronous configuration and start.
    struct StartupServices {
        config::ServicesConfig settings;
        explicit StartupServices(config::ServicesConfig&& value) : settings(std::move(value)) {}
        StartupServices(StartupServices const&) = delete;
        auto operator=(StartupServices const&) -> StartupServices& = delete;
        ~StartupServices() {
            if (settings.tor) {
                utility::secure_zero(std::span{settings.tor->control_password});
                utility::secure_zero(std::span{settings.tor->cookie_hex});
            }
            for (auto& service : settings.plugins) utility::secure_zero(std::span{service.spec.options});
        }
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

    enum class ServiceAction : std::uint32_t {
        query_status = NX_CONTROL_QUERY_STATUS,
        refresh_identity = NX_CONTROL_REFRESH_IDENTITY
    };
    struct ServiceCommand {
        ServiceAction action;
        std::string key;
    };
    struct ServiceStatus {
        std::uint32_t code;
        std::optional<std::uint32_t> progress;
    };

    using ListenerMetrics = nx_service_metrics;
    struct ListenerInfo {
        std::uint16_t stream_port{}, datagram_port{};
        std::vector<std::uint8_t> public_key;
    };

    class OptionalServicesRuntime {
        std::vector<ServiceHandle> services_;
        std::unique_ptr<corosio::io_context> listener_io_;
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
        [[nodiscard]] auto acme_control(std::span<std::string_view const> args, std::string_view control_socket)
            -> std::expected<std::string, std::string>;
        [[nodiscard]] auto control_service(corosio::io_context& io, std::string_view name, ServiceCommand command) const
            -> capy::task<std::expected<ServiceStatus, std::string>>;
        [[nodiscard]] auto listener_executor(this OptionalServicesRuntime const& self) noexcept
            -> corosio::io_context* { return self.listener_io_.get(); }
        [[nodiscard]] auto listener_info(this OptionalServicesRuntime const& self, std::string_view name)
            noexcept -> ListenerInfo const*;
        [[nodiscard]] auto listener_metrics(this OptionalServicesRuntime const& self, std::string_view name)
            noexcept -> std::optional<ListenerMetrics>;
        auto push_handle(ServiceHandle handle) -> void { services_.push_back(std::move(handle)); }
        auto poll(std::uint64_t now_ms, logging::Runtime&) noexcept -> void;
        auto publish_listeners(this OptionalServicesRuntime& self) -> void;
        auto network_changed(this OptionalServicesRuntime& self) noexcept -> void;
        auto stop() noexcept -> void;
        [[nodiscard]] auto active_count() const noexcept -> std::size_t { return services_.size(); }
    };

    auto init_watchdog_service(config::MemoryWatchdogConfig const&, logging::Runtime&, WatchdogHooks hooks = {})
        -> std::expected<ServiceHandle, std::string>;
    auto init_sni_demux_service(config::SniDemuxConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    [[nodiscard]] auto acme_cache_dir(std::string_view root, std::string_view socket, std::string_view domain) -> std::string;
    auto init_acme_consumer(config::AcmeServiceConfig const&, logging::Runtime&, AcmeHooks hooks = {})
        -> std::expected<ServiceHandle, std::string>;
    using DnsChallengePublisher = functional::function_ref<bool(std::string_view, std::string_view)>;
    auto renew_acme_service(ServiceHandle&, std::stop_token, std::optional<DnsChallengePublisher> = {})
        -> std::expected<void, std::string>;
    auto init_acme_service(config::AcmeServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    auto init_tailscale_certificate_provider(config::CertificateProviderConfig const&, logging::Runtime&,
        std::shared_ptr<void> shared_credential = {}) -> std::expected<ServiceHandle, std::string>;
    auto init_reverse_tunnel_service(config::ReverseTunnelServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    auto init_bridge_service(config::BridgeServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    auto init_bridge_service_with_fds(config::BridgeServiceConfig const&, int tun_fd, int phys_fd, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string>;
    auto init_tor_service(config::TorServiceConfig const&, logging::Runtime&)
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
    [[nodiscard]] auto reverse_tunnel_control_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto reverse_tunnel_expose_port(ServiceHandle const&) noexcept -> std::uint16_t;
    [[nodiscard]] auto bridge_stats(ServiceHandle const&) noexcept -> BridgeStatsSnapshot;
}

namespace cli::svc_detail {
    struct PluginServiceState {
        relay::plugin::Handle profile;
        logging::Runtime& logs;
        std::string name;
        bool active = false;
        ServiceHandle listener;
        ListenerInfo info;
        void (*activate)(void*){};
        void (*cancel)(void*, bool restart) noexcept{};
        nx_control_v1 const* control{};
        std::stop_source stopping{std::nostopstate};

        ~PluginServiceState();
        static auto known_peer(void*, nx_option_text, std::uint8_t const*, std::size_t) noexcept -> int;
        static auto emit(void*, std::uint32_t level, std::uint32_t code, std::uint64_t value) noexcept -> void;
        static auto poll(void*, std::uint64_t now, logging::Runtime&) noexcept -> void;
        [[nodiscard]] auto attach_listener(this PluginServiceState& self, corosio::io_context& io) -> std::expected<void, std::string>;
    };

    [[nodiscard]] auto start_plugin_service(relay::plugin::Handle, logging::Runtime&, std::string name,
                                           corosio::io_context* io = nullptr)
        -> std::expected<ServiceHandle, std::string>;
}
