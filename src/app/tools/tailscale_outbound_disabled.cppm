export module cli.tailscale_outbound;
import std;
import cli.tailscale_endpoint;
import config;
import functional;
import platform.ip_address;
import relay;
import utility;

export namespace cli::tailscale_outbound {
    using SystemService = tailscale_endpoint::SystemService;

    struct ScopedDetourSlot {
        auto publish(relay::SharedOutboundsHandle) noexcept -> void {}
    };

    inline auto prepare_one(relay::Server&, config::TailscaleEndpoint const&, std::string_view,
                            config::DnsRouting const* = nullptr, std::uint64_t = 0)
        -> std::expected<void, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }

    [[nodiscard]] inline auto make_system_service(config::TailscaleEndpoint const&, std::string_view,
                                                  config::DnsRouting const* = nullptr,
                                                  std::uint64_t = 0,
                                                  std::shared_ptr<relay::Server> = {})
        -> std::expected<SystemService, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }

    enum class DnsAction : std::uint8_t { not_ready, answer_local, nxdomain, forward, no_default_resolvers };

    struct DnsUpstreamEndpoint {
        platform::IpAddress address{};
        std::uint16_t port = 53;
    };

    struct DnsForwardStep {
        std::string query_name;
        std::vector<DnsUpstreamEndpoint> upstreams;
        bool is_default_resolver = false;
    };

    struct DnsQueryPlan {
        DnsAction action = DnsAction::not_ready;
        bool system_mode = false;
        std::string system_tun_interface;
        std::string canonical_qname;
        std::vector<std::array<std::uint8_t, 4>> ipv4;
        std::vector<std::array<std::uint8_t, 16>> ipv6;
        std::vector<std::string> ptr_targets;
        std::vector<DnsForwardStep> forwards;
        std::uint32_t ttl_s = 600;
    };

    struct DnsMetadata {
        std::vector<std::string> server_addresses;
        std::vector<std::string> search_domains;
    };

    struct CertPem {
        std::string cert_pem;
        std::string key_pem;
        std::int64_t not_before_epoch = 0;
        std::int64_t not_after_epoch = 0;
        std::vector<std::string> domains;

        CertPem() = default;
        CertPem(CertPem const&) = default;
        auto operator=(CertPem const& other) -> CertPem& {
            if (this != &other) {
                cleanse();
                cert_pem = other.cert_pem;
                key_pem = other.key_pem;
                not_before_epoch = other.not_before_epoch;
                not_after_epoch = other.not_after_epoch;
                domains = other.domains;
            }
            return *this;
        }
        CertPem(CertPem&& other) noexcept
            : cert_pem(std::move(other.cert_pem)),
              key_pem(std::move(other.key_pem)),
              not_before_epoch(other.not_before_epoch),
              not_after_epoch(other.not_after_epoch),
              domains(std::move(other.domains)) {}
        auto operator=(CertPem&& other) noexcept -> CertPem& {
            if (this != &other) {
                cleanse();
                cert_pem = std::move(other.cert_pem);
                key_pem = std::move(other.key_pem);
                not_before_epoch = other.not_before_epoch;
                not_after_epoch = other.not_after_epoch;
                domains = std::move(other.domains);
            }
            return *this;
        }
        ~CertPem() { cleanse(); }

        auto cleanse() noexcept -> void {
            if (!key_pem.empty()) {
                utility::secure_zero(key_pem.data(), key_pem.size());
                key_pem.clear();
            }
        }
    };

    [[nodiscard]] inline auto resolve_dns_query(std::string_view, std::string_view, std::uint16_t,
                                                bool, bool, std::uint64_t = 0) -> DnsQueryPlan {
        return DnsQueryPlan{.action = DnsAction::not_ready};
    }

    [[nodiscard]] inline auto dns_metadata(std::string_view, std::uint64_t = 0) -> DnsMetadata { return {}; }
    [[nodiscard]] inline auto dns_metadata_epoch() noexcept -> std::uint64_t { return 1; }
    inline auto set_dns_metadata_change_hook(void(*)() noexcept) noexcept -> void {}

    struct EndpointStatus {
        bool registered = false;
        bool control_connected = false;
        std::uint16_t home_derp = 0;
        bool needs_login = false;
        std::string auth_url;
    };
    [[nodiscard]] inline auto endpoint_status(std::string_view) noexcept -> EndpointStatus { return {}; }
    [[nodiscard]] inline auto endpoint_generation(std::string_view) noexcept -> std::uint64_t { return 0; }

    class ScopedRegistryStaging {
    public:
        ScopedRegistryStaging() = default;
        ~ScopedRegistryStaging() = default;
        ScopedRegistryStaging(ScopedRegistryStaging const&) = delete;
        auto operator=(ScopedRegistryStaging const&) -> ScopedRegistryStaging& = delete;
        [[nodiscard]] auto prepare_commit() -> std::expected<void, std::string> { return {}; }
        auto commit_prepared() noexcept -> void {}
        auto commit() -> void {}
    };

    class ScopedRegistryBypass {
    public:
        ScopedRegistryBypass() noexcept = default;
        ~ScopedRegistryBypass() = default;
        ScopedRegistryBypass(ScopedRegistryBypass const&) = delete;
        auto operator=(ScopedRegistryBypass const&) -> ScopedRegistryBypass& = delete;
    };

    [[nodiscard]] inline auto cert_state_dir(std::string_view) -> std::string { return {}; }
    [[nodiscard]] inline auto cert_domains(std::string_view) -> std::vector<std::string> { return {}; }
    [[nodiscard]] inline auto cert_get(std::string_view, std::string_view,
                                       std::int64_t, std::int64_t = 0) -> std::optional<CertPem> {
        return std::nullopt;
    }
    using CertCommitFn = functional::function_ref<std::expected<void, std::string>(std::string_view state_dir)>;

    [[nodiscard]] inline auto cert_store_for_generation(std::string_view, std::uint64_t,
                                                        std::string_view, CertPem)
        -> std::expected<void, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }
    [[nodiscard]] inline auto cert_store_for_generation(std::string_view, std::uint64_t,
                                                        std::string_view, CertPem, CertCommitFn)
        -> std::expected<void, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }
    [[nodiscard]] inline auto cert_commit_cached_for_generation(std::string_view, std::uint64_t,
                                                                std::string_view, std::int64_t,
                                                                CertCommitFn)
        -> std::expected<void, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }
    inline auto cert_set_dns_txt(std::string_view, std::string_view, std::string_view,
                                 std::chrono::steady_clock::time_point,
                                 functional::move_only_function<void(std::expected<void, std::string>)> done) -> void {
        if (done) done(std::unexpected("Tailscale endpoint is unavailable in this build"));
    }
}
