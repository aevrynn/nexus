export module cli.mesh_outbound;
import std;
import cli.mesh_endpoint;
import config;
import control_api.types;
import functional;
import platform.ip_address;
import relay;
import utility;

export namespace cli::mesh_outbound {
    using SystemService = mesh_endpoint::SystemService;
    using ActivityPin = mesh_endpoint::ActivityPin;

    struct ScopedDetourSlot {
        std::shared_ptr<mesh_endpoint::DetourRelaySlot> slot;
        std::shared_ptr<mesh_endpoint::DetourRelaySlot> prev;
        bool published = false;
        ScopedDetourSlot();
        ~ScopedDetourSlot();
        ScopedDetourSlot(ScopedDetourSlot const&) = delete;
        auto operator=(ScopedDetourSlot const&) -> ScopedDetourSlot& = delete;
        auto publish(relay::SharedOutboundsHandle& h) -> void;
    };

    using ExitLinks = mesh_endpoint::ExitLinks;
    [[nodiscard]] auto validate_endpoint(config::MeshEndpoint const&, std::string_view tag)
        -> std::expected<void, std::string>;
    auto prepare_one(relay::Server&, config::MeshEndpoint const&, std::string_view tag,
                     config::DnsRouting const* dns = nullptr, std::uint64_t config_generation = 0,
                     ExitLinks* exits = nullptr)
        -> std::expected<void, std::string>;
    [[nodiscard]] auto make_system_service(config::MeshEndpoint const&, std::string_view tag,
                                           config::DnsRouting const* dns = nullptr,
                                           std::uint64_t config_generation = 0,
                                           std::shared_ptr<relay::Server> endpoint_server = {})
        -> std::expected<SystemService, std::string>;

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

    struct DnsRouteAnswer { platform::IpAddress address; std::uint32_t ttl_seconds; };

    struct DnsRouteObservation {
        struct State;
        std::shared_ptr<State const> state;
        auto submit(std::span<DnsRouteAnswer const>) const -> std::uint64_t;
        auto result(std::uint64_t ticket,std::span<DnsRouteAnswer const>) const -> int;
        auto release(std::uint64_t ticket) const noexcept -> void;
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
        std::optional<DnsRouteObservation> observation;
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

    [[nodiscard]] auto resolve_dns_query(std::string_view endpoint_tag, std::string_view qname, std::uint16_t qtype,
                                         bool accept_default_resolvers, bool accept_search_domain,
                                         std::uint64_t config_generation = 0) -> DnsQueryPlan;

    [[nodiscard]] auto dns_metadata(std::string_view endpoint_tag, std::uint64_t config_generation = 0) -> DnsMetadata;
    [[nodiscard]] auto dns_metadata_epoch() noexcept -> std::uint64_t;
    auto set_dns_metadata_change_hook(void(*fn)() noexcept) noexcept -> void;

    struct EndpointStatus {
        bool registered = false;
        bool control_connected = false;
        bool suspended = false;
        std::uint16_t home_derp = 0;
        bool needs_login = false;
        std::optional<control_api::EndpointPaths> paths;
        std::string auth_url;
    };
    [[nodiscard]] auto endpoint_status(std::string_view endpoint_tag, std::string* default_url = nullptr) noexcept -> EndpointStatus;
    [[nodiscard]] auto endpoint_generation(std::string_view endpoint_tag) noexcept -> std::uint64_t;
    [[nodiscard]] auto pin_activity(std::string tag) -> ActivityPin;
    [[nodiscard]] auto pin_selected(config::Config const&) -> std::vector<ActivityPin>;

    class ScopedRegistryStaging {
        struct StagingState;
        std::unique_ptr<StagingState> state_;
    public:
        ScopedRegistryStaging();
        ~ScopedRegistryStaging();
        ScopedRegistryStaging(ScopedRegistryStaging const&) = delete;
        auto operator=(ScopedRegistryStaging const&) -> ScopedRegistryStaging& = delete;
        [[nodiscard]] auto prepare_commit() -> std::expected<void, std::string>;
        auto commit_prepared() noexcept -> void;
        auto commit() -> void;
    };

    class ScopedRegistryBypass {
    public:
        ScopedRegistryBypass() noexcept;
        ~ScopedRegistryBypass();
        ScopedRegistryBypass(ScopedRegistryBypass const&) = delete;
        auto operator=(ScopedRegistryBypass const&) -> ScopedRegistryBypass& = delete;
    };

    [[nodiscard]] auto cert_state_dir(std::string_view endpoint_tag) -> std::string;
    [[nodiscard]] auto cert_domains(std::string_view endpoint_tag) -> std::vector<std::string>;
    [[nodiscard]] auto has_known_node_key(std::string_view endpoint_tag,
                                          std::array<std::uint8_t, 32> const& key) noexcept -> bool;
    [[nodiscard]] auto cert_get(std::string_view endpoint_tag, std::string_view sni,
                                std::int64_t now_epoch, std::int64_t min_validity_s = 0) -> std::optional<CertPem>;
    using CertCommitFn = functional::function_ref<std::expected<void, std::string>(std::string_view state_dir)>;

    [[nodiscard]] auto cert_store_for_generation(std::string_view endpoint_tag, std::uint64_t expected_generation,
                                                 std::string_view domain, CertPem cert)
        -> std::expected<void, std::string>;
    [[nodiscard]] auto cert_store_for_generation(std::string_view endpoint_tag, std::uint64_t expected_generation,
                                                 std::string_view domain, CertPem cert, CertCommitFn on_authorized)
        -> std::expected<void, std::string>;
    [[nodiscard]] auto cert_commit_cached_for_generation(std::string_view endpoint_tag, std::uint64_t expected_generation,
                                                         std::string_view domain, std::int64_t now_epoch,
                                                         CertCommitFn on_authorized)
        -> std::expected<void, std::string>;
    auto cert_set_dns_txt(std::string_view endpoint_tag, std::string_view domain, std::string_view txt_value,
                          std::chrono::steady_clock::time_point deadline,
                          functional::move_only_function<void(std::expected<void, std::string>)> done) -> void;
}
