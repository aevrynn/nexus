// Disabled implementation for cli.mesh_outbound when mesh-endpoint is not enabled.
module cli.mesh_outbound;
import std;
import config;
import functional;
import relay;

namespace cli::mesh_outbound {
    auto DnsRouteObservation::submit(std::span<DnsRouteAnswer const>) const -> std::uint64_t { return 0; }
    auto DnsRouteObservation::result(std::uint64_t,std::span<DnsRouteAnswer const>) const -> int { return -1; }
    auto DnsRouteObservation::release(std::uint64_t) const noexcept -> void {}
    struct ScopedRegistryStaging::StagingState {};

    ScopedDetourSlot::ScopedDetourSlot() = default;
    ScopedDetourSlot::~ScopedDetourSlot() = default;
    auto ScopedDetourSlot::publish(relay::SharedOutboundsHandle&) -> void {}

    ScopedRegistryStaging::ScopedRegistryStaging() = default;
    ScopedRegistryStaging::~ScopedRegistryStaging() = default;
    auto ScopedRegistryStaging::prepare_commit() -> std::expected<void, std::string> { return {}; }
    auto ScopedRegistryStaging::commit_prepared() noexcept -> void {}
    auto ScopedRegistryStaging::commit() -> void {}

    ScopedRegistryBypass::ScopedRegistryBypass() noexcept = default;
    ScopedRegistryBypass::~ScopedRegistryBypass() = default;

    auto validate_endpoint(config::MeshEndpoint const&, std::string_view) -> std::expected<void, std::string> {
        return std::unexpected("mesh endpoint is unavailable in this build");
    }

    auto prepare_one(relay::Server&, config::MeshEndpoint const&, std::string_view,
                     config::DnsRouting const*, std::uint64_t, ExitLinks*) -> std::expected<void, std::string> {
        return std::unexpected("Mesh endpoint is unavailable in this build");
    }

    auto make_system_service(config::MeshEndpoint const&, std::string_view, config::DnsRouting const*,
                             std::uint64_t, std::shared_ptr<relay::Server>)
        -> std::expected<SystemService, std::string> {
        return std::unexpected("Mesh endpoint is unavailable in this build");
    }

    auto resolve_dns_query(std::string_view, std::string_view, std::uint16_t, bool, bool, std::uint64_t)
        -> DnsQueryPlan {
        return DnsQueryPlan{.action = DnsAction::not_ready};
    }

    auto dns_metadata(std::string_view, std::uint64_t) -> DnsMetadata { return {}; }
    auto dns_metadata_epoch() noexcept -> std::uint64_t { return 1; }
    auto set_dns_metadata_change_hook(void(*)() noexcept) noexcept -> void {}
    auto endpoint_status(std::string_view, std::string*) noexcept -> EndpointStatus { return {}; }
    auto pin_activity(std::string) -> ActivityPin { return {}; }
    auto pin_selected(config::Config const&) -> std::vector<ActivityPin> { return {}; }
    auto endpoint_generation(std::string_view) noexcept -> std::uint64_t { return 0; }
    auto cert_state_dir(std::string_view) -> std::string { return {}; }
    auto cert_domains(std::string_view) -> std::vector<std::string> { return {}; }
    auto has_known_node_key(std::string_view, std::array<std::uint8_t, 32> const&) noexcept -> bool { return false; }
    auto cert_get(std::string_view, std::string_view, std::int64_t, std::int64_t) -> std::optional<CertPem> {
        return std::nullopt;
    }

    auto cert_store_for_generation(std::string_view, std::uint64_t, std::string_view, CertPem)
        -> std::expected<void, std::string> {
        return std::unexpected("Mesh endpoint is unavailable in this build");
    }

    auto cert_store_for_generation(std::string_view, std::uint64_t, std::string_view, CertPem, CertCommitFn)
        -> std::expected<void, std::string> {
        return std::unexpected("Mesh endpoint is unavailable in this build");
    }

    auto cert_commit_cached_for_generation(std::string_view, std::uint64_t, std::string_view, std::int64_t,
                                           CertCommitFn) -> std::expected<void, std::string> {
        return std::unexpected("Mesh endpoint is unavailable in this build");
    }

    auto cert_set_dns_txt(std::string_view, std::string_view, std::string_view,
                          std::chrono::steady_clock::time_point,
                          functional::move_only_function<void(std::expected<void, std::string>)> done) -> void {
        if (done) done(std::unexpected("Mesh endpoint is unavailable in this build"));
    }
}
