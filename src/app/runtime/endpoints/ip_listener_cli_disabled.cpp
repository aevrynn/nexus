// Disabled implementation for EndpointKind::ip_listener when the ip-listener feature is disabled.
module cli.ip_listener;
import std;
import platform.wall_clock;
import config;
import logging.cli;

namespace cli {
    struct IpListenerEntry {};
    struct IpListenerLifetimeAnchor {};

    IpListenerRuntime::IpListenerRuntime() = default;
    IpListenerRuntime::~IpListenerRuntime() = default;
    IpListenerRuntime::IpListenerRuntime(IpListenerRuntime&&) noexcept {}
    auto IpListenerRuntime::operator=(IpListenerRuntime&&) noexcept -> IpListenerRuntime& { return *this; }

    IpListenerRuntime::StagedReload::StagedReload() = default;
    IpListenerRuntime::StagedReload::~StagedReload() = default;
    IpListenerRuntime::StagedReload::StagedReload(StagedReload&&) noexcept = default;
    auto IpListenerRuntime::StagedReload::operator=(StagedReload&&) noexcept -> StagedReload& = default;

    auto IpListenerRuntime::rollback_entries(std::vector<std::shared_ptr<IpListenerEntry>>&,
                                                std::vector<std::size_t>&) noexcept -> void {}

    auto IpListenerRuntime::configure_endpoint(std::string_view, config::IpListenerEndpoint const&,
                                                  logging::Runtime const*,
                                                  std::shared_ptr<IpListenerPacketHooks>, std::shared_ptr<platform::WallClock> const&)
        -> std::expected<std::size_t, std::string> {
        return std::unexpected("IP listener requires the ip-listener build feature");
    }

    auto IpListenerRuntime::configure_all(config::Config const& cfg, logging::Runtime const*)
        -> std::expected<void, std::string> {
        if (std::ranges::any_of(cfg.endpoints, [](auto const& ep) {
                return ep.kind() == config::EndpointKind::ip_listener;
            })) {
            return std::unexpected("IP listener requires the ip-listener build feature");
        }
        return {};
    }

    auto IpListenerRuntime::start() -> std::expected<std::vector<std::uint16_t>, std::string> { return {}; }

    auto IpListenerRuntime::validate_reload(config::Config const& cfg, bool) const
        -> std::expected<void, std::string> {
        if (std::ranges::any_of(cfg.endpoints, [](auto const& ep) {
                return ep.kind() == config::EndpointKind::ip_listener;
            })) {
            return std::unexpected("IP listener requires the ip-listener build feature");
        }
        return {};
    }

    auto IpListenerRuntime::prepare_reload(config::Config const& cfg, logging::Runtime const* logs, bool)
        -> std::expected<StagedReload, std::string> {
        if (auto ok = configure_all(cfg, logs); !ok) return std::unexpected(std::move(ok.error()));
        return StagedReload{};
    }

    auto IpListenerRuntime::commit_reload(StagedReload&&) noexcept -> void {}
    auto IpListenerRuntime::rollback_reload(StagedReload&&) noexcept -> void {}

    auto IpListenerRuntime::reload(config::Config const& cfg, logging::Runtime const* logs, bool)
        -> std::expected<void, std::string> {
        return configure_all(cfg, logs);
    }

    auto IpListenerRuntime::endpoint_count() const noexcept -> std::size_t { return 0; }
    auto IpListenerRuntime::bound_port(std::size_t) const noexcept -> std::uint16_t { return 0; }
    auto IpListenerRuntime::endpoint_healthy(std::size_t) const noexcept -> bool { return false; }
    auto IpListenerRuntime::device_name(std::size_t) const -> std::string { return {}; }
    auto IpListenerRuntime::stats(std::size_t) const -> IpListenerRuntimeStats { return {}; }
    auto IpListenerRuntime::healthy() const noexcept -> bool { return true; }
    auto IpListenerRuntime::failure() const -> std::optional<std::string> { return std::nullopt; }
    auto IpListenerRuntime::begin_drain() noexcept -> void {}
    auto IpListenerRuntime::drained() const noexcept -> bool { return true; }
    auto IpListenerRuntime::stop() noexcept -> void {}
}
