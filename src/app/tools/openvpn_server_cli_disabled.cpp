// Disabled implementation for EndpointKind::openvpn_server when openvpn feature is not enabled.
module cli.openvpn_server;
import std;
import config;
import logging.cli;

namespace cli {
    struct OpenVpnEndpointEntry {};
    struct OpenVpnLifetimeAnchor {};

    OpenVpnServerRuntime::OpenVpnServerRuntime() = default;
    OpenVpnServerRuntime::~OpenVpnServerRuntime() = default;
    OpenVpnServerRuntime::OpenVpnServerRuntime(OpenVpnServerRuntime&&) noexcept {}
    auto OpenVpnServerRuntime::operator=(OpenVpnServerRuntime&&) noexcept -> OpenVpnServerRuntime& { return *this; }

    OpenVpnServerRuntime::StagedReload::StagedReload() = default;
    OpenVpnServerRuntime::StagedReload::~StagedReload() = default;
    OpenVpnServerRuntime::StagedReload::StagedReload(StagedReload&&) noexcept = default;
    auto OpenVpnServerRuntime::StagedReload::operator=(StagedReload&&) noexcept -> StagedReload& = default;

    auto OpenVpnServerRuntime::rollback_entries(std::vector<std::shared_ptr<OpenVpnEndpointEntry>>&,
                                                std::vector<std::size_t>&) noexcept -> void {}

    auto OpenVpnServerRuntime::configure_endpoint(std::string_view, config::OpenVpnServerEndpoint const&,
                                                  logging::Runtime const*,
                                                  std::shared_ptr<OpenVpnServerPacketHooks>)
        -> std::expected<std::size_t, std::string> {
        return std::unexpected("OpenVPN server endpoint requires the openvpn build feature");
    }

    auto OpenVpnServerRuntime::configure_all(config::Config const& cfg, logging::Runtime const*)
        -> std::expected<void, std::string> {
        if (std::ranges::any_of(cfg.endpoints, [](auto const& ep) {
                return ep.kind == config::EndpointKind::openvpn_server;
            })) {
            return std::unexpected("OpenVPN server endpoint requires the openvpn build feature");
        }
        return {};
    }

    auto OpenVpnServerRuntime::start() -> std::expected<std::vector<std::uint16_t>, std::string> { return {}; }

    auto OpenVpnServerRuntime::validate_reload(config::Config const& cfg, bool) const
        -> std::expected<void, std::string> {
        if (std::ranges::any_of(cfg.endpoints, [](auto const& ep) {
                return ep.kind == config::EndpointKind::openvpn_server;
            })) {
            return std::unexpected("OpenVPN server endpoint requires the openvpn build feature");
        }
        return {};
    }

    auto OpenVpnServerRuntime::prepare_reload(config::Config const& cfg, logging::Runtime const* logs, bool)
        -> std::expected<StagedReload, std::string> {
        if (auto ok = configure_all(cfg, logs); !ok) return std::unexpected(std::move(ok.error()));
        return StagedReload{};
    }

    auto OpenVpnServerRuntime::commit_reload(StagedReload&&) noexcept -> void {}
    auto OpenVpnServerRuntime::rollback_reload(StagedReload&&) noexcept -> void {}

    auto OpenVpnServerRuntime::reload(config::Config const& cfg, logging::Runtime const* logs, bool)
        -> std::expected<void, std::string> {
        return configure_all(cfg, logs);
    }

    auto OpenVpnServerRuntime::endpoint_count() const noexcept -> std::size_t { return 0; }
    auto OpenVpnServerRuntime::bound_port(std::size_t) const noexcept -> std::uint16_t { return 0; }
    auto OpenVpnServerRuntime::endpoint_healthy(std::size_t) const noexcept -> bool { return false; }
    auto OpenVpnServerRuntime::device_name(std::size_t) const -> std::string { return {}; }
    auto OpenVpnServerRuntime::stats(std::size_t) const -> OpenVpnServerRuntimeStats { return {}; }
    auto OpenVpnServerRuntime::healthy() const noexcept -> bool { return true; }
    auto OpenVpnServerRuntime::failure() const -> std::optional<std::string> { return std::nullopt; }
    auto OpenVpnServerRuntime::begin_drain() noexcept -> void {}
    auto OpenVpnServerRuntime::drained() const noexcept -> bool { return true; }
    auto OpenVpnServerRuntime::stop() noexcept -> void {}
}
