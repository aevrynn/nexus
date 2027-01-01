export module control_api;

import std;
import functional;
import config;
import control_api.types;
import relay;

export namespace control_api {
    using CommandHandler = functional::function_ref<std::expected<std::string, std::string>(std::span<std::string_view const>)>;
    using SnapshotBuilder = functional::function_ref<ControlSnapshot()>;
    using ScopedSnapshotBuilder = functional::function_ref<ControlSnapshot(SnapshotFields, std::optional<std::uint64_t>)>;

    class HttpControlServer {
    public:
        [[nodiscard]] auto active(this HttpControlServer const&) noexcept -> bool { return false; }
        [[nodiscard]] auto start(this HttpControlServer&, config::ControlHttpConfig const&)
            -> std::expected<void, std::string> {
            return std::unexpected("control-http feature is not enabled in this build");
        }
        [[nodiscard]] auto mount_services(this HttpControlServer&, config::ServicesConfig const& services)
            -> std::expected<std::shared_ptr<relay::ListenerUserDirectory>, std::string> {
            if (services.listener_users || std::ranges::any_of(services.plugins, [](auto const& s) { return !s.control_http.empty(); }))
                return std::unexpected("control-http is unavailable in this build");
            return std::shared_ptr<relay::ListenerUserDirectory>{};
        }
        [[nodiscard]] auto handle_direct_http_for_test(this HttpControlServer&, std::string_view,
            SnapshotBuilder, CommandHandler) -> std::string { return {}; }
        [[nodiscard]] auto handle_direct_http_for_test(this HttpControlServer&, std::string_view,
            ScopedSnapshotBuilder, CommandHandler) -> std::string { return {}; }
        auto poll(this HttpControlServer&, ScopedSnapshotBuilder, CommandHandler) -> void {}
        [[nodiscard]] auto listen_native_fd(this HttpControlServer const&) noexcept -> int { return -1; }
        [[nodiscard]] auto next_poll_delay(this HttpControlServer const&) noexcept
            -> std::optional<std::chrono::milliseconds> { return std::nullopt; }
        auto stop_accepting(this HttpControlServer&) noexcept -> void {}
        auto stop(this HttpControlServer&) noexcept -> void {}
    };
}
