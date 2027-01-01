export module control_api.ssmapi_bridge;
import std;
import config.service_types;
import relay;

export namespace control_api {
    class SsmApiBridge {
    public:
        [[nodiscard]] auto mount(std::shared_ptr<relay::ListenerUserDirectory>, config::SsmApiConfig const& cfg)
            -> std::expected<void, std::string> {
            if (cfg.enabled) return std::unexpected("ssmapi feature is not enabled in this build");
            return {};
        }
        [[nodiscard]] auto match(std::string_view) const noexcept -> std::string_view { return {}; }
        [[nodiscard]] auto dispatch(std::string_view, std::string_view, std::string_view, std::string_view)
            -> std::pair<int, std::string> { return {404, std::string{}}; }
        auto maybe_save_cache(std::chrono::steady_clock::time_point) noexcept -> void {}
    };
}
