// Only configured subtrees are delegated. Browser guards, CORS, bearer
// authentication and the response budget remain with the HTTP server.
export module control_api.plugin_routes;
import std;
import config.service_types;
import relay;
import control_api.http_stream;

export namespace control_api {
    class PluginRoutes {
    public:
        struct Route {
            std::string prefix;
            std::size_t handler;
        };
        using Users = std::shared_ptr<relay::ListenerUserDirectory>;
        using Time = std::chrono::steady_clock::time_point;
#ifdef MCPP_FEATURE_CONTROL_HTTP_SERVICE
    private:
        struct State;
        std::unique_ptr<State> state_;
    public:
        PluginRoutes() noexcept;
        ~PluginRoutes();
        PluginRoutes(PluginRoutes&&) noexcept;
        auto operator=(PluginRoutes&&) noexcept -> PluginRoutes&;

        [[nodiscard]] static auto validate(config::PluginService const&) -> std::expected<void, std::string>;
        [[nodiscard]] auto mount(config::ServicesConfig const&) -> std::expected<Users, std::string>;
        [[nodiscard]] auto match(std::string_view path) const noexcept -> Route const*;
        [[nodiscard]] auto dispatch(Route const& route, http_detail::ParsedHttpRequest const& request,
                                    std::string_view origin, std::size_t limit) const -> std::string;
        auto poll(Time now) noexcept -> void;
        [[nodiscard]] auto next_poll_delay(Time now) const noexcept -> std::optional<std::chrono::milliseconds>;
#else
        [[nodiscard]] auto mount(config::ServicesConfig const& config) -> std::expected<Users, std::string> {
            if (config.listener_users || std::ranges::any_of(config.plugins, [](auto const& s) { return !s.control_http.empty(); }))
                return std::unexpected("control-http-service is unavailable in this build");
            return Users{};
        }
        [[nodiscard]] auto match(std::string_view) const noexcept -> Route const* { return nullptr; }
        [[nodiscard]] auto dispatch(Route const&, http_detail::ParsedHttpRequest const&,
                                    std::string_view, std::size_t) const -> std::string { return {}; }
        auto poll(Time) noexcept -> void {}
        [[nodiscard]] auto next_poll_delay(Time) const noexcept -> std::optional<std::chrono::milliseconds> { return {}; }
#endif
    };
}
