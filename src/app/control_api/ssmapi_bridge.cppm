export module control_api.ssmapi_bridge;
import std;
import config.service_types;
import control_api.ssmapi;
import relay;

export namespace control_api {
    // The control server carries only a nullable owner. The compatibility
    // routes and cache live together for the lifetime of the mounted service.
    class SsmApiBridge {
        struct State {
            ssmapi::UserStore store;
            std::string prefix, cache_path;
            std::chrono::milliseconds interval;
            std::chrono::steady_clock::time_point next_save;
            std::uint64_t saved_revision = 0;

            State(std::string, std::uint32_t);
            ~State();
            auto flush() noexcept -> void;
        };
        std::unique_ptr<State> state_;
    public:
        [[nodiscard]] auto mount(std::shared_ptr<relay::ListenerUserDirectory> users, config::SsmApiConfig const& cfg)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto match(std::string_view path) const noexcept -> std::string_view {
            if (!state_) return {};
            constexpr std::string_view legacy = "/server/v1";
            auto strip = [&](std::string_view prefix) {
                if (!path.starts_with(prefix) || (path.size() > prefix.size() && path[prefix.size()] != '/'))
                    return false;
                path.remove_prefix(prefix.size());
                return true;
            };
            if (strip(state_->prefix)) strip(legacy);
            else if (!strip(legacy) && !strip("/v1/ssmapi")) return {};
            return path.empty() ? "/" : path;
        }
        [[nodiscard]] auto dispatch(std::string_view method, std::string_view path,
            std::string_view query, std::string_view body) -> std::pair<int, std::string> {
            auto result = ssmapi::handle_resource(state_->store, method, path, query, body);
            return {result.status, std::move(result.json)};
        }
        auto maybe_save_cache(std::chrono::steady_clock::time_point now) noexcept -> void {
            if (!state_ || state_->cache_path.empty() || now < state_->next_save) return;
            state_->next_save = now + state_->interval;
            state_->flush();
        }
    };
}
