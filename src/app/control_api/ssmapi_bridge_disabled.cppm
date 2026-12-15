export module control_api.ssmapi_bridge;
import std;
import relay;

export namespace control_api {
    class SsmApiBridge {
    public:
        SsmApiBridge() noexcept = default;
        ~SsmApiBridge() = default;
        SsmApiBridge(SsmApiBridge&&) noexcept = default;
        auto operator=(SsmApiBridge&&) noexcept -> SsmApiBridge& = default;
        [[nodiscard]] auto configure_cache(std::string, std::uint32_t = 60000)
            -> std::expected<void, std::string> { return {}; }
        auto attach_users(std::shared_ptr<relay::ShadowsocksUserDirectory>) noexcept -> void {}
        auto maybe_save_cache() noexcept -> void {}
        auto flush_cache() noexcept -> void {}
        [[nodiscard]] auto dispatch(std::string_view, std::string_view,
            std::string_view, std::string_view) -> std::optional<std::pair<int, std::string>> {
            return std::nullopt;
        }
    };

    [[nodiscard]] inline auto ssmapi_available() noexcept -> bool { return false; }
}
