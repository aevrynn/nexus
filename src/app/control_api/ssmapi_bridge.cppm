export module control_api.ssmapi_bridge;
import std;
import control_api.ssmapi;
import relay;

export namespace control_api {
    class SsmApiBridge {
        ssmapi::UserStore store_;
        std::shared_ptr<relay::ShadowsocksUserDirectory> users_;
        std::string cache_path_;
        std::chrono::milliseconds cache_save_interval_{60000};
        std::chrono::steady_clock::time_point last_save_{};
        std::uint64_t last_saved_revision_ = 0;
        auto sync_stats() -> void;
        auto sync_directory_from_store() -> void;
    public:
        SsmApiBridge() noexcept;
        ~SsmApiBridge();
        SsmApiBridge(SsmApiBridge&&) noexcept;
        auto operator=(SsmApiBridge&&) noexcept -> SsmApiBridge&;
        [[nodiscard]] auto configure_cache(std::string cache_path, std::uint32_t save_interval_ms = 60000)
            -> std::expected<void, std::string>;
        auto attach_users(std::shared_ptr<relay::ShadowsocksUserDirectory> users) noexcept -> void;
        auto maybe_save_cache() noexcept -> void;
        auto flush_cache() noexcept -> void;
        [[nodiscard]] auto dispatch(std::string_view prefix, std::string_view method,
            std::string_view target, std::string_view body) -> std::optional<std::pair<int, std::string>>;
    };

    [[nodiscard]] auto ssmapi_available() noexcept -> bool;
}
