export module control_api;

import std;
import functional;
import config;
import control_api.http_socket;
import control_api.http_stream;
import control_api.http_ws;
import control_api.ssmapi_bridge;
import control_api.types;
import relay;

export namespace control_api {
    using CommandHandler = functional::function_ref<std::expected<std::string, std::string>(std::span<std::string_view const>)>;
    using SnapshotBuilder = functional::function_ref<ControlSnapshot()>;
    using ScopedSnapshotBuilder = functional::function_ref<ControlSnapshot(SnapshotFields, std::optional<std::uint64_t>)>;

    // Non-blocking bounded HTTP/1.1 /v1 control plane & optional OpenMetrics /metrics server.
    // Runs on the host control poll loop with strict connection/memory/deadline caps so slow
    // consumers can never stall the proxy data plane.
    class HttpControlServer {
        static constexpr std::size_t kDefaultMaxTotalOutBytes = 256ull * 1024u * 1024u;
        Fd listen_fd_;
        bool metrics_enabled_ = false;
        bool ssmapi_enabled_ = false;
        bool dashboard_embedded_ = false;
        std::string ssmapi_prefix_{"/ssmapi"};
        std::string listen_host_;
        SsmApiBridge ssmapi_;
        std::filesystem::path dashboard_root_;
        std::vector<std::uint8_t> token_;
        std::vector<std::string> cors_allow_origins_;
        std::vector<http_detail::Peer> peers_;
        std::vector<http_detail::WsPeer> ws_peers_;
        std::uint64_t authorized_ = 0, unauthorized_ = 0, expired_ = 0;
        std::size_t max_page_ = 4096, max_total_out_ = kDefaultMaxTotalOutBytes, max_peer_out_ = 16ull * 1024u * 1024u;

        auto check_auth(std::string_view headers, std::string_view query) -> bool;
        auto fetch_snapshot(ScopedSnapshotBuilder snapshot, SnapshotFields f,
            std::optional<std::uint64_t> cid = std::nullopt) const -> ControlSnapshot;
        auto handle_request(http_detail::ParsedHttpRequest const& req, std::string_view origin,
            ScopedSnapshotBuilder snapshot, CommandHandler command) -> std::string;
        auto handle_api_request(http_detail::ParsedHttpRequest const& req, bool is_ssmapi,
            ScopedSnapshotBuilder snapshot, CommandHandler command) -> std::string;
        auto dispatch_peer(http_detail::Peer& peer, http_detail::StreamClock::time_point now,
            ScopedSnapshotBuilder snapshot, CommandHandler command) -> bool;
    public:
        HttpControlServer();
        ~HttpControlServer();
        HttpControlServer(HttpControlServer&&) noexcept;
        auto operator=(HttpControlServer&&) noexcept -> HttpControlServer&;
        HttpControlServer(HttpControlServer const&) = delete;
        auto operator=(HttpControlServer const&) -> HttpControlServer& = delete;

        [[nodiscard]] auto active(this HttpControlServer const& self) noexcept -> bool;
        [[nodiscard]] auto start(this HttpControlServer& self, config::ControlHttpConfig const& cfg)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto configure_ssmapi(this HttpControlServer& self, bool enabled,
            std::string prefix = "/ssmapi", std::string cache_path = {},
            std::uint32_t cache_save_interval_ms = 60000) -> std::expected<void, std::string>;
        auto attach_ssmapi_users(this HttpControlServer& self, std::shared_ptr<relay::ShadowsocksUserDirectory> users) noexcept -> void;
        [[nodiscard]] auto handle_direct_http_for_test(this HttpControlServer& self, std::string_view raw,
            SnapshotBuilder snapshot, CommandHandler command) -> std::string;
        [[nodiscard]] auto handle_direct_http_for_test(this HttpControlServer& self, std::string_view raw,
            ScopedSnapshotBuilder snapshot, CommandHandler command) -> std::string;
        auto poll(this HttpControlServer& self, ScopedSnapshotBuilder snapshot, CommandHandler command) -> void;
        [[nodiscard]] auto listen_native_fd(this HttpControlServer const& self) noexcept -> int;
        [[nodiscard]] auto next_poll_delay(this HttpControlServer const& self) noexcept
            -> std::optional<std::chrono::milliseconds>;
        auto stop(this HttpControlServer& self) noexcept -> void;
    };
}
