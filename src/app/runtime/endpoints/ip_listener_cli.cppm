// Feature-selected CLI runtime host for top-level EndpointKind::ip_listener endpoints.
export module cli.ip_listener;
export import cli.ip_listener_detail;
import std;
import platform.wall_clock;
import config;
import functional;
import logging.cli;

namespace cli {
    struct IpListenerEntry;
    struct IpListenerLifetimeAnchor;
}

export namespace cli {
    struct IpListenerPacketHooks {
        using ReplyFn = functional::function_ref<bool(std::span<std::uint8_t const>)>;
        using PacketFn = functional::move_only_function<bool(std::uint32_t peer_id,
            std::span<std::uint8_t const> ip_packet, ReplyFn reply)>;
        std::mutex mu;
        PacketFn on_packet;
        std::atomic<std::uint64_t> packets_in{0};
        std::atomic<std::uint64_t> packets_peer_routed{0};
        std::atomic<std::uint64_t> packets_icmp_replied{0};
        std::atomic<std::uint64_t> packets_out{0};
        std::atomic<std::uint64_t> clients_connected{0};
        std::atomic<std::uint64_t> clients_disconnected{0};
        std::atomic<std::uint64_t> packets_dropped_invalid{0};
    };

    struct IpListenerRuntimeStats {
        std::size_t active_clients = 0;
        std::uint64_t handshakes_completed = 0;
        std::uint64_t rekeys_completed = 0;
        std::uint64_t mtls_verified_clients = 0;
        std::uint64_t exit_notifies_received = 0;
        std::uint64_t data_rx_packets = 0;
        std::uint64_t data_tx_packets = 0;
    };

    class IpListenerRuntime {
        std::vector<std::shared_ptr<IpListenerEntry>> entries_;
        bool started_ = false;
        std::atomic_bool cleanup_failed_{false};
        std::shared_ptr<IpListenerLifetimeAnchor> anchor_;

        auto rollback_entries(std::vector<std::shared_ptr<IpListenerEntry>>& staged,
                              std::vector<std::size_t>& paused) noexcept -> void;
    public:
        IpListenerRuntime();
        ~IpListenerRuntime();
        IpListenerRuntime(IpListenerRuntime const&) = delete;
        auto operator=(IpListenerRuntime const&) -> IpListenerRuntime& = delete;
        IpListenerRuntime(IpListenerRuntime&&) noexcept;
        auto operator=(IpListenerRuntime&&) noexcept -> IpListenerRuntime&;

        [[nodiscard]] auto configure_endpoint(std::string_view name, config::IpListenerEndpoint const& ep,
            logging::Runtime const* logs = nullptr,
            std::shared_ptr<IpListenerPacketHooks> hooks = {}, std::shared_ptr<platform::WallClock> const& clock = {})
            -> std::expected<std::size_t, std::string>;
        [[nodiscard]] auto configure_all(config::Config const& cfg, logging::Runtime const* logs = nullptr)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto start() -> std::expected<std::vector<std::uint16_t>, std::string>;
        [[nodiscard]] auto validate_reload(config::Config const& cfg, bool force_restart = false) const
            -> std::expected<void, std::string>;
        struct StagedReload {
            std::weak_ptr<IpListenerLifetimeAnchor> owner_anchor_;
            std::vector<std::shared_ptr<IpListenerEntry>> entries_;
            std::vector<std::size_t> paused_indices_;
            bool unchanged_ = false;
            bool committed_ = false;
            StagedReload();
            ~StagedReload();
            StagedReload(StagedReload&&) noexcept;
            auto operator=(StagedReload&&) noexcept -> StagedReload&;
            StagedReload(StagedReload const&) = delete;
            auto operator=(StagedReload const&) -> StagedReload& = delete;
        };
        [[nodiscard]] auto prepare_reload(config::Config const& cfg, logging::Runtime const* logs = nullptr,
            bool force_restart = false) -> std::expected<StagedReload, std::string>;
        auto commit_reload(StagedReload&& staged) noexcept -> void;
        auto rollback_reload(StagedReload&& staged) noexcept -> void;
        [[nodiscard]] auto reload(config::Config const& cfg, logging::Runtime const* logs = nullptr,
            bool force_restart = false) -> std::expected<void, std::string>;
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t;
        [[nodiscard]] auto bound_port(std::size_t index) const noexcept -> std::uint16_t;
        [[nodiscard]] auto endpoint_healthy(std::size_t index) const noexcept -> bool;
        [[nodiscard]] auto device_name(std::size_t index) const -> std::string;
        [[nodiscard]] auto stats(std::size_t index) const -> IpListenerRuntimeStats;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        [[nodiscard]] auto failure() const -> std::optional<std::string>;
        auto begin_drain() noexcept -> void;
        [[nodiscard]] auto drained() const noexcept -> bool;
        auto stop() noexcept -> void;
    };
}
