export module relay.quic_listener_workers;
import std;
import corosio;
import functional;
import relay;
export import relay.quic_worker;

export namespace relay {
    // Common admission and teardown for QUIC listener shards. Each worker
    // continues running its concrete carrier on its own executor.
    class QuicListenerWorkers {
        std::vector<std::unique_ptr<QuicWorker>> workers_;
        std::vector<std::thread> threads_;
        std::mutex probes_;
        std::atomic_bool stopping_{true};
        std::atomic<char const*> failure_{nullptr};

    public:
        QuicListenerWorkers() = default;
        QuicListenerWorkers(QuicListenerWorkers const&) = delete;
        auto operator=(QuicListenerWorkers const&) -> QuicListenerWorkers& = delete;
        ~QuicListenerWorkers();

        using Factory = functional::function_ref<std::unique_ptr<QuicWorker>(unsigned, unsigned)>;

        [[nodiscard]] auto start(Server&, corosio::endpoint, unsigned, Factory)
            -> std::expected<std::uint16_t, std::string>;
        [[nodiscard]] auto queue_outbound_probe(std::shared_ptr<OutboundProbe> const&) -> bool;
        [[nodiscard]] auto stopping() const noexcept -> bool { return stopping_.load(std::memory_order_acquire); }
        [[nodiscard]] auto healthy() const noexcept -> bool { return !failure_.load(std::memory_order_acquire); }
        [[nodiscard]] auto failure() const -> std::optional<std::string>;
        auto record(char const*) noexcept -> void;
        auto stop() noexcept -> void;
    };
}
