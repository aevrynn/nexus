module;
#include <proxy/proxy_macros.h>
export module relay.quic_listener_workers;
import std;
import corosio;
import functional;
import proxy.v5;
import relay;
export import relay.quic_worker;

export namespace relay {
    PRO_DEF_MEM_DISPATCH(QuicWorkerActivate, activate_context);
    PRO_DEF_MEM_DISPATCH(QuicWorkerPrepare, prepare);
    PRO_DEF_MEM_DISPATCH(QuicWorkerStart, start);
    PRO_DEF_MEM_DISPATCH(QuicWorkerRun, run_loop);
    PRO_DEF_MEM_DISPATCH(QuicWorkerProbe, try_queue_probe);
    PRO_DEF_MEM_DISPATCH(QuicWorkerWake, post_wake);
    struct QuicWorkerFacade : pro::facade_builder
        ::add_convention<QuicWorkerActivate, std::expected<void, std::error_code>()>
        ::add_convention<QuicWorkerPrepare, std::expected<std::uint16_t, std::string>(corosio::endpoint, unsigned, unsigned)>
        ::add_convention<QuicWorkerStart, void()>
        ::add_convention<QuicWorkerRun, void() noexcept>
        ::add_convention<QuicWorkerProbe, bool(std::shared_ptr<OutboundProbe> const&)>
        ::add_convention<QuicWorkerWake, void() noexcept>
        ::build {};

    // Common admission and teardown for QUIC listener shards. Each worker
    // continues running its concrete carrier on its own executor.
    class QuicListenerWorkers {
    public:
        using Worker = pro::proxy<QuicWorkerFacade>;
        using Factory = functional::function_ref<Worker(unsigned, unsigned)>;

        template<class T, class... Args>
        [[nodiscard]] static auto make(Args&&... args) -> Worker {
            return pro::make_proxy<QuicWorkerFacade, T>(std::forward<Args>(args)...);
        }

    private:
        std::vector<Worker> workers_;
        std::vector<std::thread> threads_;
        std::mutex probes_;
        std::atomic_bool stopping_{true};
        std::atomic<char const*> failure_{nullptr};

    public:
        QuicListenerWorkers() = default;
        QuicListenerWorkers(QuicListenerWorkers const&) = delete;
        auto operator=(QuicListenerWorkers const&) -> QuicListenerWorkers& = delete;
        ~QuicListenerWorkers();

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
