// Process-wide thread-per-core shared worker pool for ordinary TCP listeners.
export module relay:shared_worker_pool;
import std;
import corosio;
import functional;
import dns.tls_query;

export namespace relay {
    class Server;

    // Shares N pinned single-threaded io_contexts across all ordinary TCP listeners
    // so K listeners x N workers run on strictly N worker threads instead of K * N.
    class SharedWorkerPool {
        struct Entry {
            Server* parent = nullptr;
            Server* worker = nullptr;
            bool failed_reported = false;
        };
        struct CmdNode {
            functional::function_ref<void()> fn;
            std::mutex mu;
            std::condition_variable cv;
            bool done = false;
            std::exception_ptr ex;
            CmdNode* next = nullptr;
            explicit CmdNode(functional::function_ref<void()> f) noexcept : fn(f) {}
        };
        struct Slot {
            std::unique_ptr<corosio::io_context> io;
            dns::TlsQueryMaintenance dns_maint;
            std::vector<Entry> servers;
            std::mutex ctrl_mu;
            std::condition_variable ctrl_cv;
            CmdNode* cmd_head = nullptr;
            CmdNode* cmd_tail = nullptr;
            std::atomic_bool has_cmds{false};
            std::atomic_bool stop_requested{false};
            std::atomic_bool exited{false};
            std::thread thread;
        };
        std::vector<std::unique_ptr<Slot>> slots_;
        bool started_ = false;

        SharedWorkerPool() noexcept = default;
        static auto run_cmd_list(CmdNode* head) noexcept -> void;
        static auto drain_cmds(Slot& slot) noexcept -> void;
        static auto fail_all_attached(Slot& slot) noexcept -> void;
        static auto run_slot_bounded(Slot& slot, std::chrono::milliseconds wait) -> void;
        static auto run_slot(Slot& slot, std::size_t index, std::size_t count) noexcept -> void;
    public:
        ~SharedWorkerPool() noexcept;
        SharedWorkerPool(SharedWorkerPool const&) = delete;
        auto operator=(SharedWorkerPool const&) -> SharedWorkerPool& = delete;

        [[nodiscard]] static auto create(unsigned workers)
            -> std::expected<std::unique_ptr<SharedWorkerPool>, std::error_code>;

        [[nodiscard]] auto worker_count() const noexcept -> unsigned;
        [[nodiscard]] auto running() const noexcept -> bool;
        [[nodiscard]] auto context(std::size_t index) noexcept -> corosio::io_context&;

        auto ensure_started() -> void;
        auto stop() noexcept -> void;

        // Executes fn synchronously on slot `index`'s thread (or inline before start).
        auto exec_on_worker(std::size_t index, functional::function_ref<void()> fn) -> void;
        // Must only be called from slot `index`'s owning thread (via exec_on_worker).
        auto attach_on_worker(std::size_t index, Server* parent, Server* worker) -> void;
        auto detach_on_worker(std::size_t index, Server* worker) noexcept -> void;
    };
}
