module;
#include <nexus/protocol_plugin.h>
export module plugin.reversetunnel.io;
import std;

export namespace reverse_tunnel {
    // Suspended frames are owned by one accepted host task at a time.
    // These are plugin-local coroutines. The host sees only C callbacks.
    struct Running {
        struct promise_type {
            auto get_return_object() noexcept -> Running { return {}; }
            auto initial_suspend() noexcept -> std::suspend_never { return {}; }
            auto final_suspend() noexcept -> std::suspend_never { return {}; }
            auto return_void() noexcept -> void {}
            auto unhandled_exception() noexcept -> void { std::terminate(); }
        };
    };

    struct Result {
        int status = NX_TASK_FAILED;
        std::uint64_t handle{};
        std::size_t bytes{};
    };

    template<class Submit>
    struct Wait {
        Submit submit;
        std::uint64_t* pending = nullptr;
        Result result{};
        std::coroutine_handle<> continuation;

        static auto tcp_done(void* context, std::uint64_t, std::uint64_t, int status,
                             std::uint64_t handle, std::size_t bytes) noexcept -> void {
            auto& self = *static_cast<Wait*>(context);
            self.result = {status, handle, bytes};
            self.continuation.resume();
        }

        static auto timer_done(void* context, std::uint64_t task, std::uint64_t generation, int status,
                               nx_ip_address const*, std::size_t) noexcept -> void {
            tcp_done(context, task, generation, status, 0, 0);
        }

        auto await_ready() const noexcept -> bool { return false; }
        auto await_suspend(std::coroutine_handle<> handle) noexcept -> bool {
            continuation = handle;
            auto id = submit(*this);
            if (pending) *pending = id;
            return id != 0;
        }
        auto await_resume() noexcept -> Result {
            if (pending) *pending = 0;
            return result;
        }
    };

    struct Io {
        nx_runtime_v1 const& runtime;
        nx_task_scope* scope{};
        std::uint64_t generation{};
        bool running{};

        auto accept(std::uint64_t listener) noexcept {
            return Wait{[=, this](auto& wait) {
                return runtime.tcp->accept(scope, generation, listener, 60000, wait.tcp_done, &wait);
            }};
        }

        auto dial(nx_socket_address const& address, std::uint64_t* task = nullptr) noexcept {
            return Wait{[this, &address](auto& wait) {
                return runtime.tcp->dial(scope, generation, &address, 5000, wait.tcp_done, &wait);
            }, task};
        }

        auto timer(std::uint32_t interval, std::uint64_t* task = nullptr) noexcept {
            return Wait{[=, this](auto& wait) {
                return runtime.schedule(scope, generation, interval, wait.timer_done, &wait);
            }, task};
        }

        auto read(std::uint64_t handle, nx_block_lease const& block, std::uint32_t timeout, bool exact = false) noexcept {
            return Wait{[=, this, &block](auto& wait) {
                auto operation = exact ? runtime.tcp->read_exact : runtime.tcp->read;
                return operation(scope, generation, handle, &block, 1, timeout, wait.tcp_done, &wait);
            }};
        }

        auto write(std::uint64_t handle, nx_block_lease const& block) noexcept {
            return Wait{[=, this, &block](auto& wait) {
                return runtime.tcp->write_all(scope, generation, handle, &block, 1, 30000, wait.tcp_done, &wait);
            }};
        }

        auto close(std::uint64_t& handle) noexcept -> void {
            if (handle) runtime.tcp->close(scope, std::exchange(handle, 0));
        }

        auto cancel(std::uint64_t task) noexcept -> void {
            if (task) runtime.cancel(scope, task);
        }
    };

    class Lease {
        Io* io_{};
    public:
        nx_block_lease block{};

        Lease() = default;
        Lease(Io& io, std::size_t size) noexcept : io_(&io) {
            (void)io.runtime.pool->borrow(io.scope, &size, &block, 1);
            // The pool may round capacity up. Preserve its capacity in the
            // descriptor. Use a separate length when examining the payload.
        }
        Lease(Lease const&) = delete;
        Lease(Lease&& other) noexcept : io_(other.io_), block(std::exchange(other.block, {})) {}
        auto operator=(Lease&& other) noexcept -> Lease& {
            if (this != &other) {
                release();
                io_ = other.io_;
                block = std::exchange(other.block, {});
            }
            return *this;
        }
        ~Lease() { release(); }

        auto release() noexcept -> void {
            if (block.lease) (void)io_->runtime.pool->release(io_->scope, &block.lease, 1);
            block = {};
        }
        explicit operator bool() const noexcept { return block.lease != 0; }
        auto bytes() const noexcept -> std::span<std::uint8_t> {
            return {block.buffer.base + block.buffer.offset, block.buffer.length};
        }
    };
}
