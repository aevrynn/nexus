module;
#include <boost/capy/buffers.hpp>
#include <boost/capy/cond.hpp>
#include <boost/capy/ex/work.hpp>
#include <boost/capy/ex/coro_chain.hpp>
#include <boost/capy/task.hpp>
#include <boost/capy/when_all.hpp>
#include <boost/capy/when_any.hpp>
#include <boost/capy/ex/run.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/ex/run_sync.hpp>
#include <boost/capy/ex/immediate.hpp>
#include <boost/capy/ex/execution_context.hpp>
#include <boost/capy/ex/async_waker.hpp>
#include <boost/capy/ex/async_event.hpp>
#include <boost/capy/ex/this_coro.hpp>
#include <boost/capy/ex/async_mutex.hpp>
#include <boost/capy/io/read.hpp>
#include <boost/capy/io/write.hpp>

#include <atomic>
#include <memory>
#include <mutex>
#include <tuple>
#include <type_traits>
#include <vector>
#include <utility>

export module capy;
export import coro.quitter;
export using std::is_error_condition_enum;
export namespace boost::capy { using ::boost::capy::make_error_condition; }
export namespace capy {
    namespace this_coro {
        using ::boost::capy::this_coro::environment;
        using ::boost::capy::this_coro::executor;
        using ::boost::capy::this_coro::stop_token;
    }
    using ::boost::capy::await_context;
    using ::boost::capy::execution_context;
    using ::boost::capy::const_buffer;
    using ::boost::capy::mutable_buffer;
    using ::boost::capy::work_node;
    using ::boost::capy::work_item;
    using ::boost::capy::work_queue;
    using ::boost::capy::coro_chain;
    using ::boost::capy::task;
    using ::coro::quitter;
    using ::boost::capy::when_all;
    using ::boost::capy::when_any;
    using ::boost::capy::results;
    using ::boost::capy::cond;
    using ::boost::capy::make_error_condition;
    using ::boost::capy::run;
    using ::boost::capy::run_async;
    using ::boost::capy::run_sync;
    using ::boost::capy::sync_context;
    using ::boost::capy::sync_executor;
    using ::boost::capy::immediate;
    using ::boost::capy::async_waker;
    using ::boost::capy::async_event;
    using ::boost::capy::async_mutex;
    using ::boost::capy::read;
    using ::boost::capy::write;
    using ::boost::capy::get_current_frame_allocator;
    using ::boost::capy::set_current_frame_allocator;
    inline auto is_timeout(std::error_code const& error) -> bool {
        return error == ::boost::capy::make_error_condition(::boost::capy::cond::timeout);
    }
    inline auto is_eof(std::error_code const& error) -> bool {
        return error == ::boost::capy::make_error_condition(::boost::capy::cond::eof);
    }

    struct YieldToExecutor {
        auto await_ready() const noexcept -> bool { return false; }
        auto await_suspend(std::coroutine_handle<> h, await_context const* ctx) const noexcept
            -> std::coroutine_handle<> {
            ctx->executor.post(ctx->park(h));
            return std::noop_coroutine();
        }
        auto await_resume() const noexcept -> void {}
    };

    [[nodiscard]] inline constexpr auto yield_to_executor() noexcept -> YieldToExecutor {
        return {};
    }

    // Post a move-only callable directly onto an Executor's ready queue through a
    // single intrusive work_node (no coroutine frame, always deferred, RAII teardown
    // on executor shutdown).
    template<class Executor, class Fn>
    auto post_work(Executor ex, Fn&& fn) -> void {
        using F = std::decay_t<Fn>;
        struct Node final : work_node {
            F fn;
            explicit Node(F&& f) noexcept(std::is_nothrow_move_constructible_v<F>)
                : work_node{&do_resume, &do_destroy, nullptr}, fn(std::move(f)) {}
            static void do_resume(work_node* p) {
                std::unique_ptr<Node> owned(static_cast<Node*>(p));
                owned->fn();
            }
            static void do_destroy(work_node* p) noexcept {
                delete static_cast<Node*>(p);
            }
        };
        auto* node = new Node(F(std::forward<Fn>(fn)));
        ex.post(work_item{node});
    }

    // Zero-allocation coalesced cross-thread wakeup bound to an executor context.
    // All cross-thread notify() / post_work() calls serialize against attach()/close()
    // under one mutex; because Executor::post(work_item&&) never runs inline, holding
    // the mutex across post() is deadlock-free and prevents context use-after-free.
    template<class Context>
    class BoundWake : public std::enable_shared_from_this<BoundWake<Context>> {
        struct Node final : work_node {
            std::shared_ptr<BoundWake> keepalive;
            Node() noexcept : work_node{&do_resume, &do_destroy, nullptr} {}
            static void do_resume(work_node* p) noexcept {
                auto* n = static_cast<Node*>(p);
                auto self = std::move(n->keepalive);
                if (!self) return;
                self->pending_.store(false, std::memory_order_release);
                self->ev_.set();
            }
            static void do_destroy(work_node* p) noexcept {
                auto* n = static_cast<Node*>(p);
                auto self = std::move(n->keepalive);
                if (self) self->pending_.store(false, std::memory_order_release);
            }
        };

        async_event ev_{};
        Node node_{};
        std::mutex mu_{};
        Context* ctx_{nullptr};
        std::atomic_bool pending_{false};
        bool open_{true};

        auto notify_locked() noexcept -> bool {
            if (!ctx_ || pending_.exchange(true, std::memory_order_acq_rel)) return false;
            node_.keepalive = this->shared_from_this();
            try {
                ctx_->get_executor().post(work_item{&node_});
                return true;
            } catch (...) {
                pending_.store(false, std::memory_order_release);
                auto rollback = std::move(node_.keepalive);
                return false;
            }
        }

    public:
        [[nodiscard]] auto event() noexcept -> async_event& { return ev_; }

        auto attach(Context& ctx) noexcept -> void {
            std::lock_guard lk(mu_);
            ctx_ = &ctx;
            open_ = true;
        }

        auto attach_if_open(Context& ctx) noexcept -> void {
            std::lock_guard lk(mu_);
            if (open_) ctx_ = &ctx;
        }

        auto notify() noexcept -> bool {
            std::lock_guard lk(mu_);
            if (!open_) return false;
            return notify_locked();
        }

        auto notify_and_close() noexcept -> void {
            std::lock_guard lk(mu_);
            (void)notify_locked();
            open_ = false;
        }

        template<class Fn>
        auto with_lock_and_notify(Fn&& fn) -> bool {
            std::lock_guard lk(mu_);
            if (!open_ || !ctx_) return false;
            if (!std::forward<Fn>(fn)()) return false;
            (void)notify_locked();
            return true;
        }

        template<class Fn>
        auto post_work(Fn&& fn) noexcept -> bool {
            std::lock_guard lk(mu_);
            if (!open_ || !ctx_) return false;
            try {
                ::capy::post_work(ctx_->get_executor(), std::forward<Fn>(fn));
                return true;
            } catch (...) {
                return false;
            }
        }

        auto close() noexcept -> void {
            std::lock_guard lk(mu_);
            open_ = false;
            ctx_ = nullptr;
        }
    };

    // Single-slot intrusive work_node for zero-allocation coalesced callbacks.
    // Caller ensures at most one submission is queued at a time (e.g. via atomic_bool).
    template<class ResumeFn, class DestroyFn>
    class IntrusiveWorkNode final : work_node {
        ResumeFn resume_;
        DestroyFn destroy_;
        static void do_resume(work_node* p) noexcept {
            static_cast<IntrusiveWorkNode*>(p)->resume_();
        }
        static void do_destroy(work_node* p) noexcept {
            static_cast<IntrusiveWorkNode*>(p)->destroy_();
        }
    public:
        IntrusiveWorkNode(ResumeFn r, DestroyFn d) noexcept
            : work_node{&do_resume, &do_destroy, nullptr},
              resume_(std::move(r)), destroy_(std::move(d)) {}
        [[nodiscard]] auto item() noexcept -> work_item { return work_item{this}; }
    };
}

// Emit the common join state machines once, before Clang splits each
// coroutine into resume and destroy functions in the importing units.
namespace capy::detail {
    using JoinTask = task<results<>>;
}
template auto boost::capy::when_all(::capy::detail::JoinTask, ::capy::detail::JoinTask)
    -> capy::task<capy::results<std::tuple<>, std::tuple<>>>;
template auto boost::capy::when_all(::capy::detail::JoinTask, ::capy::detail::JoinTask, ::capy::detail::JoinTask)
    -> capy::task<capy::results<std::tuple<>, std::tuple<>, std::tuple<>>>;
template auto boost::capy::when_all(std::vector<::capy::detail::JoinTask>&&) -> capy::task<capy::results<>>;
