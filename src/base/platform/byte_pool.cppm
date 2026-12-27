// Reclaimable thread-local fixed-size byte buffer pool for hot-path I/O.
export module platform.byte_pool;
import std;
import platform.socket_options;

export namespace platform {
    template<std::size_t Size, std::size_t MaxCached = 32>
    class ThreadLocalBytePool {
        struct Pool {
            // Only the pointer cache is inline. The checked-out buffers remain
            // unbounded and are returned to the pool of the releasing thread.
            std::array<std::unique_ptr<std::uint8_t[]>, MaxCached> free;
            std::size_t count = 0;
            static auto reclaim(void* p) noexcept -> void {
                auto& pool=*static_cast<Pool*>(p);
                while (pool.count) pool.free[--pool.count].reset();
            }
            Pool() noexcept {
                platform::register_thread_reclaim_hook(&reclaim, this);
            }
            ~Pool() { platform::unregister_thread_reclaim_hook(&reclaim, this); }
        };

        static auto local_pool() noexcept -> Pool& {
            thread_local Pool pool;
            return pool;
        }

        std::unique_ptr<std::uint8_t[]> ptr_;

    public:
        static constexpr std::size_t size = Size;
        ThreadLocalBytePool() noexcept = default;
        ~ThreadLocalBytePool() { reset(); }
        ThreadLocalBytePool(ThreadLocalBytePool const&) = delete;
        auto operator=(ThreadLocalBytePool const&) -> ThreadLocalBytePool& = delete;
        ThreadLocalBytePool(ThreadLocalBytePool&& o) noexcept : ptr_(std::move(o.ptr_)) {}
        auto operator=(ThreadLocalBytePool&& o) noexcept -> ThreadLocalBytePool& {
            if (this != &o) {
                reset();
                ptr_ = std::move(o.ptr_);
            }
            return *this;
        }

        auto acquire() noexcept -> bool {
            if (ptr_) return true;
            auto& pool = local_pool();
            if (pool.count) {
                ptr_ = std::move(pool.free[--pool.count]);
                return true;
            }
            ptr_.reset(new (std::nothrow) std::uint8_t[Size]);
            return ptr_ != nullptr;
        }

        auto reset() noexcept -> void {
            if (!ptr_) return;
            auto& pool = local_pool();
            if (pool.count < MaxCached) pool.free[pool.count++] = std::move(ptr_);
            else ptr_.reset();
        }

        [[nodiscard]] auto get() const noexcept -> std::uint8_t* { return ptr_.get(); }
        [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }
    };
}
