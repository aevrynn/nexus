export module state.fakeip;
import std;
import functional;
export import state.core;
export import state.fakeip_types;
import state.lock;
import state.file;

export namespace state {
    class FakeIpStore {
        struct StableRowStore {
            static constexpr std::size_t kChunk = 256;
            std::vector<std::unique_ptr<std::array<FakeIpRow, kChunk>>> chunks_;
            std::size_t size_ = 0;

            [[nodiscard]] auto size() const noexcept -> std::size_t;
            [[nodiscard]] auto operator[](std::size_t idx) const noexcept -> FakeIpRow const&;
            [[nodiscard]] auto ptr(std::size_t idx) const noexcept -> FakeIpRow const*;
            auto reserve(std::size_t n) -> void;
            auto push_back(FakeIpRow&& row) -> std::uint32_t;
            auto pop_to(std::size_t new_size) noexcept -> void;
        };

        struct ForwardIndex {
            static constexpr std::uint32_t kEmpty = std::numeric_limits<std::uint32_t>::max();
            std::vector<std::uint32_t> slots_;
            std::size_t count_ = 0;
            std::array<std::uint8_t, 16> hash_key_{};

            ForwardIndex() noexcept;
            ~ForwardIndex();
            ForwardIndex(ForwardIndex const&) = delete;
            auto operator=(ForwardIndex const&) -> ForwardIndex& = delete;
            [[nodiscard]] auto hash_key(std::uint64_t view, std::string_view domain) const noexcept -> std::size_t;
            [[nodiscard]] auto find(StableRowStore const& rows, std::uint64_t view, std::string_view domain) const noexcept
                -> std::optional<std::uint32_t>;
            auto rehash(StableRowStore const& rows, std::size_t new_cap) -> void;
            auto reserve(StableRowStore const& rows, std::size_t expected) -> void;
            auto insert(StableRowStore const& rows, std::uint32_t idx) -> void;
            auto erase_index(StableRowStore const& rows, std::uint32_t idx) noexcept -> void;
        };

        InstanceLock directory_;
        FakeIpScope scope_;
        FakeIpMeta meta_;
        FakeIpMeta const wal_identity_;
        CrashMode mode_;
        File wal_;
        StableRowStore rows_;
        std::size_t persisted_count_ = 0, flushing_count_ = 0, pending_count_ = 0;
        std::size_t wal_bytes_;
        std::size_t wal_limit_;
        std::uint64_t pool_capacity_;
        std::uint64_t cursor_;
        ForwardIndex forward_;
        mutable std::mutex mutex_;
        std::condition_variable changed_, flushed_;
        std::vector<FakeIpRow const*> batch_ptrs_, all_ptrs_;
        std::optional<StateError> last_error_;
        std::uint64_t flush_epoch_ = 0;
        std::size_t flush_waiters_ = 0;
        bool stopping_ = false, started_ = false, flushing_ = false, flush_requested_ = false, worker_running_ = false;
        std::thread worker_;

        FakeIpStore(InstanceLock locked, FakeIpScope spec, FakeIpMeta header, CrashMode crash, File file,
                    FakeIpReplay replay, std::size_t wal_threshold);
        auto stop_worker() noexcept -> std::optional<StateError>;
        auto append_and_sync_batch(std::size_t base_seq, std::span<FakeIpRow const* const> ptrs,
            std::size_t pre_wal_bytes, bool& synced)
            -> std::expected<std::size_t, StateError>;
        auto compact_locked() noexcept -> std::optional<StateError>;
        auto drive() -> void;

    public:
        FakeIpStore(FakeIpStore const&) = delete;
        auto operator=(FakeIpStore const&) -> FakeIpStore& = delete;
        ~FakeIpStore();
        [[nodiscard]] static auto open(std::filesystem::path const& root, FakeIpScope scope, CrashMode mode,
            std::optional<std::size_t> wal_limit = std::nullopt)
            -> std::expected<std::unique_ptr<FakeIpStore>, StateError>;
        [[nodiscard]] auto wal_limit() const noexcept -> std::size_t;
        // Called while attaching the runtime pool, before the first allocation.
        [[nodiscard]] auto visit_recovered(functional::function_ref<bool(FakeIpRow const&)> visit) const -> bool;
        [[nodiscard]] auto assign(std::string_view canonical, std::uint64_t view)
            -> std::expected<std::uint32_t, StateError>;
        [[nodiscard]] auto flush() -> std::expected<void, StateError>;
        [[nodiscard]] auto stop() -> std::expected<void, StateError>;
    };
}
