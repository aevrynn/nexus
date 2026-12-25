export module desktop.workspace_staging;

import std;
import desktop.workspace_models;

export namespace desktop_ui_helpers {
    // Owns a temporary file ONLY after exclusive private creation (O_EXCL / CREATE_NEW) succeeds.
    // Cleanup never touches or deletes a path that creation refused to create.
    struct ScopedTempFile {
        std::filesystem::path path;
        bool ok = false;

        ScopedTempFile() = default;
        ScopedTempFile(ScopedTempFile const&) = delete;
        auto operator=(ScopedTempFile const&) -> ScopedTempFile& = delete;
        ScopedTempFile(ScopedTempFile&& o) noexcept
            : path(std::move(o.path)), ok(std::exchange(o.ok, false)) {
            o.path.clear();
        }
        auto operator=(ScopedTempFile&& o) noexcept -> ScopedTempFile& {
            if (this != &o) {
                wipe_and_remove();
                path = std::move(o.path);
                ok = std::exchange(o.ok, false);
                o.path.clear();
            }
            return *this;
        }
        ~ScopedTempFile() { wipe_and_remove(); }

        [[nodiscard]] auto create_private_exclusive(std::filesystem::path candidate, std::string_view content) -> bool;
        auto wipe_and_remove() noexcept -> void;
    };

    struct ScopedPrivateDir {
        std::filesystem::path path;
        bool committed = false;

        ScopedPrivateDir() = default;
        explicit ScopedPrivateDir(std::filesystem::path p) : path(std::move(p)) {}
        ScopedPrivateDir(ScopedPrivateDir const&) = delete;
        auto operator=(ScopedPrivateDir const&) -> ScopedPrivateDir& = delete;
        ~ScopedPrivateDir() { cleanup(); }

        auto commit() noexcept -> void { committed = true; }
        [[nodiscard]] auto release() noexcept -> std::filesystem::path {
            committed = true;
            return std::exchange(path, {});
        }
        auto cleanup() noexcept -> void;
    };

    // Monotonically increasing cancellation generation for async UI imports (invalidated on modal dismissal/tab switch).
    struct ImportCancellationToken {
        std::atomic<std::uint64_t> generation{0};

        [[nodiscard]] auto begin() noexcept -> std::uint64_t {
            return generation.fetch_add(1, std::memory_order_acq_rel) + 1;
        }

        auto invalidate() noexcept -> std::uint64_t {
            return generation.fetch_add(1, std::memory_order_acq_rel) + 1;
        }

        [[nodiscard]] auto is_current(std::uint64_t token) const noexcept -> bool {
            return token != 0 && generation.load(std::memory_order_acquire) == token;
        }
    };

    auto extract_kdl_quoted_strings(std::string_view kdl, bool* parse_ok = nullptr) -> std::vector<std::string>;

    enum class StagingScanStatus : std::uint8_t {
        complete,
        missing,
        error,
    };

    struct StagingDirScanResult {
        StagingScanStatus status = StagingScanStatus::error;
        std::vector<std::filesystem::path> files;
        std::vector<std::filesystem::path> subdirs;
    };

    // Strictly non-throwing directory tree scan using std::error_code overloads ONLY.
    // Never calls throwing ++it or status(); any scan/stat/permission/symlink anomaly yields status == error.
    [[nodiscard]] auto scan_staging_dir_nonthrowing(std::filesystem::path const& root_dir) noexcept
        -> StagingDirScanResult;

    enum class PathCompareResult : std::uint8_t {
        different,
        same,
        indeterminate,
    };

    [[nodiscard]] auto compare_staged_file_path(
        std::filesystem::path const& staged_file,
        std::filesystem::path const& candidate) noexcept -> PathCompareResult;

    // Post-commit best-effort pruning for an already-transferred staging directory.
    // Strictly non-throwing and fail-safe: NEVER treats a scan/stat/parse/compare error as zero references,
    // and deletes/prunes ONLY after a complete, error-free scan confirms zero references (or proven unreferenced siblings).
    // Returns true iff the staging directory is retained on disk (including fail-safe retention on scan errors).
    [[nodiscard]] auto prune_committed_ovpn_staging_dir(
        std::filesystem::path const& staged_dir,
        std::span<desktop::OutboundItem const> committed_items) noexcept -> bool;

    // Transfers staging ownership immediately out of the rollback guard, then runs non-throwing post-commit pruning.
    // Returns true iff the staging directory is retained on disk.
    auto finalize_ovpn_staging_dir(
        ScopedPrivateDir& staged,
        std::span<desktop::OutboundItem const> committed_items) noexcept -> bool;

    // Commits a workspace change and immediately transfers staging ownership out of the rollback guard
    // at DB commit so no armed rollback/delete guard remains alive across or after a successful commit.
    template <typename CommitFn>
    auto commit_ovpn_staging_transfer(
        ScopedPrivateDir& staged,
        std::size_t added_count,
        desktop::WorkspaceDocument const& committed_doc,
        CommitFn&& commit_fn,
        bool* retained_out = nullptr) -> bool {
        if (!std::forward<CommitFn>(commit_fn)()) {
            staged.cleanup();
            if (retained_out) *retained_out = false;
            return false;
        }
        auto const committed_dir = staged.release();
        auto const count = std::min(added_count, committed_doc.outbounds.size());
        auto const committed_span = std::span<desktop::OutboundItem const>(committed_doc.outbounds).last(count);
        bool const retained = prune_committed_ovpn_staging_dir(committed_dir, committed_span);
        if (retained_out) *retained_out = retained;
        return true;
    }
}
