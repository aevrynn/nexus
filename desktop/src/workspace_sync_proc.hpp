// Private bounded subprocess runner and RAII 0600 wiped temp-file helper included by desktop/src/workspace_sync.cpp.
#pragma once

namespace desktop::ws_sync_detail {
    constexpr std::size_t kMaxSyncStdoutBytes = 16u * 1024u * 1024u;
    constexpr auto kSyncProcTimeout = std::chrono::seconds(15);

    // RAII transient 0600 file that zeroes its content on disk and unlinks immediately on scope exit.
    class ScopedSecretTempFile {
        std::filesystem::path path_;
        std::size_t len_ = 0;

    public:
        ScopedSecretTempFile() = default;
        ~ScopedSecretTempFile() { wipe_and_remove(); }
        ScopedSecretTempFile(ScopedSecretTempFile const&) = delete;
        auto operator=(ScopedSecretTempFile const&) -> ScopedSecretTempFile& = delete;

        auto create(std::filesystem::path const& dir, std::string_view prefix, std::string_view content) -> bool {
            wipe_and_remove();
            std::error_code ec;
            auto base_dir = dir.empty() ? std::filesystem::temp_directory_path(ec) : dir;
            if (base_dir.empty()) return false;
            std::filesystem::create_directories(base_dir, ec);
            if (!dir.empty()) os::chmod_private_dir(base_dir);
            static std::atomic<std::uint64_t> seq{0};
            auto const n = seq.fetch_add(1, std::memory_order_relaxed);
            auto cand = base_dir / std::format(".{}.{}.{}.tmp", prefix, os::current_pid(), n);
            if (!os::write_file_exclusive_0600(cand, content, true)) return false;
            path_ = std::move(cand);
            len_ = content.size();
            return true;
        }

        auto path() const noexcept -> std::filesystem::path const& { return path_; }

        auto wipe_and_remove() noexcept -> void {
            if (path_.empty()) return;
            std::error_code ec;
            if (len_ > 0) os::overwrite_file_zeros(path_, len_);
            std::filesystem::remove(path_, ec);
            path_.clear();
            len_ = 0;
        }
    };

    inline auto run_core_sync_proc(std::vector<std::string> const& args) -> std::tuple<bool, int, std::string> {
        auto r = os::run_capture_stdout_bounded(args, kMaxSyncStdoutBytes, kSyncProcTimeout, "core process timed out after 15s");
        return {r.launched, r.exit_code, std::move(r.output)};
    }
}
