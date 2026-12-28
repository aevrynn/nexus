export module platform.os_fs;
import std;

export namespace platform {
    struct OsFileStat {
        bool exists = false;
        bool is_regular = false;
        std::uint64_t dev = 0;
        std::uint64_t ino = 0;
        std::uint64_t size = 0;
        std::int64_t mtime_sec = 0;
        std::int64_t mtime_nsec = 0;
        std::int64_t ctime_sec = 0;
        std::int64_t ctime_nsec = 0;
        auto operator==(OsFileStat const&) const -> bool = default;
    };

    // Remove a component without creating a filesystem::path or allocating a string per segment.
    [[nodiscard]] inline auto take_path_component(std::string_view& path) noexcept -> std::string_view {
        constexpr auto separators = std::filesystem::path::preferred_separator == '\\' ? "/\\" : "/";
        while (!path.empty()) {
            auto end = path.find_first_of(separators);
            auto part = path.substr(0, end);
            path = end == path.npos ? std::string_view{} : path.substr(end + 1);
            if (!part.empty()) return part;
        }
        return {};
    }

    [[nodiscard]] inline auto has_dot_component(std::string_view path, bool reject_current) noexcept -> bool {
        while (!path.empty()) {
            auto part = take_path_component(path);
            if (part == ".." || (reject_current && part == ".")) return true;
        }
        return false;
    }

    [[nodiscard]] auto is_absolute_path(std::string_view path) noexcept -> bool;
    [[nodiscard]] auto stat_file(std::string_view path, bool follow_links = true) noexcept -> OsFileStat;
    [[nodiscard]] auto ignore_sigpipe() noexcept -> bool;
    [[nodiscard]] auto reload_signal_number() noexcept -> std::optional<int>;
    [[nodiscard]] auto traffic_signal_number() noexcept -> std::optional<int>;
    auto write_fd_signal_safe(int fd, std::uint8_t byte) noexcept -> void;

    class ProcessStopEvent {
        void* handle_ = nullptr;
    public:
        ProcessStopEvent() noexcept;
        ~ProcessStopEvent();
        ProcessStopEvent(ProcessStopEvent const&) = delete;
        auto operator=(ProcessStopEvent const&) -> ProcessStopEvent& = delete;
        [[nodiscard]] auto signaled() const noexcept -> bool;
        [[nodiscard]] auto native_handle() const noexcept -> void* { return handle_; }
    };

    [[nodiscard]] auto ensure_private_directory(std::filesystem::path const& dir) -> std::expected<void, std::string>;
    [[nodiscard]] auto write_private_file_atomic(std::filesystem::path const& path, std::string_view data,
        bool canonicalize_parent = false, bool set_windows_owner_perms = true) -> std::expected<void, std::string>;

    [[nodiscard]] auto sync_native_handle(std::uintptr_t handle) noexcept -> int;
    // On Windows, FlushFileBuffers on a non-writable directory handle returns ERROR_ACCESS_DENIED (5)
    // or ERROR_INVALID_FUNCTION (1); durability for atomic replace is provided by FlushFileBuffers
    // on the temp file + MoveFileExW(..., MOVEFILE_WRITE_THROUGH). Real I/O faults and all regular-file
    // errors must still fail.
    [[nodiscard]] constexpr auto classify_windows_flush_result(
        bool flush_ok, bool is_directory, std::uint32_t win32_error) noexcept -> bool {
        if (flush_ok) return true;
        constexpr std::uint32_t kErrorInvalidFunction = 1u;
        constexpr std::uint32_t kErrorAccessDenied = 5u;
        return is_directory && (win32_error == kErrorAccessDenied || win32_error == kErrorInvalidFunction);
    }
    [[nodiscard]] auto atomic_replace_path(std::filesystem::path const& source,
        std::filesystem::path const& destination) -> std::error_code;
    [[nodiscard]] auto is_reparse_or_symlink(std::filesystem::path const& path) noexcept
        -> std::expected<bool, std::error_code>;

    struct ConfinedFileRead {
        enum class Status : std::uint8_t { ok, not_found, is_directory, forbidden, too_large, io_error };
        Status status = Status::io_error;
        std::uint64_t size = 0;
        std::string body;
    };
    [[nodiscard]] auto read_confined_regular_file(std::filesystem::path const& root, std::string_view rel_path,
        std::size_t max_bytes, bool head_only) -> ConfinedFileRead;

    [[nodiscard]] inline auto normalize_windows_pipe_name(std::string_view name) -> std::optional<std::string> {
        if (name.empty() || name.contains('\0')) return std::nullopt;
        constexpr std::string_view kPrefix = "\\\\.\\pipe\\";
        auto eq_ci = [](char a, char b) noexcept {
            auto lo = [](unsigned char c) noexcept {
                return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
            };
            return lo(static_cast<unsigned char>(a)) == lo(static_cast<unsigned char>(b));
        };
        std::string_view suffix = name;
        if (name.size() >= kPrefix.size() && std::ranges::equal(name.substr(0, kPrefix.size()), kPrefix, eq_ci)) {
            suffix = name.substr(kPrefix.size());
        } else if (name.starts_with("\\\\") || name.starts_with("//")) {
            return std::nullopt;
        }
        if (suffix.empty() || suffix.size() > 200 || suffix == "." || suffix == "..") return std::nullopt;
        for (unsigned char c : suffix) {
            if (c < 0x20 || c == 0x7f || c == '\\' || c == '/' || c == ':') return std::nullopt;
        }
        std::string out(kPrefix);
        out.append(suffix);
        return out;
    }
}
