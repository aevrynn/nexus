export module desktop.os;

import std;

export namespace desktop::os {
    enum class HostOs : std::uint8_t {
        linux_os,
        windows,
        macos,
        other,
    };

    struct CapturedProcResult {
        bool launched = false;
        int exit_code = -1;
        std::string output;
    };

    struct UnixAcceptResult {
        int fd = -1;
        bool retry = false;
    };

    [[nodiscard]] auto current_host_os() noexcept -> HostOs;
    [[nodiscard]] auto current_platform_name() noexcept -> std::string_view;
    [[nodiscard]] auto current_executable_dir() -> std::filesystem::path;

    // Difference between the platform's suspend-aware and awake clocks.
    [[nodiscard]] auto suspended_time() noexcept -> std::optional<std::chrono::milliseconds>;
    struct ResumeDetector {
        std::optional<std::chrono::milliseconds> previous;
        auto observe(std::optional<std::chrono::milliseconds> sample) noexcept -> bool {
            if (!sample) return false;
            auto before = std::exchange(previous, sample);
            // Ignore clock read skew and coarse Windows clock resolution.
            return before && *sample - *before >= std::chrono::milliseconds(500);
        }
    };

    auto ignore_sigpipe() noexcept -> void;
    [[nodiscard]] auto current_pid() noexcept -> std::uint64_t;
    [[nodiscard]] auto current_uid() noexcept -> std::uint32_t;
    auto reclaim_os_heap() noexcept -> void;

    [[nodiscard]] auto system_exec_fallback_dirs() noexcept -> std::span<std::string_view const>;
    [[nodiscard]] auto default_temp_fallback_dir() -> std::filesystem::path;
    [[nodiscard]] auto detect_system_locale_raw() -> std::string;

    [[nodiscard]] inline auto path_to_utf8(std::filesystem::path const& p) -> std::string {
        auto u8 = p.u8string();
        return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
    }

    [[nodiscard]] auto is_executable_file(std::filesystem::path const& path) -> bool;
    [[nodiscard]] auto resolve_trusted_root_executable(std::filesystem::path const& path)
        -> std::optional<std::filesystem::path>;
    [[nodiscard]] auto validate_executable_file_perms(std::filesystem::path const& path)
        -> std::expected<void, std::string>;

    auto chmod_private_dir(std::filesystem::path const& dir) noexcept -> void;
    [[nodiscard]] auto secure_verify_private_dir(std::filesystem::path const& dir, std::string_view label)
        -> std::expected<void, std::string>;
    auto ensure_private_db_perms(std::filesystem::path const& db_path) noexcept -> void;
    auto precreate_private_file(std::filesystem::path const& path) noexcept -> void;

    [[nodiscard]] auto write_file_atomic_0600(std::filesystem::path const& path, std::string_view content) -> bool;
    [[nodiscard]] auto write_file_exclusive_0600(
        std::filesystem::path const& path,
        std::string_view content,
        bool owner_only_dacl = true) -> bool;
    // Returns true if created, false if already existed, or error message.
    [[nodiscard]] auto create_private_dir_exclusive(std::filesystem::path const& dir)
        -> std::expected<bool, std::string>;
    [[nodiscard]] inline auto ensure_private_dir(std::filesystem::path const& dir, std::string_view label)
        -> std::expected<void, std::string> {
        if (dir.empty()) return std::unexpected(std::string(label) + " is empty");
        std::error_code ec;
        if (auto parent = dir.parent_path(); !parent.empty()) std::filesystem::create_directories(parent, ec);
        if (ec) return std::unexpected(std::string(label) + ": " + ec.message());
        if (auto created = create_private_dir_exclusive(dir); !created)
            return std::unexpected(std::string(label) + ": " + created.error());
        return secure_verify_private_dir(dir, label);
    }
    auto overwrite_file_zeros(std::filesystem::path const& path, std::size_t len) noexcept -> void;
    [[nodiscard]] auto fill_random_bytes(std::span<unsigned char> out) noexcept -> bool;

    [[nodiscard]] auto open_folder_in_os(std::filesystem::path const& dir) -> std::expected<void, std::string>;
    [[nodiscard]] auto copy_text_to_clipboard(std::string const& text) -> bool;
    [[nodiscard]] auto read_text_from_clipboard() -> std::string;

    enum class CaptureOutput { stdout_only, combined };
    [[nodiscard]] auto run_capture_bounded(
        std::vector<std::string> const& args,
        std::size_t max_bytes,
        std::chrono::milliseconds timeout,
        std::string_view timeout_msg,
        CaptureOutput streams = CaptureOutput::stdout_only) -> CapturedProcResult;

    [[nodiscard]] auto accept_unix_same_uid(int listen_fd, std::uint32_t expected_uid) -> UnixAcceptResult;

    class TcpStream {
        std::uintptr_t handle_ = kInvalidHandle;

    public:
        static constexpr std::uintptr_t kInvalidHandle = static_cast<std::uintptr_t>(-1);

        TcpStream() = default;
        explicit TcpStream(std::uintptr_t handle) noexcept : handle_(handle) {}
        ~TcpStream();
        TcpStream(TcpStream const&) = delete;
        auto operator=(TcpStream const&) -> TcpStream& = delete;
        TcpStream(TcpStream&& other) noexcept : handle_(std::exchange(other.handle_, kInvalidHandle)) {}
        auto operator=(TcpStream&& other) noexcept -> TcpStream&;

        [[nodiscard]] auto valid() const noexcept -> bool { return handle_ != kInvalidHandle; }
        auto close() noexcept -> void;
        // Wakes I/O from a stop callback. Only the owner closes the handle.
        auto interrupt() const noexcept -> void;

        [[nodiscard]] static auto connect(
            std::string const& host,
            std::uint16_t port,
            std::chrono::milliseconds timeout,
            std::string_view resolve_err,
            std::string_view connect_err) -> std::expected<TcpStream, std::string>;

        [[nodiscard]] auto send_all(std::string_view data, std::stop_token stop = {}) -> bool;
        // Returns >0 if readable, 0 on timeout/EINTR, <0 on error.
        [[nodiscard]] auto poll_readable(int timeout_ms) -> int;
        // Returns >0 bytes read, 0 on EOF, <0 on error (retries EINTR).
        [[nodiscard]] auto recv_some(std::span<char> buf) -> std::ptrdiff_t;
    };
}

namespace desktop::os::detail {
    [[nodiscard]] auto run_posix_clipboard_write(char const* const argv[], std::string const& text) -> bool;
    [[nodiscard]] auto run_posix_clipboard_read(char const* const argv[]) -> std::string;
    [[nodiscard]] auto spawn_detached_posix_open(char const* tool, std::filesystem::path const& dir, bool redirect_stdio)
        -> std::expected<void, std::string>;
    [[nodiscard]] auto copy_text_to_x11_wayland_clipboard(std::string const& text) -> bool;
    [[nodiscard]] auto read_text_from_x11_wayland_clipboard() -> std::string;
}
