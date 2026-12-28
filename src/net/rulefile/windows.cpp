module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

module rulefile;
import std;
import platform.os_fs;

namespace rulefile {
    namespace {
        constexpr std::size_t private_file_capacity = 1048577;

        auto win_error(std::string_view action, DWORD err = ::GetLastError()) -> std::unexpected<std::string> {
            return std::unexpected(std::format("{}: {}", action, std::system_category().message(static_cast<int>(err))));
        }

        struct WinHandle {
            HANDLE value = INVALID_HANDLE_VALUE;
            static auto is_valid(HANDLE h) noexcept -> bool { return h != nullptr && h != INVALID_HANDLE_VALUE; }
            explicit WinHandle(HANDLE h = INVALID_HANDLE_VALUE) noexcept : value(h) {}
            WinHandle(WinHandle const&) = delete;
            auto operator=(WinHandle const&) -> WinHandle& = delete;
            ~WinHandle() { if (is_valid(value)) ::CloseHandle(value); }
            auto release() noexcept -> HANDLE { return std::exchange(value, INVALID_HANDLE_VALUE); }
            auto close_checked() noexcept -> bool {
                auto h = release();
                return !is_valid(h) || ::CloseHandle(h) != 0;
            }
        };

        auto is_regular_non_reparse(HANDLE h) noexcept -> bool {
            BY_HANDLE_FILE_INFORMATION info{};
            return ::GetFileInformationByHandle(h, &info) != 0 &&
                (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
        }

        auto current_user_sid(std::vector<std::byte>& tok_buf) noexcept -> PSID {
            HANDLE raw_tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_tok)) return nullptr;
            WinHandle tok(raw_tok);
            DWORD need = 0;
            (void)::GetTokenInformation(tok.value, TokenUser, nullptr, 0, &need);
            if (!need || need > 65536) return nullptr;
            try { tok_buf.resize(need); } catch (...) { return nullptr; }
            if (!::GetTokenInformation(tok.value, TokenUser, tok_buf.data(), need, &need)) return nullptr;
            auto* cur_user = reinterpret_cast<TOKEN_USER const*>(tok_buf.data())->User.Sid;
            return (cur_user && ::IsValidSid(cur_user)) ? cur_user : nullptr;
        }

        struct PrivateSecurityAttributes {
            std::vector<std::byte> tok_buf;
            PACL dacl = nullptr;
            SECURITY_DESCRIPTOR sd{};
            SECURITY_ATTRIBUTES sa{};

            PrivateSecurityAttributes() = default;
            PrivateSecurityAttributes(PrivateSecurityAttributes const&) = delete;
            auto operator=(PrivateSecurityAttributes const&) -> PrivateSecurityAttributes& = delete;
            ~PrivateSecurityAttributes() { if (dacl) ::LocalFree(dacl); }

            auto init() -> std::expected<void, std::string> {
                PSID cur_user = current_user_sid(tok_buf);
                if (!cur_user) return win_error("query current user SID");
                EXPLICIT_ACCESS_W ea{};
                ea.grfAccessPermissions = FILE_ALL_ACCESS;
                ea.grfAccessMode = SET_ACCESS;
                ea.grfInheritance = NO_INHERITANCE;
                ::BuildTrusteeWithSidW(&ea.Trustee, cur_user);
                if (DWORD err = ::SetEntriesInAclW(1, &ea, nullptr, &dacl); err != ERROR_SUCCESS || !dacl)
                    return win_error("build private file DACL", err ? err : ERROR_ACCESS_DENIED);
                if (!::InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
                    !::SetSecurityDescriptorOwner(&sd, cur_user, FALSE) ||
                    !::SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE) ||
                    !::SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
                    return win_error("initialize private security descriptor");
                sa.nLength = sizeof(sa);
                sa.lpSecurityDescriptor = &sd;
                sa.bInheritHandle = FALSE;
                return {};
            }
        };

        auto is_absolute_win_path(std::string_view path) noexcept -> bool {
            if (path.empty() || path.find('\0') != path.npos) return false;
            std::filesystem::path p{std::string(path)};
            return p.is_absolute();
        }
    }

    auto read_regular_file(std::string_view path, std::size_t max_bytes) -> std::expected<std::string, std::string> {
        if (path.find('\0') != std::string_view::npos) return std::unexpected("invalid input path");
        if (max_bytes == 0) max_bytes = max_file_bytes;
        std::filesystem::path p{std::string(path)};
        if (auto sym = platform::is_reparse_or_symlink(p); sym && *sym)
            return std::unexpected("input must be a regular file");
        WinHandle input(::CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (input.value == INVALID_HANDLE_VALUE) return win_error("open input");
        if (!is_regular_non_reparse(input.value)) return std::unexpected("input must be a regular file");
        LARGE_INTEGER sz{};
        if (!::GetFileSizeEx(input.value, &sz)) return win_error("inspect input");
        auto too_large = [&]() {
            return std::unexpected(max_bytes == max_file_bytes ? std::string("input exceeds 32 MiB")
                : std::format("input exceeds {} bytes", max_bytes));
        };
        if (sz.QuadPart < 0 || static_cast<std::uint64_t>(sz.QuadPart) > max_bytes) return too_large();
        std::string data;
        char buffer[8192];
        for (;;) {
            DWORD n = 0;
            if (!::ReadFile(input.value, buffer, sizeof(buffer), &n, nullptr)) return win_error("read input");
            if (n == 0) return data;
            if (static_cast<std::size_t>(n) > max_bytes - data.size()) return too_large();
            data.append(buffer, static_cast<std::size_t>(n));
        }
    }

    MappedFile::MappedFile(void* data, std::size_t size, std::uintptr_t handle) noexcept
        : data_(data), size_(size), handle_(handle) {}
    MappedFile::~MappedFile() {
        if (data_) ::UnmapViewOfFile(data_);
        if (handle_) ::CloseHandle(reinterpret_cast<HANDLE>(handle_));
    }
    MappedFile::MappedFile(MappedFile&& other) noexcept
        : data_(std::exchange(other.data_, nullptr)), size_(std::exchange(other.size_, 0)),
          handle_(std::exchange(other.handle_, 0)) {}
    auto MappedFile::operator=(MappedFile&& other) noexcept -> MappedFile& {
        if (this != &other) {
            if (data_) ::UnmapViewOfFile(data_);
            if (handle_) ::CloseHandle(reinterpret_cast<HANDLE>(handle_));
            data_ = std::exchange(other.data_, nullptr);
            size_ = std::exchange(other.size_, 0);
            handle_ = std::exchange(other.handle_, 0);
        }
        return *this;
    }

    auto map_regular_file(std::string_view path, std::size_t max_bytes) -> std::expected<MappedFile, std::string> {
        if (path.find('\0') != std::string_view::npos) return std::unexpected("invalid input path");
        if (max_bytes == 0) max_bytes = max_mapped_file_bytes;
        std::filesystem::path p{std::string(path)};
        if (auto sym = platform::is_reparse_or_symlink(p); sym && *sym)
            return std::unexpected("mapped input must be a regular file");
        WinHandle input(::CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (input.value == INVALID_HANDLE_VALUE) return win_error("open mapped file");
        if (!is_regular_non_reparse(input.value)) return std::unexpected("mapped input must be a regular file");
        LARGE_INTEGER sz{};
        if (!::GetFileSizeEx(input.value, &sz)) return win_error("inspect mapped file");
        if (sz.QuadPart <= 0 || static_cast<std::uint64_t>(sz.QuadPart) > max_bytes)
            return std::unexpected(std::format("mapped file size must be 1..{} bytes", max_bytes));
        WinHandle mapping(::CreateFileMappingW(input.value, nullptr, PAGE_READONLY, 0, 0, nullptr));
        if (!WinHandle::is_valid(mapping.value)) return win_error("create file mapping");
        void* view = ::MapViewOfFile(mapping.value, FILE_MAP_READ, 0, 0, 0);
        if (!view) return win_error("map view of file");
        return MappedFile(view, static_cast<std::size_t>(sz.QuadPart),
            reinterpret_cast<std::uintptr_t>(mapping.release()));
    }

    PrivateFile::PrivateFile(std::unique_ptr<char[]>&& data, std::size_t size, std::size_t capacity) noexcept
        : data_(std::move(data)), size_(size), capacity_(capacity) {}
    PrivateFile::~PrivateFile() { if (data_) ::SecureZeroMemory(data_.get(), capacity_); }
    PrivateFile::PrivateFile(PrivateFile&& other) noexcept
        : data_(std::move(other.data_)), size_(std::exchange(other.size_, 0)), capacity_(std::exchange(other.capacity_, 0)) {}
    auto PrivateFile::operator=(PrivateFile&& other) noexcept -> PrivateFile& {
        if (this != &other) {
            if (data_) ::SecureZeroMemory(data_.get(), capacity_);
            data_ = std::move(other.data_);
            size_ = std::exchange(other.size_, 0);
            capacity_ = std::exchange(other.capacity_, 0);
        }
        return *this;
    }

    auto read_private_file(std::string_view path) -> std::expected<PrivateFile, std::string> {
        if (!is_absolute_win_path(path)) return std::unexpected("private file path must be absolute");
        std::filesystem::path p{std::string(path)};
        WinHandle input(::CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (input.value == INVALID_HANDLE_VALUE) return win_error("open private file");
        if (!is_regular_non_reparse(input.value))
            return std::unexpected("private file must be a regular file");
        LARGE_INTEGER sz{};
        if (!::GetFileSizeEx(input.value, &sz)) return win_error("inspect private file");
        if (sz.QuadPart < 0 || sz.QuadPart > 1048576) return std::unexpected("private file exceeds 1 MiB");
        auto const init_cap = std::min<std::size_t>(private_file_capacity, std::max<std::size_t>(static_cast<std::size_t>(sz.QuadPart) + 1, 256));
        PrivateFile data(std::make_unique_for_overwrite<char[]>(init_cap), 0, init_cap);
        while (data.size_ < private_file_capacity) {
            if (data.size_ == data.capacity_) {
                auto const next_cap = std::min<std::size_t>(private_file_capacity, data.capacity_ * 2);
                auto fresh = std::make_unique_for_overwrite<char[]>(next_cap);
                std::memcpy(fresh.get(), data.data_.get(), data.size_);
                ::SecureZeroMemory(data.data_.get(), data.capacity_);
                data.data_ = std::move(fresh);
                data.capacity_ = next_cap;
            }
            DWORD n = 0;
            DWORD chunk = static_cast<DWORD>(data.capacity_ - data.size_);
            if (!::ReadFile(input.value, data.data_.get() + data.size_, chunk, &n, nullptr))
                return win_error("read private file");
            if (n == 0) break;
            data.size_ += static_cast<std::size_t>(n);
        }
        if (!data.size_ || data.size_ > 1048576)
            return std::unexpected("private file must contain 1..1048576 bytes");
        return data;
    }

    auto read_password_file(std::string_view path) -> std::expected<std::string, std::string> {
        if (!is_absolute_win_path(path)) return std::unexpected("password path must be absolute");
        std::filesystem::path p{std::string(path)};
        WinHandle input(::CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (input.value == INVALID_HANDLE_VALUE) return win_error("open password file");
        if (!is_regular_non_reparse(input.value))
            return std::unexpected("password file must be a regular file");
        std::array<char, 257> data{};
        struct WipeBuffer {
            std::array<char, 257>& bytes;
            ~WipeBuffer() { ::SecureZeroMemory(bytes.data(), bytes.size()); }
        } wipe{data};
        std::size_t size = 0;
        while (size < data.size()) {
            DWORD n = 0;
            if (!::ReadFile(input.value, data.data() + size, static_cast<DWORD>(data.size() - size), &n, nullptr))
                return win_error("read password file");
            if (n == 0) break;
            size += static_cast<std::size_t>(n);
        }
        if (size && data[size - 1] == '\n') --size;
        if (size && data[size - 1] == '\r') --size;
        if (size == 0 || size > 255 || !std::all_of(data.begin(), data.begin() + size,
            [](unsigned char c) { return c >= 32 && c <= 126; }))
            return std::unexpected("password must be 1..255 printable ASCII bytes with at most one trailing newline");
        return std::string(data.data(), size);
    }

    static auto publish(std::string_view path, std::string_view data, bool replace,
                        platform::OsFileStat const* expected = nullptr) -> std::expected<void, std::string> {
        if (path.find('\0') != std::string_view::npos) return std::unexpected("invalid output path");
        std::filesystem::path output{std::string(path)};
        auto filename = output.filename().string();
        if (filename.empty() || filename == "." || filename == "..") return std::unexpected("invalid output filename");
        auto parent_path = output.parent_path().empty() ? std::filesystem::path(".") : output.parent_path();
        if (!replace) {
            WinHandle direct(::CreateFileW(output.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (direct.value == INVALID_HANDLE_VALUE)
                return win_error("publish output (existing files are never overwritten)");
            std::size_t written = 0;
            while (written < data.size()) {
                DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - written, 0x7fffffff));
                DWORD n = 0;
                if (!::WriteFile(direct.value, data.data() + written, chunk, &n, nullptr) || n == 0) {
                    DWORD err = ::GetLastError();
                    direct.close_checked();
                    ::DeleteFileW(output.c_str());
                    return win_error("write output", err);
                }
                written += n;
            }
            if (!direct.close_checked()) return win_error("close output");
            return {};
        }
        PrivateSecurityAttributes priv_sa;
        if (auto ok = priv_sa.init(); !ok) return ok;
        static std::atomic<std::uint64_t> tmp_seq{0};
        auto const seq = tmp_seq.fetch_add(1, std::memory_order_relaxed);
        auto tmp = parent_path / (".nexus-tmp-" + std::to_string(::GetCurrentProcessId()) + "-" + std::to_string(seq) + "-" + filename);
        ::DeleteFileW(tmp.c_str());
        WinHandle file(::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, &priv_sa.sa, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!WinHandle::is_valid(file.value)) return win_error("create temporary file");
        std::size_t written = 0;
        while (written < data.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - written, 0x7fffffff));
            DWORD n = 0;
            if (!::WriteFile(file.value, data.data() + written, chunk, &n, nullptr) || n == 0) {
                DWORD err = ::GetLastError();
                file.close_checked();
                ::DeleteFileW(tmp.c_str());
                return win_error("write temporary file", err);
            }
            written += n;
        }
        if (platform::sync_native_handle(reinterpret_cast<std::uintptr_t>(file.value)) < 0) {
            file.close_checked();
            ::DeleteFileW(tmp.c_str());
            return win_error("synchronize temporary file");
        }
        if (!file.close_checked()) { ::DeleteFileW(tmp.c_str()); return win_error("close temporary file"); }
        if (expected && *expected != platform::stat_file(path, false)) {
            ::DeleteFileW(tmp.c_str());
            return std::unexpected("output changed during publication");
        }
        if (auto ec = platform::atomic_replace_path(tmp, output)) {
            ::DeleteFileW(tmp.c_str());
            return std::unexpected("replace output: " + ec.message());
        }
        return {};
    }

    auto publish_new_file(std::string_view path, std::string_view data) -> std::expected<void, std::string> {
        return publish(path, data, false);
    }
    auto replace_file(std::string_view path, std::string_view data, platform::OsFileStat const* expected) -> std::expected<void, std::string> {
        return publish(path, data, true, expected);
    }

    ExclusiveFileLock::ExclusiveFileLock(std::uintptr_t handle) noexcept : handle_(handle), valid_(true) {}
    ExclusiveFileLock::~ExclusiveFileLock() {
        if (valid_) {
            HANDLE h = reinterpret_cast<HANDLE>(handle_);
            OVERLAPPED ol{};
            (void)::UnlockFileEx(h, 0, MAXDWORD, MAXDWORD, &ol);
            (void)::CloseHandle(h);
        }
    }
    ExclusiveFileLock::ExclusiveFileLock(ExclusiveFileLock&& other) noexcept
        : handle_(std::exchange(other.handle_, 0)), valid_(std::exchange(other.valid_, false)) {}
    auto ExclusiveFileLock::operator=(ExclusiveFileLock&& other) noexcept -> ExclusiveFileLock& {
        if (this != &other) {
            if (valid_) {
                HANDLE h = reinterpret_cast<HANDLE>(handle_);
                OVERLAPPED ol{};
                (void)::UnlockFileEx(h, 0, MAXDWORD, MAXDWORD, &ol);
                (void)::CloseHandle(h);
            }
            handle_ = std::exchange(other.handle_, 0);
            valid_ = std::exchange(other.valid_, false);
        }
        return *this;
    }

    namespace {
        auto open_and_lock_file(std::string_view path, bool nonblock) -> std::expected<std::optional<HANDLE>, std::string> {
            if (!is_absolute_win_path(path)) return std::unexpected("lock file path must be absolute");
            std::filesystem::path p{std::string(path)};
            if (auto sym = platform::is_reparse_or_symlink(p); sym && *sym)
                return std::unexpected("lock file must be a regular file");
            PrivateSecurityAttributes priv_sa;
            if (auto ok = priv_sa.init(); !ok) return std::unexpected(ok.error());
            WinHandle lock_h(::CreateFileW(p.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE, &priv_sa.sa, OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (!WinHandle::is_valid(lock_h.value)) return win_error("open lock file");
            if (!is_regular_non_reparse(lock_h.value))
                return std::unexpected("lock file must be a regular file");
            OVERLAPPED ol{};
            DWORD const flags = nonblock ? (LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY) : LOCKFILE_EXCLUSIVE_LOCK;
            if (!::LockFileEx(lock_h.value, flags, 0, MAXDWORD, MAXDWORD, &ol)) {
                DWORD const err = ::GetLastError();
                if (nonblock && err == ERROR_LOCK_VIOLATION) return std::optional<HANDLE>{std::nullopt};
                return win_error("lock file", err);
            }
            return std::optional<HANDLE>{lock_h.release()};
        }
    }

    auto acquire_exclusive_file_lock(std::string_view path) -> std::expected<ExclusiveFileLock, std::string> {
        auto h = open_and_lock_file(path, false);
        if (!h) return std::unexpected(h.error());
        return ExclusiveFileLock(reinterpret_cast<std::uintptr_t>(**h));
    }

    auto try_acquire_exclusive_file_lock(std::string_view path)
        -> std::expected<std::optional<ExclusiveFileLock>, std::string> {
        auto h = open_and_lock_file(path, true);
        if (!h) return std::unexpected(h.error());
        if (!*h) return std::optional<ExclusiveFileLock>{std::nullopt};
        return std::optional<ExclusiveFileLock>{ExclusiveFileLock(reinterpret_cast<std::uintptr_t>(**h))};
    }
}
