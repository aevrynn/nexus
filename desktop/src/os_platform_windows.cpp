module;

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <malloc.h>
#include <sddl.h>
#include <shellapi.h>

module desktop.os;

import std;

#include "win_utf_detail.hpp"

namespace desktop::os {
    auto suspended_time() noexcept -> std::optional<std::chrono::milliseconds> {
        ULONGLONG awake = 0;
        if (!::QueryUnbiasedInterruptTime(&awake)) return std::nullopt;
        return std::chrono::milliseconds(::GetTickCount64()) - std::chrono::milliseconds(awake / 10000);
    }
    namespace {
        auto ensure_wsa() noexcept -> bool {
            static bool const ready = [] {
                WSADATA wsa{};
                return ::WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
            }();
            return ready;
        }

        auto to_socket(std::uintptr_t handle) noexcept -> SOCKET {
            return handle == TcpStream::kInvalidHandle ? INVALID_SOCKET : static_cast<SOCKET>(handle);
        }

        auto from_socket(SOCKET s) noexcept -> std::uintptr_t {
            return s == INVALID_SOCKET ? TcpStream::kInvalidHandle : static_cast<std::uintptr_t>(s);
        }
    }

    auto current_host_os() noexcept -> HostOs { return HostOs::windows; }
    auto current_platform_name() noexcept -> std::string_view { return "desktop-windows"; }

    auto current_executable_dir() -> std::filesystem::path {
        std::wstring buf(MAX_PATH, L'\0');
        DWORD n = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        while (n == buf.size() && buf.size() < 32768) {
            buf.resize(buf.size() * 2);
            n = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        }
        if (n > 0) {
            buf.resize(n);
            return std::filesystem::path(buf).parent_path();
        }
        return std::filesystem::current_path();
    }

    auto ignore_sigpipe() noexcept -> void {}
    auto current_pid() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(::GetCurrentProcessId()); }
    auto current_uid() noexcept -> std::uint32_t { return 0; }

    auto reclaim_os_heap() noexcept -> void {
        ::_heapmin();
        (void)::SetProcessWorkingSetSizeEx(::GetCurrentProcess(), static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1), 0);
    }

    auto path_env_separator() noexcept -> char { return ';'; }
    auto system_exec_fallback_dirs() noexcept -> std::span<std::string_view const> { return {}; }
    auto default_temp_fallback_dir() -> std::filesystem::path { return "."; }

    auto detect_system_locale_raw() -> std::string {
        wchar_t buf[LOCALE_NAME_MAX_LENGTH]{};
        if (::GetUserDefaultLocaleName(buf, LOCALE_NAME_MAX_LENGTH) > 0) {
            return win_detail::wide_to_utf8(buf);
        }
        return {};
    }

    auto is_executable_file(std::filesystem::path const& path) -> bool {
        if (path.empty()) return false;
        std::error_code ec;
        return std::filesystem::is_regular_file(path, ec) && !ec;
    }

    auto resolve_trusted_root_executable(std::filesystem::path const&)
        -> std::optional<std::filesystem::path> {
        return std::nullopt;
    }

    namespace {
        auto apply_owner_only_dacl_win(std::filesystem::path const& path) noexcept -> bool {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) || !sd) {
                return false;
            }
            BOOL present = FALSE, defaulted = FALSE;
            PACL dacl = nullptr;
            bool ok = ::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) != FALSE && present && dacl != nullptr;
            if (ok) {
                std::wstring w = path.wstring();
                ok = ::SetNamedSecurityInfoW(w.data(), SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
            }
            ::LocalFree(sd);
            return ok;
        }

        auto verify_current_user_owns_handle(HANDLE h) noexcept -> bool {
            HANDLE tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
            DWORD needed = 0;
            (void)::GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
            if (needed == 0 || needed > 4096) { ::CloseHandle(tok); return false; }
            std::vector<std::byte> buf(needed);
            bool ok = ::GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed) != FALSE;
            ::CloseHandle(tok);
            if (!ok) return false;
            PSID cur_sid = reinterpret_cast<TOKEN_USER const*>(buf.data())->User.Sid;
            PSID owner_sid = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            ok = false;
            if (::GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner_sid, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS) {
                ok = owner_sid && ::IsValidSid(owner_sid) && ::EqualSid(owner_sid, cur_sid) != FALSE;
            }
            if (sd) ::LocalFree(sd);
            return ok;
        }
    }

    auto validate_executable_file_perms(std::filesystem::path const& path) -> std::expected<void, std::string> {
        DWORD const attr = ::GetFileAttributesW(path.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) return std::unexpected("executable does not exist");
        if ((attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
            return std::unexpected("executable must be a regular non-reparse file");
        HANDLE h = ::CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return std::unexpected("failed to inspect executable permissions");
        PACL dacl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
        DWORD const rc = ::GetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &sd);
        ::CloseHandle(h);
        if (rc != ERROR_SUCCESS) return std::unexpected("failed to read executable DACL");
        struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) ::LocalFree(p); } } guard{sd};
        if (!dacl) return std::unexpected("executable has null DACL");
        alignas(DWORD) std::array<std::byte, SECURITY_MAX_SID_SIZE> world_b{}, users_b{};
        DWORD world_sz = static_cast<DWORD>(world_b.size()), users_sz = static_cast<DWORD>(users_b.size());
        bool const has_world = ::CreateWellKnownSid(WinWorldSid, nullptr, world_b.data(), &world_sz) != 0;
        bool const has_users = ::CreateWellKnownSid(WinBuiltinUsersSid, nullptr, users_b.data(), &users_sz) != 0;
        constexpr ACCESS_MASK kWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
        ACL_SIZE_INFORMATION ai{};
        if (!::GetAclInformation(dacl, &ai, sizeof(ai), AclSizeInformation)) return std::unexpected("failed to query executable ACL");
        for (DWORD i = 0; i < ai.AceCount; ++i) {
            LPVOID ace = nullptr;
            if (!::GetAce(dacl, i, &ace) || !ace) continue;
            auto const* hdr = static_cast<ACE_HEADER const*>(ace);
            if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
            auto const* allow = static_cast<ACCESS_ALLOWED_ACE const*>(ace);
            if ((allow->Mask & kWriteMask) == 0) continue;
            PSID sid = const_cast<DWORD*>(&allow->SidStart);
            if ((has_world && ::EqualSid(sid, world_b.data())) || (has_users && ::EqualSid(sid, users_b.data())))
                return std::unexpected("executable is writable by unprivileged users");
        }
        return {};
    }
    auto chmod_private_dir(std::filesystem::path const& dir) noexcept -> void { (void)apply_owner_only_dacl_win(dir); }
    auto chmod_private_dir_if_needed(std::filesystem::path const& dir, bool created) noexcept -> void {
        if (created) (void)apply_owner_only_dacl_win(dir);
    }
    auto secure_verify_private_dir(std::filesystem::path const& dir, std::string_view label) -> std::expected<void, std::string> {
        DWORD attr = ::GetFileAttributesW(dir.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) return std::unexpected(std::format("{} does not exist", label));
        if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            return std::unexpected(std::format("{} must be a non-reparse directory", label));
        }
        HANDLE h = ::CreateFileW(dir.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return std::unexpected(std::format("failed to inspect {}", label));
        bool const owned = verify_current_user_owns_handle(h);
        ::CloseHandle(h);
        if (!owned) return std::unexpected(std::format("{} is not owned by the current user", label));
        (void)apply_owner_only_dacl_win(dir);
        return {};
    }
    auto ensure_private_db_perms(std::filesystem::path const& path) noexcept -> void {
        DWORD attr = ::GetFileAttributesW(path.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            (void)apply_owner_only_dacl_win(path);
        }
    }
    auto precreate_private_file(std::filesystem::path const&) noexcept -> void {}

    auto write_file_atomic_0600(std::filesystem::path const& path, std::string_view content) -> bool {
        std::error_code ec;
        if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
        static std::atomic<std::uint64_t> seq{0};
        auto tmp = path;
        tmp += std::format(".tmp.{}.{}", ::GetCurrentProcessId(), seq.fetch_add(1, std::memory_order_relaxed));
        if (!write_file_exclusive_0600(tmp, content, true)) return false;
        if (!::MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            ::DeleteFileW(tmp.c_str());
            return false;
        }
        return true;
    }

    auto write_file_exclusive_0600(
        std::filesystem::path const& path,
        std::string_view content,
        bool owner_only_dacl) -> bool {
        PSECURITY_DESCRIPTOR sd = nullptr;
        SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
        SECURITY_ATTRIBUTES* sa_ptr = nullptr;
        DWORD flags = FILE_ATTRIBUTE_NORMAL;
        if (owner_only_dacl) {
            if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) || !sd) {
                return false;
            }
            sa.lpSecurityDescriptor = sd;
            sa_ptr = &sa;
            flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        }
        HANDLE h = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, sa_ptr, CREATE_NEW, flags, nullptr);
        if (sd) ::LocalFree(sd);
        if (h == INVALID_HANDLE_VALUE) return false;
        std::size_t off = 0;
        while (off < content.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(content.size() - off, 1u << 20));
            DWORD written = 0;
            if (!::WriteFile(h, content.data() + off, chunk, &written, nullptr) || written == 0) {
                ::CloseHandle(h);
                ::DeleteFileW(path.c_str());
                return false;
            }
            off += static_cast<std::size_t>(written);
        }
        if (!::CloseHandle(h)) {
            ::DeleteFileW(path.c_str());
            return false;
        }
        return true;
    }

    auto create_private_dir_exclusive(std::filesystem::path const& dir) -> std::expected<bool, std::string> {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) || !sd) {
            return std::unexpected("failed to build owner-only DACL");
        }
        SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
        BOOL ok = ::CreateDirectoryW(dir.c_str(), &sa);
        DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
        ::LocalFree(sd);
        if (ok) return true;
        if (err == ERROR_ALREADY_EXISTS) return false;
        return std::unexpected("CreateDirectoryW failed");
    }

    auto overwrite_file_zeros(std::filesystem::path const& path, std::size_t len) noexcept -> void {
        if (path.empty() || len == 0) return;
        HANDLE hf = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf == INVALID_HANDLE_VALUE) return;
        std::array<char, 512> zeros{};
        std::size_t rem = len;
        while (rem > 0) {
            DWORD chunk = static_cast<DWORD>(std::min(rem, zeros.size()));
            DWORD w = 0;
            if (!::WriteFile(hf, zeros.data(), chunk, &w, nullptr) || w == 0) break;
            rem -= static_cast<std::size_t>(w);
        }
        ::CloseHandle(hf);
    }

    auto fill_random_bytes(std::span<unsigned char> out) noexcept -> bool {
        if (out.empty()) return true;
        return ::BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
    }

    auto open_folder_in_os(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        auto w = dir.wstring();
        auto rc = reinterpret_cast<std::intptr_t>(::ShellExecuteW(nullptr, L"open", w.c_str(), nullptr, nullptr, SW_SHOWNORMAL));
        if (rc <= 32) return std::unexpected("ShellExecuteW failed");
        return {};
    }

    auto copy_text_to_clipboard(std::string const& text) -> bool {
        if (text.empty()) return false;
        int wlen = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
        if (wlen <= 0) return false;
        if (!::OpenClipboard(nullptr)) return false;
        ::EmptyClipboard();
        HGLOBAL hmem = ::GlobalAlloc(GMEM_MOVEABLE, static_cast<SIZE_T>(wlen + 1) * sizeof(wchar_t));
        if (!hmem) { ::CloseClipboard(); return false; }
        auto* dst = static_cast<wchar_t*>(::GlobalLock(hmem));
        if (!dst) { ::GlobalFree(hmem); ::CloseClipboard(); return false; }
        ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), dst, wlen);
        dst[wlen] = L'\0';
        ::GlobalUnlock(hmem);
        if (!::SetClipboardData(CF_UNICODETEXT, hmem)) { ::GlobalFree(hmem); ::CloseClipboard(); return false; }
        ::CloseClipboard();
        return true;
    }

    auto read_text_from_clipboard() -> std::string {
        if (!::OpenClipboard(nullptr)) return {};
        HANDLE h = ::GetClipboardData(CF_UNICODETEXT);
        if (!h) { ::CloseClipboard(); return {}; }
        auto const* wptr = static_cast<wchar_t const*>(::GlobalLock(h));
        if (!wptr) { ::CloseClipboard(); return {}; }
        auto out = win_detail::wide_to_utf8(wptr);
        ::GlobalUnlock(h);
        ::CloseClipboard();
        return out;
    }

    auto run_capture_stdout_bounded(
        std::vector<std::string> const& args,
        std::size_t max_bytes,
        std::chrono::milliseconds timeout,
        std::string_view timeout_msg) -> CapturedProcResult {
        if (args.empty() || args[0].empty()) return {false, -1, "empty command"};
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        HANDLE r_pipe = nullptr, w_pipe = nullptr;
        if (!::CreatePipe(&r_pipe, &w_pipe, &sa, 0)) return {false, -1, "CreatePipe failed"};
        (void)::SetHandleInformation(r_pipe, HANDLE_FLAG_INHERIT, 0);

        std::wstring cmdline;
        for (std::size_t i = 0; i < args.size(); ++i) {
            if (i > 0) cmdline.push_back(L' ');
            cmdline += win_detail::quote_win_arg(win_detail::utf8_to_wide(args[i]));
        }
        auto bin_w = win_detail::utf8_to_wide(args[0]);
        HANDLE nul_h = ::CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = (nul_h != INVALID_HANDLE_VALUE) ? nul_h : INVALID_HANDLE_VALUE;
        si.hStdOutput = w_pipe;
        si.hStdError = (nul_h != INVALID_HANDLE_VALUE) ? nul_h : INVALID_HANDLE_VALUE;

        PROCESS_INFORMATION pi{};
        BOOL created = ::CreateProcessW(bin_w.c_str(), cmdline.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        ::CloseHandle(w_pipe);
        if (nul_h != INVALID_HANDLE_VALUE) ::CloseHandle(nul_h);
        if (!created) {
            ::CloseHandle(r_pipe);
            return {false, -1, std::format("CreateProcessW failed ({})", ::GetLastError())};
        }
        ::CloseHandle(pi.hThread);

        auto const deadline = std::chrono::steady_clock::now() + timeout;
        std::string out;
        char buf[4096];
        bool timed_out = false;
        auto drain = [&] {
            for (;;) {
                DWORD avail = 0;
                if (!::PeekNamedPipe(r_pipe, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) break;
                DWORD want = static_cast<DWORD>(std::min<std::size_t>(sizeof(buf), avail));
                DWORD n = 0;
                if (!::ReadFile(r_pipe, buf, want, &n, nullptr) || n == 0) break;
                if (out.size() < max_bytes) {
                    out.append(buf, std::min<std::size_t>(n, max_bytes - out.size()));
                }
            }
        };
        for (;;) {
            drain();
            if (::WaitForSingleObject(pi.hProcess, 25) == WAIT_OBJECT_0) { drain(); break; }
            if (std::chrono::steady_clock::now() >= deadline) {
                timed_out = true;
                ::TerminateProcess(pi.hProcess, 1);
                (void)::WaitForSingleObject(pi.hProcess, 2000);
                break;
            }
        }
        ::CloseHandle(r_pipe);
        DWORD code = 1;
        if (!timed_out) ::GetExitCodeProcess(pi.hProcess, &code);
        ::CloseHandle(pi.hProcess);
        if (timed_out) return {false, -1, std::string(timeout_msg)};
        return {true, static_cast<int>(code), std::move(out)};
    }

    auto run_execv_capture_combined(std::vector<std::string> const&) -> CapturedProcResult { return {}; }
    auto accept_unix_same_uid(int, std::uint32_t) -> UnixAcceptResult { return {-1, false}; }

    TcpStream::~TcpStream() { close(); }

    auto TcpStream::operator=(TcpStream&& other) noexcept -> TcpStream& {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, kInvalidHandle);
        }
        return *this;
    }

    auto TcpStream::interrupt() const noexcept -> void {
        if (valid()) (void)::shutdown(to_socket(handle_), SD_BOTH);
    }

    auto TcpStream::close() noexcept -> void {
        SOCKET s = to_socket(handle_);
        if (s != INVALID_SOCKET) {
            ::closesocket(s);
            handle_ = kInvalidHandle;
        }
    }

    auto TcpStream::connect(
        std::string const& host,
        std::uint16_t port,
        std::chrono::milliseconds timeout,
        std::string_view resolve_err,
        std::string_view connect_err) -> std::expected<TcpStream, std::string> {
        if (!ensure_wsa()) return std::unexpected("WSAStartup failed");
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        auto port_str = std::to_string(port);
        if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
            return std::unexpected(std::string(resolve_err));
        }
        SOCKET fd = INVALID_SOCKET;
        for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
            SOCKET s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (s == INVALID_SOCKET) continue;
            DWORD ms = static_cast<DWORD>(timeout.count());
            ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char const*>(&ms), sizeof(ms));
            ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char const*>(&ms), sizeof(ms));
            if (::connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) {
                fd = s;
                break;
            }
            ::closesocket(s);
        }
        ::freeaddrinfo(res);
        if (fd == INVALID_SOCKET) return std::unexpected(std::string(connect_err));
        return TcpStream{from_socket(fd)};
    }

    auto TcpStream::send_all(std::string_view data, std::stop_token stop) -> bool {
        SOCKET fd = to_socket(handle_);
        if (fd == INVALID_SOCKET) return false;
        std::size_t off = 0;
        while (off < data.size()) {
            if (stop.stop_requested()) return false;
            auto n = ::send(fd, data.data() + off, static_cast<int>(data.size() - off), 0);
            if (n <= 0) return false;
            off += static_cast<std::size_t>(n);
        }
        return true;
    }

    auto TcpStream::poll_readable(int timeout_ms) -> int {
        SOCKET fd = to_socket(handle_);
        if (fd == INVALID_SOCKET) return -1;
        WSAPOLLFD pfd{};
        pfd.fd = fd;
        pfd.events = POLLRDNORM;
        return ::WSAPoll(&pfd, 1, timeout_ms);
    }

    auto TcpStream::recv_some(std::span<char> buf) -> std::ptrdiff_t {
        SOCKET fd = to_socket(handle_);
        if (fd == INVALID_SOCKET) return -1;
        return static_cast<std::ptrdiff_t>(::recv(fd, buf.data(), static_cast<int>(buf.size()), 0));
    }
}
