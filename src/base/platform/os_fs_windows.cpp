module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <cstddef>
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <sddl.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif

module platform.os_fs;
import std;

namespace platform {
    namespace {
        auto windows_owner_only_sd(PSECURITY_DESCRIPTOR& out_sd) noexcept -> bool {
            return ::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;FA;;;OW)", SDDL_REVISION_1, &out_sd, nullptr) != 0;
        }

        struct LocalFreeGuard { HLOCAL ptr = nullptr; ~LocalFreeGuard() { if (ptr) ::LocalFree(ptr); } };
        struct WinHandleGuard {
            HANDLE h = INVALID_HANDLE_VALUE;
            WinHandleGuard() = default;
            explicit WinHandleGuard(HANDLE hh) noexcept : h(hh) {}
            ~WinHandleGuard() { reset(); }
            WinHandleGuard(WinHandleGuard const&) = delete;
            auto operator=(WinHandleGuard const&) -> WinHandleGuard& = delete;
            WinHandleGuard(WinHandleGuard&& o) noexcept : h(std::exchange(o.h, INVALID_HANDLE_VALUE)) {}
            auto operator=(WinHandleGuard&& o) noexcept -> WinHandleGuard& {
                if (this != &o) { reset(); h = std::exchange(o.h, INVALID_HANDLE_VALUE); }
                return *this;
            }
            auto reset() noexcept -> void { if (h != INVALID_HANDLE_VALUE && h != nullptr) { ::CloseHandle(h); h = INVALID_HANDLE_VALUE; } }
        };

        constexpr ULONG kFileOpen = 1u, kFileCreate = 2u;
        constexpr ULONG kDirOpts = 0x00000001u | 0x00200000u | 0x00000020u; // DIR | OPEN_REPARSE_POINT | SYNC
        constexpr ULONG kFileOpts = 0x00000040u | 0x00200000u | 0x00000020u; // NON_DIR | OPEN_REPARSE_POINT | SYNC
        constexpr ULONG kAnyOpts = 0x00200000u | 0x00000020u;
        constexpr ULONG kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        constexpr NTSTATUS kStatusAccessDenied = static_cast<NTSTATUS>(0xC0000022u);
        constexpr NTSTATUS kStatusNotFound = static_cast<NTSTATUS>(0xC0000034u);
        constexpr NTSTATUS kStatusCollision = static_cast<NTSTATUS>(0xC0000035u);
        constexpr NTSTATUS kStatusPathNotFound = static_cast<NTSTATUS>(0xC000003Au);
        using NtCreateFileFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                                                PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
        auto nt_create_file_fn() noexcept -> NtCreateFileFn {
            static NtCreateFileFn fn = reinterpret_cast<NtCreateFileFn>(
                ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
            return fn;
        }
        auto nt_open_rel(HANDLE dir_h, std::wstring& name, ACCESS_MASK access, ULONG attrs,
                         ULONG share, ULONG disp, ULONG opts, PSECURITY_DESCRIPTOR sd, HANDLE& out_h) noexcept -> NTSTATUS {
            auto fn = nt_create_file_fn();
            if (!fn || name.size() > 32766u) return static_cast<NTSTATUS>(0xC0000001u);
            UNICODE_STRING us{static_cast<USHORT>(name.size() * sizeof(wchar_t)),
                              static_cast<USHORT>(name.size() * sizeof(wchar_t)), name.data()};
            OBJECT_ATTRIBUTES oa{};
            InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, dir_h, sd);
            IO_STATUS_BLOCK iosb{}; out_h = INVALID_HANDLE_VALUE;
            NTSTATUS st = fn(&out_h, access, &oa, &iosb, nullptr, attrs, share, disp, opts, nullptr, 0);
            if (!NT_SUCCESS(st)) out_h = INVALID_HANDLE_VALUE;
            return st;
        }
        auto is_dir_handle_no_reparse(HANDLE h) noexcept -> bool {
            BY_HANDLE_FILE_INFORMATION info{};
            return ::GetFileInformationByHandle(h, &info) != 0 &&
                   (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                   (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        }
        auto split_win_abs_root(std::wstring_view raw, std::wstring& root_out, std::vector<std::wstring>& parts_out) -> bool {
            root_out.clear(); parts_out.clear();
            auto is_alpha = [](wchar_t c) noexcept { return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z'); };
            std::wstring_view rem;
            bool ext = false;
            auto ieq_unc = [](std::wstring_view s) noexcept {
                return s.size() >= 4 && (s[0] == L'U' || s[0] == L'u') && (s[1] == L'N' || s[1] == L'n') &&
                    (s[2] == L'C' || s[2] == L'c') && s[3] == L'\\';
            };
            if (raw.starts_with(L"\\\\?\\") || raw.starts_with(L"\\\\.\\")) {
                ext = true;
                auto tail = raw.substr(4);
                auto ieq_vol = [](std::wstring_view s) noexcept {
                    return s.size() >= 7 && (s[0] == L'V' || s[0] == L'v') && (s[1] == L'O' || s[1] == L'o') &&
                        (s[2] == L'L' || s[2] == L'l') && (s[3] == L'U' || s[3] == L'u') &&
                        (s[4] == L'M' || s[4] == L'm') && (s[5] == L'E' || s[5] == L'e') && s[6] == L'{';
                };
                if (tail.size() >= 3 && is_alpha(tail[0]) && tail[1] == L':' && tail[2] == L'\\') {
                    root_out.assign(raw.substr(0, 7)); rem = tail.substr(3);
                } else if (ieq_unc(tail)) {
                    auto unc = tail.substr(4);
                    auto sep = unc.find(L'\\'); if (sep == std::wstring_view::npos || sep == 0) return false;
                    auto after = unc.substr(sep + 1);
                    auto sh_end = after.find(L'\\');
                    auto sh = sh_end == std::wstring_view::npos ? after : after.substr(0, sh_end);
                    if (sh.empty()) return false;
                    root_out = std::wstring(raw.substr(0, 4)) + std::wstring(tail.substr(0, 4)) +
                        std::wstring(unc.substr(0, sep + 1)) + std::wstring(sh) + L"\\";
                    rem = sh_end == std::wstring_view::npos ? std::wstring_view{} : after.substr(sh_end + 1);
                } else if (ieq_vol(tail)) {
                    auto end = tail.find(L'}', 7);
                    if (end == std::wstring_view::npos || end <= 7) return false;
                    if (tail.substr(7, end - 7).find_first_of(L"\\/") != std::wstring_view::npos) return false;
                    if (end + 1 < tail.size() && tail[end + 1] != L'\\') return false;
                    root_out = std::wstring(raw.substr(0, 4)) + std::wstring(tail.substr(0, end + 1)) + L"\\";
                    rem = (end + 1 < tail.size()) ? tail.substr(end + 2) : std::wstring_view{};
                } else return false;
            } else if (raw.size() >= 3 && is_alpha(raw[0]) && raw[1] == L':' && (raw[2] == L'\\' || raw[2] == L'/')) {
                root_out = {raw[0], L':', L'\\'}; rem = raw.substr(3);
            } else if (raw.starts_with(L"\\\\") || raw.starts_with(L"//")) {
                auto sep = raw.find_first_of(L"\\/", 2); if (sep == std::wstring_view::npos || sep <= 2) return false;
                auto after = raw.substr(sep + 1);
                auto sh_end = after.find_first_of(L"\\/");
                auto sh = sh_end == std::wstring_view::npos ? after : after.substr(0, sh_end);
                if (sh.empty()) return false;
                root_out = L"\\\\" + std::wstring(raw.substr(2, sep - 2)) + L"\\" + std::wstring(sh) + L"\\";
                rem = sh_end == std::wstring_view::npos ? std::wstring_view{} : after.substr(sh_end + 1);
            } else return false;
            std::size_t pos = 0;
            while (pos < rem.size()) {
                std::size_t next = ext ? rem.find(L'\\', pos) : rem.find_first_of(L"\\/", pos);
                auto seg = next == std::wstring_view::npos ? rem.substr(pos) : rem.substr(pos, next - pos);
                if (!seg.empty()) {
                    if (seg == L"..") return false;
                    if (seg == L".") { if (ext) return false; }
                    else parts_out.emplace_back(seg);
                }
                if (next == std::wstring_view::npos) break;
                pos = next + 1;
            }
            return !root_out.empty();
        }
        auto open_verified_dir_chain(std::filesystem::path const& dir, bool create_missing,
                                     ACCESS_MASK leaf_access, PSECURITY_DESCRIPTOR create_sd)
            -> std::expected<WinHandleGuard, std::string> {
            std::error_code ec;
            auto abs = std::filesystem::absolute(dir, ec);
            auto norm = abs.lexically_normal();
            std::wstring root;
            std::vector<std::wstring> parts;
            if (ec || norm.empty() || !split_win_abs_root(norm.native(), root, parts))
                return std::unexpected("unsafe directory path: " + dir.string());
            ACCESS_MASK root_acc = parts.empty()
                ? leaf_access
                : (FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE);
            WinHandleGuard cur{::CreateFileW(root.c_str(), root_acc, kShareAll, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            if (cur.h == INVALID_HANDLE_VALUE || !is_dir_handle_no_reparse(cur.h))
                return std::unexpected("unsafe directory root: " + dir.string());
            constexpr ACCESS_MASK kTraverse = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
            for (std::size_t i = 0; i < parts.size(); ++i) {
                bool const last = (i + 1u == parts.size());
                ACCESS_MASK acc = last ? leaf_access : (kTraverse | (create_missing ? FILE_ADD_SUBDIRECTORY : 0u));
                HANDLE nh = INVALID_HANDLE_VALUE;
                NTSTATUS st = nt_open_rel(cur.h, parts[i], acc, FILE_ATTRIBUTE_DIRECTORY, kShareAll, kFileOpen, kDirOpts, nullptr, nh);
                if (!last && create_missing && st == kStatusAccessDenied)
                    st = nt_open_rel(cur.h, parts[i], kTraverse, FILE_ATTRIBUTE_DIRECTORY, kShareAll, kFileOpen, kDirOpts, nullptr, nh);
                if ((st == kStatusNotFound || st == kStatusPathNotFound) && create_missing) {
                    st = nt_open_rel(cur.h, parts[i], acc, FILE_ATTRIBUTE_DIRECTORY, kShareAll, kFileCreate, kDirOpts,
                                     last ? create_sd : nullptr, nh);
                    if (st == kStatusCollision)
                        st = nt_open_rel(cur.h, parts[i], acc, FILE_ATTRIBUTE_DIRECTORY, kShareAll, kFileOpen, kDirOpts, nullptr, nh);
                }
                if (!NT_SUCCESS(st) || nh == INVALID_HANDLE_VALUE)
                    return std::unexpected("cannot open directory safely: " + dir.string());
                WinHandleGuard next_h{nh};
                if (!is_dir_handle_no_reparse(next_h.h))
                    return std::unexpected("unsafe reparse directory: " + dir.string());
                cur = std::move(next_h);
            }
            return cur;
        }

        auto apply_owner_dacl_handle(HANDLE h) noexcept -> bool {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!windows_owner_only_sd(sd)) return false;
            LocalFreeGuard guard{sd};
            BOOL present = FALSE, defaulted = FALSE;
            PACL dacl = nullptr;
            if (!::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl) return false;
            return ::SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                     nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
        }

        auto copy_existing_dacl_to_handle(HANDLE dir_h, std::wstring& leaf,
                                          std::filesystem::path const& dst_display, HANDLE dst_tmp_h) -> std::expected<void, std::string> {
            HANDLE raw_dst = INVALID_HANDLE_VALUE;
            NTSTATUS st = nt_open_rel(dir_h, leaf, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                      FILE_ATTRIBUTE_NORMAL, kShareAll, kFileOpen, kAnyOpts, nullptr, raw_dst);
            if (!NT_SUCCESS(st) || raw_dst == INVALID_HANDLE_VALUE) {
                if (st == kStatusNotFound || st == kStatusPathNotFound) return {};
                return std::unexpected("cannot inspect destination permissions: " + dst_display.string());
            }
            WinHandleGuard dst_h{raw_dst};
            BY_HANDLE_FILE_INFORMATION dinfo{};
            if (!::GetFileInformationByHandle(dst_h.h, &dinfo) ||
                (dinfo.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
                return std::unexpected("unsafe destination file: " + dst_display.string());
            PACL existing_dacl = nullptr;
            PSECURITY_DESCRIPTOR raw_sd = nullptr;
            if (::GetSecurityInfo(dst_h.h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, &existing_dacl, nullptr, &raw_sd) != ERROR_SUCCESS || !raw_sd)
                return std::unexpected("cannot read destination ACL: " + dst_display.string());
            LocalFreeGuard sd_guard{raw_sd};
            SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
            DWORD rev = 0;
            SECURITY_INFORMATION si = DACL_SECURITY_INFORMATION;
            if (::GetSecurityDescriptorControl(raw_sd, &ctrl, &rev)) {
                si |= (ctrl & SE_DACL_PROTECTED) ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION;
            }
            if (::SetSecurityInfo(dst_tmp_h, SE_FILE_OBJECT, si, nullptr, nullptr, existing_dacl, nullptr) != ERROR_SUCCESS)
                return std::unexpected("cannot preserve destination ACL: " + dst_display.string());
            return {};
        }

        auto windows_ticks_to_unix(std::uint64_t ticks) noexcept -> std::pair<std::int64_t, std::int64_t> {
            constexpr std::uint64_t kEpochOffsetTicks = 116444736000000000ULL;
            if (ticks <= kEpochOffsetTicks) return {0, 0};
            std::uint64_t const rel = ticks - kEpochOffsetTicks;
            return {static_cast<std::int64_t>(rel / 10000000ULL),
                    static_cast<std::int64_t>((rel % 10000000ULL) * 100ULL)};
        }
    }

    auto is_absolute_path(std::string_view path) noexcept -> bool {
        if (path.empty() || path.find('\0') != std::string_view::npos) return false;
        auto is_alpha = [](char c) noexcept { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); };
        if (path.size() >= 3 && is_alpha(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/')) return true;
        if (path.starts_with("\\\\?\\") || path.starts_with("\\\\.\\")) return true;
        return path.size() >= 5 && path[0] == '\\' && path[1] == '\\' && path[2] != '\\';
    }

    auto stat_file(std::string_view path, bool follow_links) noexcept -> OsFileStat {
        OsFileStat out{};
        if (path.empty() || path.find('\0') != std::string_view::npos) return out;
        std::wstring wpath;
        try {
            int wlen = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(),
                static_cast<int>(path.size()), nullptr, 0);
            if (wlen <= 0) return out;
            wpath.resize(static_cast<std::size_t>(wlen));
            if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(),
                    static_cast<int>(path.size()), wpath.data(), wlen) != wlen)
                return out;
        } catch (...) { return out; }
        DWORD const flags = FILE_ATTRIBUTE_NORMAL | (follow_links ? 0u : FILE_FLAG_OPEN_REPARSE_POINT);
        WinHandleGuard g{::CreateFileW(wpath.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, flags, nullptr)};
        if (g.h == INVALID_HANDLE_VALUE) return out;
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(g.h, &info)) return out;
        out.exists = true;
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return out;
        if (!follow_links && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return out;
        auto u64 = [](DWORD hi, DWORD lo) noexcept -> std::uint64_t {
            return (static_cast<std::uint64_t>(hi) << 32) | static_cast<std::uint64_t>(lo);
        };
        auto const mt = windows_ticks_to_unix(u64(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime));
        auto ct = mt;
        FILE_BASIC_INFO basic{};
        if (::GetFileInformationByHandleEx(g.h, FileBasicInfo, &basic, sizeof(basic)) && basic.ChangeTime.QuadPart > 0)
            ct = windows_ticks_to_unix(static_cast<std::uint64_t>(basic.ChangeTime.QuadPart));
        out.is_regular = true;
        out.dev = static_cast<std::uint64_t>(info.dwVolumeSerialNumber);
        out.ino = u64(info.nFileIndexHigh, info.nFileIndexLow);
        out.size = u64(info.nFileSizeHigh, info.nFileSizeLow);
        out.mtime_sec = mt.first; out.mtime_nsec = mt.second;
        out.ctime_sec = ct.first; out.ctime_nsec = ct.second;
        return out;
    }

    auto ignore_sigpipe() noexcept -> bool { return true; }
    auto write_fd_signal_safe(int, std::uint8_t) noexcept -> void {}

    ProcessStopEvent::ProcessStopEvent() noexcept {
        try {
            auto name = L"Local\\nexus-stop-" + std::to_wstring(::GetCurrentProcessId());
            handle_ = ::CreateEventW(nullptr, TRUE, FALSE, name.c_str());
        } catch (...) { handle_ = nullptr; }
    }
    ProcessStopEvent::~ProcessStopEvent() { if (handle_) ::CloseHandle(static_cast<HANDLE>(handle_)); }
    auto ProcessStopEvent::signaled() const noexcept -> bool {
        return handle_ && ::WaitForSingleObject(static_cast<HANDLE>(handle_), 0) == WAIT_OBJECT_0;
    }

    auto ensure_private_directory(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!windows_owner_only_sd(sd)) return std::unexpected("cannot allocate Windows owner security descriptor");
        LocalFreeGuard sd_guard{sd};
        auto dir_r = open_verified_dir_chain(
            dir, true, FILE_LIST_DIRECTORY | FILE_ADD_SUBDIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | WRITE_DAC | SYNCHRONIZE, sd);
        if (!dir_r) return std::unexpected(dir_r.error());
        if (!apply_owner_dacl_handle(dir_r->h))
            return std::unexpected("cannot set private ACL on directory: " + dir.string());
        return {};
    }

    auto write_private_file_atomic(std::filesystem::path const& path, std::string_view data,
        bool canonicalize_parent, bool set_windows_owner_perms) -> std::expected<void, std::string> {
        static std::atomic<std::uint64_t> seq{0};
        std::error_code ec;
        auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::current_path(ec);
        if (ec || parent.empty()) return std::unexpected("invalid file path: " + path.string());
        if (canonicalize_parent) {
            std::filesystem::create_directories(parent, ec);
            if (ec) return std::unexpected("cannot create output directory: " + ec.message());
            parent = std::filesystem::weakly_canonical(parent, ec);
            if (ec) return std::unexpected("cannot canonicalize output directory: " + ec.message());
        }
        auto dir_r = open_verified_dir_chain(
            parent, false, FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, nullptr);
        if (!dir_r) return std::unexpected(dir_r.error());
        WinHandleGuard dir_h{std::exchange(dir_r->h, INVALID_HANDLE_VALUE)};
        std::wstring target_name = path.filename().native();
        auto const base = path.filename().string();
        if (base.empty() || base == "." || base == ".." || target_name.empty() ||
            target_name.find(L'\\') != std::wstring::npos || target_name.find(L'/') != std::wstring::npos)
            return std::unexpected("invalid file path: " + path.string());

        PSECURITY_DESCRIPTOR sd = nullptr;
        LocalFreeGuard sd_guard;
        if (set_windows_owner_perms) {
            if (!windows_owner_only_sd(sd)) return std::unexpected("cannot allocate Windows owner security descriptor");
            sd_guard.ptr = sd;
        }
        std::vector<std::byte> rename_buf(offsetof(FILE_RENAME_INFO, FileName) + (target_name.size() + 1) * sizeof(wchar_t), std::byte{0});
        auto* rinfo = reinterpret_cast<FILE_RENAME_INFO*>(rename_buf.data());
        rinfo->RootDirectory = dir_h.h;
        rinfo->FileNameLength = static_cast<DWORD>(target_name.size() * sizeof(wchar_t));
        std::memcpy(rename_buf.data() + offsetof(FILE_RENAME_INFO, FileName),
                    target_name.data(), target_name.size() * sizeof(wchar_t));
        DWORD const rename_bytes = static_cast<DWORD>(rename_buf.size());

        auto tmp_leaf = std::filesystem::path(std::format(".{}.tmp.{}.{}", base, ::GetCurrentProcessId(), seq.fetch_add(1, std::memory_order_relaxed))).native();
        HANDLE raw_tmp = INVALID_HANDLE_VALUE;
        NTSTATUS st = nt_open_rel(dir_h.h, tmp_leaf, GENERIC_WRITE | WRITE_DAC | DELETE | SYNCHRONIZE,
                                  FILE_ATTRIBUTE_NORMAL, 0, kFileCreate, kFileOpts, set_windows_owner_perms ? sd : nullptr, raw_tmp);
        if (!NT_SUCCESS(st) || raw_tmp == INVALID_HANDLE_VALUE)
            return std::unexpected("cannot create temporary file: " + path.string());
        WinHandleGuard h{raw_tmp};
        struct TempFileGuard {
            WinHandleGuard& handle;
            bool committed = false;
            ~TempFileGuard() noexcept {
                if (!committed && handle.h != INVALID_HANDLE_VALUE && handle.h != nullptr) {
                    FILE_DISPOSITION_INFO disp{TRUE};
                    (void)::SetFileInformationByHandle(handle.h, FileDispositionInfo, &disp, sizeof(disp));
                    handle.reset();
                }
            }
        } temp_guard{h};
        BY_HANDLE_FILE_INFORMATION tinfo{};
        if (!::GetFileInformationByHandle(h.h, &tinfo) || (tinfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return std::unexpected("unsafe temporary file: " + path.string());
        for (std::size_t off = 0; off < data.size();) {
            DWORD const chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - off, 1u << 20));
            DWORD written = 0;
            if (!::WriteFile(h.h, data.data() + off, chunk, &written, nullptr) || written == 0)
                return std::unexpected("failed writing file: " + path.string());
            off += static_cast<std::size_t>(written);
        }
        if (!::FlushFileBuffers(h.h))
            return std::unexpected("failed flushing file: " + path.string());
        if (set_windows_owner_perms) {
            if (!apply_owner_dacl_handle(h.h))
                return std::unexpected("cannot apply private ACL to file: " + path.string());
        } else if (auto preserved = copy_existing_dacl_to_handle(dir_h.h, target_name, path, h.h); !preserved) {
            return std::unexpected(preserved.error());
        }
        bool renamed = false;
#if defined(FILE_RENAME_FLAG_REPLACE_IF_EXISTS) && defined(FILE_RENAME_FLAG_POSIX_SEMANTICS)
        if constexpr (requires { FileRenameInfoEx; rinfo->Flags; }) {
            rinfo->Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
            renamed = ::SetFileInformationByHandle(h.h, FileRenameInfoEx, rinfo, rename_bytes) != 0;
            if (!renamed) {
                DWORD const err = ::GetLastError();
                if (err == ERROR_INVALID_PARAMETER || err == ERROR_NOT_SUPPORTED || err == ERROR_INVALID_FUNCTION) {
                    rinfo->Flags = 0;
                    rinfo->ReplaceIfExists = TRUE;
                    renamed = ::SetFileInformationByHandle(h.h, FileRenameInfo, rinfo, rename_bytes) != 0;
                }
            }
        } else {
            rinfo->ReplaceIfExists = TRUE;
            renamed = ::SetFileInformationByHandle(h.h, FileRenameInfo, rinfo, rename_bytes) != 0;
        }
#else
        rinfo->ReplaceIfExists = TRUE;
        renamed = ::SetFileInformationByHandle(h.h, FileRenameInfo, rinfo, rename_bytes) != 0;
#endif
        if (!renamed)
            return std::unexpected("failed replacing file: " + path.string());
        temp_guard.committed = true;
        h.reset();
        return {};
    }

    auto sync_native_handle(std::uintptr_t handle) noexcept -> int {
        HANDLE h = reinterpret_cast<HANDLE>(handle);
        if (!h || h == INVALID_HANDLE_VALUE) { ::SetLastError(ERROR_INVALID_HANDLE); return -1; }
        if (::FlushFileBuffers(h)) return 0;
        DWORD const err = ::GetLastError();
        BY_HANDLE_FILE_INFORMATION info{};
        bool const is_dir = ::GetFileInformationByHandle(h, &info) != 0 && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (classify_windows_flush_result(false, is_dir, static_cast<std::uint32_t>(err))) return 0;
        ::SetLastError(err);
        return -1;
    }

    auto atomic_replace_path(std::filesystem::path const& source, std::filesystem::path const& destination) -> std::error_code {
        if (source.empty() || destination.empty()) return std::make_error_code(std::errc::invalid_argument);
        if (::MoveFileExW(source.c_str(), destination.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return {};
        return {static_cast<int>(::GetLastError()), std::system_category()};
    }

    auto is_reparse_or_symlink(std::filesystem::path const& path) noexcept -> std::expected<bool, std::error_code> {
        if (path.empty()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        DWORD attrs = ::GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            DWORD err = ::GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return false;
            return std::unexpected(std::error_code{static_cast<int>(err), std::system_category()});
        }
        return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    auto read_confined_regular_file(std::filesystem::path const& root, std::string_view rel_path,
        std::size_t max_bytes, bool head_only) -> ConfinedFileRead {
        using S = ConfinedFileRead::Status;
        if (root.empty() || rel_path.empty()) return {S::forbidden, 0, {}};
        std::vector<std::wstring> segs;
        for (std::size_t pos = 0; pos < rel_path.size();) {
            auto slash = rel_path.find('/', pos);
            auto seg = slash == std::string_view::npos ? rel_path.substr(pos) : rel_path.substr(pos, slash - pos);
            if (seg.empty() || seg == "." || seg == ".." || seg.front() == '.' || seg.contains('\0') || seg.contains('\\') || seg.contains(':'))
                return {S::forbidden, 0, {}};
            segs.push_back(std::filesystem::path(seg).wstring());
            if (slash == std::string_view::npos) break;
            pos = slash + 1;
        }
        constexpr ACCESS_MASK kTrav = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        auto root_h = open_verified_dir_chain(root, false, kTrav, nullptr);
        if (!root_h) return {S::not_found, 0, {}};
        WinHandleGuard dir = std::move(*root_h);
        for (std::size_t i = 0; i + 1 < segs.size(); ++i) {
            HANDLE next_raw = INVALID_HANDLE_VALUE;
            NTSTATUS st = nt_open_rel(dir.h, segs[i], kTrav, FILE_ATTRIBUTE_NORMAL, kShareAll, kFileOpen, kDirOpts, nullptr, next_raw);
            if (!NT_SUCCESS(st)) return {st == kStatusNotFound || st == kStatusPathNotFound ? S::not_found : S::forbidden, 0, {}};
            WinHandleGuard next{next_raw};
            if (!is_dir_handle_no_reparse(next.h)) return {S::forbidden, 0, {}};
            dir = std::move(next);
        }
        HANDLE leaf_raw = INVALID_HANDLE_VALUE;
        NTSTATUS st = nt_open_rel(dir.h, segs.back(), FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_ATTRIBUTE_NORMAL, kShareAll, kFileOpen, kAnyOpts, nullptr, leaf_raw);
        if (!NT_SUCCESS(st)) return {st == kStatusNotFound || st == kStatusPathNotFound ? S::not_found : S::forbidden, 0, {}};
        WinHandleGuard leaf{leaf_raw};
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(leaf.h, &info)) return {S::io_error, 0, {}};
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return {S::forbidden, 0, {}};
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return {S::is_directory, 0, {}};
        if (::GetFileType(leaf.h) != FILE_TYPE_DISK) return {S::forbidden, 0, {}};
        std::uint64_t const sz = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
        if (sz > max_bytes) return {S::too_large, sz, {}};
        if (head_only) return {S::ok, sz, {}};
        std::string body(static_cast<std::size_t>(sz), '\0');
        std::size_t off = 0;
        while (off < body.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(body.size() - off, 1u << 20));
            DWORD got = 0;
            if (!::ReadFile(leaf.h, body.data() + off, chunk, &got, nullptr)) return {S::io_error, 0, {}};
            if (got == 0) break;
            off += got;
        }
        body.resize(off);
        return {S::ok, off, std::move(body)};
    }

    auto reload_signal_number() noexcept -> std::optional<int> { return std::nullopt; }
    auto traffic_signal_number() noexcept -> std::optional<int> { return std::nullopt; }
}
