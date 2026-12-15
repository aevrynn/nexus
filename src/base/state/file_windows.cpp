module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif
module state.file;
import std;
import functional;

namespace state {
    namespace win32 {
        inline auto close_handle_raw(void* h) noexcept -> bool {
            if (!h || h == INVALID_HANDLE_VALUE) return true;
            return ::CloseHandle(static_cast<HANDLE>(h)) != 0;
        }
        struct LocalFreeGuard { HLOCAL ptr = nullptr; ~LocalFreeGuard() { if (ptr) ::LocalFree(ptr); } };
        inline auto query_token_sid(HANDLE tok, TOKEN_INFORMATION_CLASS cls, std::span<std::byte> buf) noexcept -> PSID {
            DWORD need = 0;
            if (!::GetTokenInformation(tok, cls, buf.data(), static_cast<DWORD>(buf.size()), &need) || need == 0) return nullptr;
            PSID sid = (cls == TokenUser)
                ? reinterpret_cast<TOKEN_USER const*>(buf.data())->User.Sid
                : reinterpret_cast<TOKEN_OWNER const*>(buf.data())->Owner;
            return (sid && ::IsValidSid(sid)) ? sid : nullptr;
        }
        inline auto make_owner_only_sd(PSECURITY_DESCRIPTOR& out_sd) noexcept -> bool {
            HANDLE tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
            alignas(std::max_align_t) std::array<std::byte, 512> obuf{}, ubuf{};
            PSID owner = query_token_sid(tok, TokenOwner, obuf);
            PSID user = query_token_sid(tok, TokenUser, ubuf);
            ::CloseHandle(tok);
            PSID primary = owner ? owner : user;
            if (!primary) return false;
            LPWSTR primary_str = nullptr;
            if (!::ConvertSidToStringSidW(primary, &primary_str) || !primary_str) return false;
            LocalFreeGuard pg{primary_str};
            wchar_t sddl[512]{};
            std::size_t len = 0;
            auto append = [&](wchar_t const* s) noexcept -> bool {
                if (!s) return false;
                while (*s) {
                    if (len + 1 >= std::size(sddl)) return false;
                    sddl[len++] = *s++;
                }
                sddl[len] = L'\0';
                return true;
            };
            bool ok = append(L"D:P(A;;FA;;;") && append(primary_str) && append(L")");
            if (ok && user && owner && !::EqualSid(user, owner)) {
                LPWSTR user_str = nullptr;
                if (!::ConvertSidToStringSidW(user, &user_str) || !user_str) return false;
                LocalFreeGuard ug{user_str};
                ok = append(L"(A;;FA;;;") && append(user_str) && append(L")");
            }
            if (!ok) return false;
            return ::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &out_sd, nullptr) != 0 && out_sd != nullptr;
        }
        inline auto verify_owner_private_handle(HANDLE h) noexcept -> bool {
            HANDLE tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
            alignas(std::max_align_t) std::array<std::byte, 512> ubuf{}, obuf{};
            PSID self_user = query_token_sid(tok, TokenUser, ubuf);
            PSID self_owner = query_token_sid(tok, TokenOwner, obuf);
            ::CloseHandle(tok);
            if (!self_user && !self_owner) return false;
            PSID owner_sid = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (::GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &owner_sid, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS || !sd)
                return false;
            LocalFreeGuard guard{sd};
            if (!owner_sid || !::IsValidSid(owner_sid) || !dacl) return false;
            bool const owner_ok = (self_user && ::EqualSid(owner_sid, self_user)) ||
                                  (self_owner && ::EqualSid(owner_sid, self_owner));
            if (!owner_ok) return false;
            alignas(DWORD) std::array<std::byte, SECURITY_MAX_SID_SIZE> sys_b{}, adm_b{};
            DWORD sys_sz = static_cast<DWORD>(sys_b.size()), adm_sz = static_cast<DWORD>(adm_b.size());
            bool const has_sys = ::CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_b.data(), &sys_sz) != 0;
            bool const has_adm = ::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_b.data(), &adm_sz) != 0;
            ACL_SIZE_INFORMATION ainfo{};
            if (!::GetAclInformation(dacl, &ainfo, sizeof(ainfo), AclSizeInformation) || ainfo.AceCount == 0) return false;
            for (DWORD i = 0; i < ainfo.AceCount; ++i) {
                LPVOID ace_ptr = nullptr;
                if (!::GetAce(dacl, i, &ace_ptr) || !ace_ptr) return false;
                auto const* hdr = static_cast<PACE_HEADER>(ace_ptr);
                if (hdr->AceType == ACCESS_DENIED_ACE_TYPE || hdr->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE) continue;
                if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
                auto const* allowed = static_cast<ACCESS_ALLOWED_ACE const*>(ace_ptr);
                PSID ace_sid = const_cast<DWORD*>(&allowed->SidStart);
                if (!ace_sid || !::IsValidSid(ace_sid)) return false;
                bool const sid_ok = ::EqualSid(ace_sid, owner_sid) ||
                    (self_user && ::EqualSid(ace_sid, self_user)) ||
                    (has_sys && ::EqualSid(ace_sid, sys_b.data())) ||
                    (has_adm && ::EqualSid(ace_sid, adm_b.data()));
                if (!sid_ok) return false;
            }
            return true;
        }
        inline auto apply_owner_dacl(HANDLE h) noexcept -> bool {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!make_owner_only_sd(sd)) return false;
            LocalFreeGuard guard{sd};
            BOOL present = FALSE, defaulted = FALSE;
            PACL dacl = nullptr;
            if (!::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl) return false;
            return ::SetSecurityInfo(h, SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
        }
        inline auto open_dir_handle(std::filesystem::path const& path, DWORD& err, DWORD extra_access = 0) noexcept -> void* {
            HANDLE h = ::CreateFileW(path.c_str(),
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE | extra_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (h == INVALID_HANDLE_VALUE) { err = ::GetLastError(); return nullptr; }
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(h, &info) ||
                (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
                (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                err = ERROR_ACCESS_DENIED;
                ::CloseHandle(h);
                return nullptr;
            }
            err = ERROR_SUCCESS;
            return h;
        }
        inline auto path_from_handle(void* dir_handle) -> std::optional<std::filesystem::path> {
            if (!dir_handle || dir_handle == INVALID_HANDLE_VALUE) return std::nullopt;
            std::wstring buf(512, L'\0');
            DWORD got = ::GetFinalPathNameByHandleW(static_cast<HANDLE>(dir_handle), buf.data(),
                static_cast<DWORD>(buf.size()), FILE_NAME_NORMALIZED);
            if (got == 0) return std::nullopt;
            if (got >= buf.size()) {
                buf.resize(static_cast<std::size_t>(got) + 1);
                got = ::GetFinalPathNameByHandleW(static_cast<HANDLE>(dir_handle), buf.data(),
                    static_cast<DWORD>(buf.size()), FILE_NAME_NORMALIZED);
                if (got == 0 || got >= buf.size()) return std::nullopt;
            }
            buf.resize(got);
            return std::filesystem::path(buf);
        }
        inline auto child_path(void* dir, std::string_view name) -> std::optional<std::filesystem::path> {
            auto base = path_from_handle(dir);
            if (!base || name.empty() || name == "." || name == ".." ||
                name.contains('\0') || name.contains('/') || name.contains('\\') || name.contains(':'))
                return std::nullopt;
            return *base / std::filesystem::path(name);
        }
        inline auto verify_regular_handle(HANDLE h) noexcept -> bool {
            BY_HANDLE_FILE_INFORMATION info{};
            return ::GetFileInformationByHandle(h, &info) != 0 &&
                (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
        }
    }

    File::~File() { (void)win32::close_handle_raw(handle_); }

    auto open_directory(std::filesystem::path const& path) -> std::expected<File, StateError> {
        if (path.empty()) return failure(Stage::directory, ERROR_INVALID_PARAMETER);
        DWORD err = ERROR_SUCCESS;
        void* h = win32::open_dir_handle(path, err);
        if (!h) return failure(Stage::directory, static_cast<int>(err));
        return File(h);
    }

    auto open_private_directory(std::filesystem::path const& path) -> std::expected<File, StateError> {
        auto dir = open_directory(path);
        if (!dir) return dir;
        if (!win32::verify_owner_private_handle(static_cast<HANDLE>(dir->get())))
            return failure(Stage::directory, ERROR_ACCESS_DENIED);
        return dir;
    }

    auto ensure_private_directory(std::filesystem::path const& path) -> std::expected<void, StateError> {
        if (auto existing = open_private_directory(path)) return {};
        std::error_code ec;
        if (!std::filesystem::create_directories(path, ec) && ec)
            return std::unexpected(StateError{Stage::directory, ec, false});
        DWORD err = ERROR_SUCCESS;
        void* h = win32::open_dir_handle(path, err, WRITE_DAC);
        if (!h) return failure(Stage::directory, static_cast<int>(err));
        File dir(h);
        if (!win32::apply_owner_dacl(static_cast<HANDLE>(dir.get())) ||
            !win32::verify_owner_private_handle(static_cast<HANDLE>(dir.get())))
            return failure(Stage::directory, ERROR_ACCESS_DENIED);
        return {};
    }

    auto directory_entries(NativeHandle directory, functional::function_ref<bool(std::string_view)> accept)
        -> std::expected<std::vector<DirectoryEntry>, StateError> {
        auto base = win32::path_from_handle(directory);
        if (!base) return failure(Stage::scan, ERROR_INVALID_HANDLE);
        std::vector<DirectoryEntry> result;
        std::error_code ec;
        std::filesystem::directory_iterator it(*base, ec), end;
        if (ec) return std::unexpected(StateError{Stage::scan, ec, false});
        for (; it != end; it.increment(ec)) {
            std::string name;
            try { name = it->path().filename().string(); }
            catch (std::bad_alloc const&) { return std::unexpected(StateError{Stage::capacity}); }
            catch (std::system_error const&) { continue; }
            if (!accept(name)) continue;
            std::error_code item_ec;
            auto st = it->symlink_status(item_ec);
            if (item_ec) {
                if (item_ec == std::errc::no_such_file_or_directory) continue;
                return std::unexpected(StateError{Stage::scan, item_ec, false});
            }
            if (st.type() == std::filesystem::file_type::not_found) continue;
            bool ok_reg = std::filesystem::is_regular_file(st);
            std::uint64_t sz = 0;
            if (ok_reg) {
                auto fsz = it->file_size(item_ec);
                if (item_ec) {
                    if (item_ec == std::errc::no_such_file_or_directory) continue;
                    return std::unexpected(StateError{Stage::scan, item_ec, false});
                }
                sz = static_cast<std::uint64_t>(fsz);
            }
            try { result.push_back({std::move(name), sz, ok_reg}); }
            catch (std::bad_alloc const&) { return std::unexpected(StateError{Stage::capacity}); }
        }
        if (ec) return std::unexpected(StateError{Stage::scan, ec, false});
        return result;
    }

    auto open_dir_read(NativeHandle dir, std::string_view name, bool, Stage stage) -> std::expected<File, StateError> {
        auto full = win32::child_path(dir, name);
        if (!full) return failure(stage, ERROR_INVALID_PARAMETER);
        HANDLE h = ::CreateFileW(full->c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return failure(stage, static_cast<int>(::GetLastError()));
        BY_HANDLE_FILE_INFORMATION hinfo{};
        if (::GetFileInformationByHandle(h, &hinfo) != 0 &&
            (hinfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
            (hinfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            ::CloseHandle(h);
            return std::unexpected(StateError{stage, std::make_error_code(std::errc::too_many_symbolic_link_levels)});
        }
        if (!win32::verify_regular_handle(h)) { ::CloseHandle(h); return failure(stage, ERROR_ACCESS_DENIED); }
        return File(h);
    }

    auto open_dir_append(NativeHandle dir, std::string_view name, Stage stage) -> std::expected<File, StateError> {
        auto full = win32::child_path(dir, name);
        if (!full) return failure(stage, ERROR_INVALID_PARAMETER);
        constexpr DWORD access = GENERIC_READ | FILE_WRITE_DATA | FILE_APPEND_DATA;
        constexpr DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        HANDLE h = ::CreateFileW(full->c_str(), access, share, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE && ::GetLastError() == ERROR_FILE_NOT_FOUND) {
            PSECURITY_DESCRIPTOR sd = nullptr;
            win32::LocalFreeGuard sd_guard;
            SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
            if (!win32::make_owner_only_sd(sd)) return failure(stage, ERROR_ACCESS_DENIED);
            sd_guard.ptr = sd; sa.lpSecurityDescriptor = sd;
            h = ::CreateFileW(full->c_str(), access, share, &sa, CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (h == INVALID_HANDLE_VALUE) return failure(stage, static_cast<int>(::GetLastError()));
            if (sync_file(h) < 0) { ::CloseHandle(h); return failure(Stage::sync_directory, static_cast<int>(::GetLastError())); }
        }
        if (h == INVALID_HANDLE_VALUE) return failure(stage, static_cast<int>(::GetLastError()));
        BY_HANDLE_FILE_INFORMATION hinfo{};
        if (::GetFileInformationByHandle(h, &hinfo) != 0 &&
            (hinfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
            (hinfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            ::CloseHandle(h);
            return std::unexpected(StateError{stage, std::make_error_code(std::errc::too_many_symbolic_link_levels)});
        }
        if (!win32::verify_regular_handle(h)) { ::CloseHandle(h); return failure(stage, ERROR_ACCESS_DENIED); }
        return File(h);
    }

    auto open_dir_stage(NativeHandle dir, std::string_view name, Stage stage) -> std::expected<File, StateError> {
        auto full = win32::child_path(dir, name);
        if (!full) return failure(stage, ERROR_INVALID_PARAMETER);
        PSECURITY_DESCRIPTOR sd = nullptr;
        win32::LocalFreeGuard sd_guard;
        SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
        if (!win32::make_owner_only_sd(sd)) return failure(stage, ERROR_ACCESS_DENIED);
        sd_guard.ptr = sd; sa.lpSecurityDescriptor = sd;
        HANDLE h = ::CreateFileW(full->c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return failure(stage, static_cast<int>(::GetLastError()));
        return File(h);
    }

    auto dir_entry_exists(NativeHandle dir, std::string_view name, Stage stage) -> std::expected<bool, StateError> {
        auto full = win32::child_path(dir, name);
        if (!full) return failure(stage, ERROR_INVALID_PARAMETER);
        DWORD attrs = ::GetFileAttributesW(full->c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES) return true;
        DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return false;
        return failure(stage, static_cast<int>(err));
    }

    auto handle_size(NativeHandle handle, Stage stage) -> std::expected<std::uint64_t, StateError> {
        LARGE_INTEGER sz{};
        if (!::GetFileSizeEx(static_cast<HANDLE>(handle), &sz) || sz.QuadPart < 0)
            return failure(stage, static_cast<int>(::GetLastError()));
        return static_cast<std::uint64_t>(sz.QuadPart);
    }

    auto read_handle(NativeHandle handle, std::span<std::byte> out, Stage stage) -> std::expected<std::size_t, StateError> {
        std::size_t total = 0;
        while (total < out.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(out.size() - total, 0x7fffffff));
            DWORD got = 0;
            if (!::ReadFile(static_cast<HANDLE>(handle), out.data() + total, chunk, &got, nullptr))
                return failure(stage, static_cast<int>(::GetLastError()));
            if (got == 0) break;
            total += got;
        }
        return total;
    }

    auto read_handle_at(NativeHandle handle, std::uint64_t offset, std::span<std::byte> out, Stage stage)
        -> std::expected<std::size_t, StateError> {
        std::size_t total = 0;
        while (total < out.size()) {
            std::uint64_t pos = offset + total;
            OVERLAPPED ov{};
            ov.Offset = static_cast<DWORD>(pos & 0xffffffffu);
            ov.OffsetHigh = static_cast<DWORD>(pos >> 32);
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(out.size() - total, 0x7fffffff));
            DWORD got = 0;
            if (!::ReadFile(static_cast<HANDLE>(handle), out.data() + total, chunk, &got, &ov)) {
                if (::GetLastError() == ERROR_HANDLE_EOF) break;
                return failure(stage, static_cast<int>(::GetLastError()));
            }
            if (got == 0) break;
            total += got;
        }
        return total;
    }

    auto write_handle_all(NativeHandle handle, std::span<std::byte const> data, Stage stage)
        -> std::expected<void, StateError> {
        LARGE_INTEGER end_off{};
        if (!::SetFilePointerEx(static_cast<HANDLE>(handle), end_off, nullptr, FILE_END))
            return failure(stage, static_cast<int>(::GetLastError()));
        std::size_t sent = 0;
        while (sent < data.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - sent, 0x7fffffff));
            DWORD wrote = 0;
            if (!::WriteFile(static_cast<HANDLE>(handle), data.data() + sent, chunk, &wrote, nullptr) || wrote == 0)
                return failure(stage, static_cast<int>(::GetLastError()));
            sent += wrote;
        }
        return {};
    }

    auto truncate_handle(NativeHandle handle, std::uint64_t size, Stage stage) -> std::expected<void, StateError> {
        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(size);
        if (!::SetFilePointerEx(static_cast<HANDLE>(handle), li, nullptr, FILE_BEGIN) ||
            !::SetEndOfFile(static_cast<HANDLE>(handle)) || sync_file(handle) < 0)
            return failure(stage, static_cast<int>(::GetLastError()));
        return {};
    }

    auto close_file(File& file, Stage stage) -> std::expected<void, StateError> {
        if (!win32::close_handle_raw(file.release())) return failure(stage, static_cast<int>(::GetLastError()));
        return {};
    }

    auto unlink_dir_file(NativeHandle dir, std::string_view name, Stage stage) -> std::expected<void, StateError> {
        auto full = win32::child_path(dir, name);
        if (!full) return failure(stage, ERROR_INVALID_PARAMETER);
        if (!::DeleteFileW(full->c_str())) {
            DWORD err = ::GetLastError();
            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) return failure(stage, static_cast<int>(err));
        }
        return {};
    }

    auto rename_dir_file(NativeHandle dir, std::string_view from, std::string_view to, bool noreplace, Stage stage)
        -> std::expected<void, StateError> {
        auto pfrom = win32::child_path(dir, from);
        auto pto = win32::child_path(dir, to);
        if (!pfrom || !pto) return failure(stage, ERROR_INVALID_PARAMETER);
        DWORD flags = noreplace ? MOVEFILE_WRITE_THROUGH : (MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        if (!::MoveFileExW(pfrom->c_str(), pto->c_str(), flags))
            return failure(stage, static_cast<int>(::GetLastError()));
        return {};
    }

    auto same_directory_entry(NativeHandle held_dir, NativeHandle parent_dir, std::string_view name)
        -> std::expected<bool, StateError> {
        auto full = win32::child_path(parent_dir, name);
        if (!full) return failure(Stage::directory, ERROR_INVALID_PARAMETER);
        DWORD err = ERROR_SUCCESS;
        void* named = win32::open_dir_handle(*full, err);
        if (!named) return failure(Stage::directory, static_cast<int>(err));
        BY_HANDLE_FILE_INFORMATION a{}, b{};
        bool ok = ::GetFileInformationByHandle(static_cast<HANDLE>(held_dir), &a) &&
                  ::GetFileInformationByHandle(static_cast<HANDLE>(named), &b);
        ::CloseHandle(static_cast<HANDLE>(named));
        if (!ok) return failure(Stage::directory, static_cast<int>(::GetLastError()));
        return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
               a.nFileIndexHigh == b.nFileIndexHigh && a.nFileIndexLow == b.nFileIndexLow;
    }

    auto sync_handle(NativeHandle handle, Stage stage, bool replaced) noexcept -> std::expected<void, StateError> {
        if (sync_file(handle) < 0) return failure(stage, static_cast<int>(::GetLastError()), replaced);
        return {};
    }

    auto write_dir_file_atomic(NativeHandle dir, std::string_view name, std::string_view tmp_prefix,
                               std::span<std::byte const> data, Stage stage) -> std::expected<void, StateError> {
        auto cleared = unlink_dir_file(dir, tmp_prefix, Stage::remove_stage);
        if (!cleared) return cleared;
        auto staged = open_dir_stage(dir, tmp_prefix, Stage::create_stage);
        if (!staged) return std::unexpected(staged.error());
        auto written = write_handle_all(staged->get(), data, Stage::write);
        if (written && sync_file(staged->get()) < 0) written = failure(Stage::sync_stage, static_cast<int>(::GetLastError()));
        auto closed = close_file(*staged, Stage::close_stage);
        if (!written) { (void)unlink_dir_file(dir, tmp_prefix, Stage::remove_stage); return written; }
        if (!closed) { (void)unlink_dir_file(dir, tmp_prefix, Stage::remove_stage); return closed; }
        auto moved = rename_dir_file(dir, tmp_prefix, name, false, stage);
        if (!moved) { (void)unlink_dir_file(dir, tmp_prefix, Stage::remove_stage); return moved; }
        if (auto synced = sync_handle(dir, Stage::sync_directory, true); !synced) return synced;
        return {};
    }
}
