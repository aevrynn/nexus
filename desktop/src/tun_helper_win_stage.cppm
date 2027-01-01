module;

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <knownfolders.h>
#include <objbase.h>
#include <sddl.h>
#include <shlobj.h>

module desktop.tun_helper_protocol:staging;

import std;
import desktop.tun_helper_protocol;
import desktop.win_utf;
import desktop.tun_protocols_win;

namespace desktop::tun_stage {
    using desktop::win_detail::utf8_to_wide;
    using desktop::win_detail::wide_to_utf8;

    auto verify_privileged_owner_win(std::filesystem::path const& target) -> bool {
        HANDLE h = ::CreateFileW(target.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        BY_HANDLE_FILE_INFORMATION fi{};
        bool ok = ::GetFileInformationByHandle(h, &fi) != FALSE && (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        if (ok) {
            PSID owner_sid = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            ok = false;
            if (::GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner_sid, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS &&
                owner_sid && ::IsValidSid(owner_sid)) {
                std::array<std::byte, SECURITY_MAX_SID_SIZE> sys_buf{}, adm_buf{};
                DWORD sys_sz = static_cast<DWORD>(sys_buf.size()), adm_sz = static_cast<DWORD>(adm_buf.size());
                if ((::CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_buf.data(), &sys_sz) && ::EqualSid(owner_sid, sys_buf.data())) ||
                    (::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_buf.data(), &adm_sz) && ::EqualSid(owner_sid, adm_buf.data()))) {
                    ok = true;
                }
            }
            if (sd) ::LocalFree(sd);
        }
        ::CloseHandle(h);
        return ok;
    }

    auto apply_sddl_win(std::filesystem::path const& target, std::string_view sddl_sv) -> bool {
        PSECURITY_DESCRIPTOR sd = nullptr;
        auto sddl_w = utf8_to_wide(sddl_sv);
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w.c_str(), SDDL_REVISION_1, &sd, nullptr) || !sd) {
            return false;
        }
        BOOL dacl_present = FALSE, dacl_defaulted = FALSE;
        PACL dacl = nullptr;
        bool ok = ::GetSecurityDescriptorDacl(sd, &dacl_present, &dacl, &dacl_defaulted) != FALSE && dacl_present && dacl != nullptr;
        if (ok) {
            std::array<std::byte, SECURITY_MAX_SID_SIZE> adm_buf{}, sys_buf{};
            DWORD adm_sz = static_cast<DWORD>(adm_buf.size()), sys_sz = static_cast<DWORD>(sys_buf.size());
            PSID priv_owner = nullptr;
            if (::CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_buf.data(), &sys_sz)) priv_owner = sys_buf.data();
            else if (::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_buf.data(), &adm_sz)) priv_owner = adm_buf.data();
            std::wstring path_w = target.wstring();
            DWORD rc = priv_owner
                ? ::SetNamedSecurityInfoW(path_w.data(), SE_FILE_OBJECT,
                      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                      priv_owner, nullptr, dacl, nullptr)
                : ERROR_ACCESS_DENIED;
            if (rc != ERROR_SUCCESS && ::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_buf.data(), &adm_sz)) {
                rc = ::SetNamedSecurityInfoW(path_w.data(), SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    adm_buf.data(), nullptr, dacl, nullptr);
            }
            if (rc != ERROR_SUCCESS) {
                rc = ::SetNamedSecurityInfoW(path_w.data(), SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    nullptr, nullptr, dacl, nullptr);
            }
            ok = (rc == ERROR_SUCCESS) && verify_privileged_owner_win(target);
        }
        ::LocalFree(sd);
        return ok;
    }

    auto apply_privileged_dacl(std::filesystem::path const& target) -> bool {
        return apply_sddl_win(target, desktop::kWinTunHelperStageDirSddl);
    }

    auto is_reparse_point_win(std::filesystem::path const& p) -> bool {
        DWORD attr = ::GetFileAttributesW(p.c_str());
        return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    auto resolve_win_stage_dir() -> std::filesystem::path {
        PWSTR pw = nullptr;
        std::filesystem::path base;
        if (SUCCEEDED(::SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &pw)) && pw) {
            if (*pw != L'\0') base = std::filesystem::path(pw);
            ::CoTaskMemFree(pw);
        }
        if (base.empty()) base = std::filesystem::path(L"C:\\ProgramData");
        return base / L"Nexus" / L"helper";
    }

    auto ensure_privileged_stage_dir(std::filesystem::path const& stage_dir) -> bool {
        std::error_code ec;
        auto parent = stage_dir.parent_path();
        if (is_reparse_point_win(parent) || is_reparse_point_win(stage_dir)) return false;
        std::filesystem::create_directories(stage_dir, ec);
        if (ec) return false;
        if (is_reparse_point_win(parent) || is_reparse_point_win(stage_dir)) return false;
        return apply_privileged_dacl(parent) && apply_privileged_dacl(stage_dir);
    }

    auto stage_file_atomic_win(std::filesystem::path const& src, std::filesystem::path const& dest) -> bool {
        std::error_code ec;
        if (is_reparse_point_win(src) || !std::filesystem::is_regular_file(src, ec)) return false;
        if (std::filesystem::exists(dest, ec) && !ec) {
            if (is_reparse_point_win(dest)) return false;
            if (std::filesystem::equivalent(src, dest, ec) && !ec) {
                return apply_privileged_dacl(dest);
            }
        }
        auto tmp = dest;
        tmp += L".tmp";
        if (is_reparse_point_win(tmp)) return false;
        if (!::DeleteFileW(tmp.c_str()) && ::GetLastError()!=ERROR_FILE_NOT_FOUND) return false;
        if (!::CopyFileW(src.c_str(), tmp.c_str(), TRUE)) return false;
        if (!apply_privileged_dacl(tmp)) {
            (void)::DeleteFileW(tmp.c_str());
            return false;
        }
        if (!::MoveFileExW(tmp.c_str(), dest.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            (void)::DeleteFileW(tmp.c_str());
            return false;
        }
        return apply_privileged_dacl(dest);
    }

    struct WinPinnedConfig : TunHelperPinnedConfig {
        std::string runtime_sha;
    };

    auto verify_runtime(std::filesystem::path const& dir,std::string_view expected) -> bool {
        if (dir!=resolve_win_stage_dir() || !verify_privileged_owner_win(dir.parent_path()) ||
            !verify_privileged_owner_win(dir)) return false;
        auto actual=win_runtime::inspect(dir);
        if (!actual || actual->digest!=expected) return false;
        for (auto const& entry:actual->files)
            if (!verify_privileged_owner_win(dir/entry.first)) return false;
        return true;
    }

    auto stage_runtime(std::filesystem::path const& source,std::filesystem::path const& dir,
                       win_runtime::Inventory const& files) -> bool {
        if (!ensure_privileged_stage_dir(dir)) return false;
        // A newly authorized subset must also remove previously installed
        // modules. Never copy or delete a path obtained from enumeration.
        auto prune=[&](std::string const& name) {
            if (files.files.contains(name)) return true;
            auto path=dir/name;
            if (is_reparse_point_win(path)) return false;
            return ::DeleteFileW(path.c_str()) || ::GetLastError()==ERROR_FILE_NOT_FOUND;
        };
        if (!prune("wintun.dll")) return false;
        for (auto const& name:win_runtime::dll_names()) if (!prune(name)) return false;
        for (auto const& entry:files.files)
            if (!stage_file_atomic_win(source/entry.first,dir/entry.first)) return false;
        return verify_runtime(dir,files.digest);
    }

    auto secure_wipe_and_delete_win(std::filesystem::path const& path) noexcept -> void {
        if (is_reparse_point_win(path)) return;
        HANDLE h = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz{};
            if (::GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 8 * 1024 * 1024) {
                std::array<char, 4096> zeros{};
                std::size_t rem = static_cast<std::size_t>(sz.QuadPart);
                while (rem > 0) {
                    DWORD chunk = static_cast<DWORD>(std::min(rem, zeros.size()));
                    DWORD written = 0;
                    if (!::WriteFile(h, zeros.data(), chunk, &written, nullptr) || written == 0) break;
                    rem -= written;
                }
                (void)::FlushFileBuffers(h);
            }
            ::CloseHandle(h);
        }
        (void)::DeleteFileW(path.c_str());
    }

    auto wipe_win_runtime_dir(std::filesystem::path const& stage_dir) noexcept -> void {
        auto const rt_dir = stage_dir / L"runtime";
        if (is_reparse_point_win(rt_dir)) return;
        std::error_code ec;
        if (!std::filesystem::is_directory(rt_dir, ec) || ec) return;
        for (auto const& ent : std::filesystem::directory_iterator(rt_dir, ec)) {
            if (ec) break;
            secure_wipe_and_delete_win(ent.path());
        }
    }

    auto verify_win_file_owner_sid(HANDLE h, std::string_view expected_sid_utf8) -> bool {
        PSID expected_sid = nullptr;
        auto sid_w = utf8_to_wide(expected_sid_utf8);
        if (!::ConvertStringSidToSidW(sid_w.c_str(), &expected_sid) || !expected_sid) return false;
        PSID file_owner = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        bool ok = false;
        if (::GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &file_owner, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS) {
            ok = file_owner != nullptr && ::IsValidSid(file_owner) && ::EqualSid(file_owner, expected_sid) != FALSE;
        }
        if (sd) ::LocalFree(sd);
        ::LocalFree(expected_sid);
        return ok;
    }

    auto read_owner_file_win(
        std::filesystem::path const& path, std::string_view owner_sid, std::size_t max_bytes)
        -> std::expected<std::string, std::string> {
        if (is_reparse_point_win(path)) return std::unexpected("reparse point rejected");
        HANDLE h = ::CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return std::unexpected("failed to open owner file");
        BY_HANDLE_FILE_INFORMATION fi{};
        if (!::GetFileInformationByHandle(h, &fi) ||
            (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
            !verify_win_file_owner_sid(h, owner_sid)) {
            ::CloseHandle(h);
            return std::unexpected("file failed owner SID verification");
        }
        LARGE_INTEGER sz{};
        if (!::GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || static_cast<std::size_t>(sz.QuadPart) > max_bytes) {
            ::CloseHandle(h);
            return std::unexpected("file exceeds maximum allowed size");
        }
        std::string out;
        out.reserve(static_cast<std::size_t>(sz.QuadPart));
        std::array<char, 8192> buf{};
        for (;;) {
            DWORD n = 0;
            if (!::ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &n, nullptr)) {
                ::CloseHandle(h);
                return std::unexpected("failed to read file");
            }
            if (n == 0) break;
            if (out.size() + n > max_bytes) {
                ::CloseHandle(h);
                return std::unexpected("file grew beyond maximum allowed size");
            }
            out.append(buf.data(), n);
        }
        ::CloseHandle(h);
        return out;
    }

    auto write_system_private_file_win(std::filesystem::path const& dest, std::string_view content) -> bool {
        if (is_reparse_point_win(dest)) return false;
        PSECURITY_DESCRIPTOR sd = nullptr;
        auto sddl_w = utf8_to_wide(desktop::kWinTunHelperRuntimeDirSddl);
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w.c_str(), SDDL_REVISION_1, &sd, nullptr) || !sd) {
            return false;
        }
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        HANDLE h = ::CreateFileW(dest.c_str(), GENERIC_WRITE, 0, &sa, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        ::LocalFree(sd);
        if (h == INVALID_HANDLE_VALUE) return false;
        std::size_t off = 0;
        bool ok = true;
        while (off < content.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(content.size() - off, 65536));
            DWORD written = 0;
            if (!::WriteFile(h, content.data() + off, chunk, &written, nullptr) || written == 0) { ok = false; break; }
            off += written;
        }
        if (ok) ok = ::FlushFileBuffers(h) != FALSE;
        ::CloseHandle(h);
        if (!ok || !apply_sddl_win(dest, desktop::kWinTunHelperRuntimeDirSddl)) {
            secure_wipe_and_delete_win(dest);
            return false;
        }
        return true;
    }

    auto stage_win_runtime_config(desktop::TunHelperPinnedConfig const& cfg)
        -> std::expected<std::filesystem::path, std::string> {
        auto const stage_dir = resolve_win_stage_dir();
        auto const rt_dir = stage_dir / L"runtime";
        std::error_code ec;
        if (is_reparse_point_win(stage_dir) || is_reparse_point_win(rt_dir)) {
            return std::unexpected("runtime staging directory is a reparse point");
        }
        std::filesystem::create_directories(rt_dir, ec);
        if (ec || is_reparse_point_win(rt_dir) || !apply_sddl_win(rt_dir, desktop::kWinTunHelperRuntimeDirSddl)) {
            return std::unexpected("failed to prepare SYSTEM-only runtime staging directory");
        }
        wipe_win_runtime_dir(stage_dir);

        auto kdl = read_owner_file_win(std::filesystem::path(utf8_to_wide(cfg.config)), cfg.owner, 4 * 1024 * 1024);
        if (!kdl) return std::unexpected("failed to read pinned config.kdl: " + kdl.error());

        std::filesystem::path const secrets_root = cfg.workdir.empty()
            ? std::filesystem::path{} : (std::filesystem::path(utf8_to_wide(cfg.workdir)) / L"secrets");
        auto rewritten = desktop::rewrite_kdl_secret_paths(
            *kdl, secrets_root,
            [&](std::filesystem::path const& src, std::size_t idx) -> std::expected<std::string, std::string> {
                auto bytes = read_owner_file_win(src, cfg.owner, 1024 * 1024);
                if (!bytes) return std::unexpected("failed to stage secret file: " + bytes.error());
                auto const dst = rt_dir / (L"secret-" + std::to_wstring(idx) + L".dat");
                bool const ok = write_system_private_file_win(dst, *bytes);
                if (!bytes->empty()) ::SecureZeroMemory(bytes->data(), bytes->size());
                if (!ok) return std::unexpected("failed to write SYSTEM-owned staged secret");
                return wide_to_utf8(dst.wstring());
            },
            cfg.workdir.empty() ? std::filesystem::path{} : std::filesystem::path(utf8_to_wide(cfg.workdir)));
        if (!rewritten) {
            wipe_win_runtime_dir(stage_dir);
            return std::unexpected(rewritten.error());
        }

        auto const staged_cfg = rt_dir / L"config.kdl";
        if (!write_system_private_file_win(staged_cfg, rewritten->rewritten_kdl)) {
            wipe_win_runtime_dir(stage_dir);
            return std::unexpected("failed to write SYSTEM-owned staged config.kdl");
        }
        return staged_cfg;
    }

    auto cleanup_win_stage_dir(std::filesystem::path const& stage_dir) -> void {
        if (!verify_privileged_owner_win(stage_dir.parent_path()) || !verify_privileged_owner_win(stage_dir)) return;
        wipe_win_runtime_dir(stage_dir);
        (void)::RemoveDirectoryW((stage_dir / L"runtime").c_str());
        auto remove=[&](std::filesystem::path const& p) {
            if (!is_reparse_point_win(p) && !::DeleteFileW(p.c_str()) && ::GetLastError()!=ERROR_FILE_NOT_FOUND)
                (void)::MoveFileExW(p.c_str(),nullptr,MOVEFILE_DELAY_UNTIL_REBOOT);
        };
        for (auto const& name:win_runtime::dll_names()) remove(stage_dir/name);
        for (auto name:{L"nxd.exe",L"wintun.dll",L"nexus-tun-helper.exe"}) remove(stage_dir/name);
        (void)::RemoveDirectoryW(stage_dir.c_str());
    }

    auto write_reg_sz(HKEY key, wchar_t const* name, std::string_view val) -> bool {
        auto w = utf8_to_wide(val);
        DWORD bytes = static_cast<DWORD>((w.size() + 1) * sizeof(wchar_t));
        return ::RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<BYTE const*>(w.c_str()), bytes) == ERROR_SUCCESS;
    }

    auto read_reg_sz(HKEY key, wchar_t const* name) -> std::optional<std::string> {
        DWORD type = 0, bytes = 0;
        if (::RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
            type != REG_SZ || bytes < sizeof(wchar_t) || bytes > 32768) {
            return std::nullopt;
        }
        std::wstring buf(bytes / sizeof(wchar_t), L'\0');
        if (::RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &bytes) != ERROR_SUCCESS) {
            return std::nullopt;
        }
        while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
        return wide_to_utf8(buf);
    }

    auto load_pinned_config_from_hklm() -> std::expected<WinPinnedConfig, std::string> {
        HKEY key = nullptr;
        auto subkey = utf8_to_wide(desktop::kWinTunHelperRegSubkey);
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
            return std::unexpected("failed to open HKLM pinned config");
        }
        auto bin = read_reg_sz(key, L"Binary");
        auto staged = read_reg_sz(key, L"StagedBinary");
        auto sha = read_reg_sz(key, L"Sha256");
        auto cfg = read_reg_sz(key, L"Config");
        auto wd = read_reg_sz(key, L"Workdir");
        auto sid = read_reg_sz(key, L"OwnerSid");
        auto wintun_sha = read_reg_sz(key, L"WintunSha256");
        auto runtime = read_reg_sz(key,L"RuntimeSha256");
        ::RegCloseKey(key);
        if (!bin || !staged || staged->empty() || !sha || !cfg || !sid) return std::unexpected("incomplete HKLM pinned config");
        if (!runtime || !desktop::is_valid_sha256_hex(*runtime)) return std::unexpected("runtime requires TUN re-authorization");
        if (!desktop::is_valid_sha256_hex(*sha)) return std::unexpected("invalid pinned SHA-256");
        if (wintun_sha && !wintun_sha->empty()) {
            if (!desktop::is_valid_sha256_hex(*wintun_sha)) return std::unexpected("invalid pinned wintun SHA-256");
            for (char& c : *wintun_sha) if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        }
        if (!desktop::validate_windows_sid(*sid)) return std::unexpected("invalid pinned owner SID");
        for (char& c : *sha) if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        return WinPinnedConfig{{std::move(*bin), std::move(*sha), std::move(*cfg), wd.value_or(std::string{}), std::move(*sid), std::move(*staged), wintun_sha.value_or(std::string{})},std::move(*runtime)};
    }

    auto save_pinned_config_to_hklm(WinPinnedConfig const& cfg) -> bool {
        HKEY key = nullptr;
        auto subkey = utf8_to_wide(desktop::kWinTunHelperRegSubkey);
        if (::RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, nullptr, 0,
                              KEY_WRITE | KEY_WOW64_64KEY, nullptr, &key, nullptr) != ERROR_SUCCESS) {
            return false;
        }
        // Publish the runtime pin last. A partial registry update cannot
        // be mistaken for a previously approved installation.
        bool ok = write_reg_sz(key,L"RuntimeSha256","")
               && write_reg_sz(key, L"Binary", cfg.binary)
               && write_reg_sz(key, L"StagedBinary", cfg.staged_binary)
               && write_reg_sz(key, L"Sha256", cfg.sha256)
               && write_reg_sz(key, L"Config", cfg.config)
               && write_reg_sz(key, L"Workdir", cfg.workdir)
               && write_reg_sz(key, L"OwnerSid", cfg.owner)
               && (cfg.wintun_sha256.empty() || write_reg_sz(key, L"WintunSha256", cfg.wintun_sha256));
        if (ok && cfg.wintun_sha256.empty()) {
            auto removed=::RegDeleteValueW(key,L"WintunSha256");
            ok=removed==ERROR_SUCCESS || removed==ERROR_FILE_NOT_FOUND;
        }
        if (ok) ok=write_reg_sz(key,L"RuntimeSha256",cfg.runtime_sha);
        ::RegCloseKey(key);
        return ok;
    }
}
