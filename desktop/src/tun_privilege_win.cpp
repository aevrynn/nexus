module;

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <winsvc.h>

module desktop.tun_privilege;

import std;
import desktop.tun_helper_protocol;

#include "win_utf_detail.hpp"

namespace desktop {
    namespace {
        auto tr_msg(bool is_en, std::string_view zh, std::string_view en) -> std::string {
            return std::string(is_en ? en : zh);
        }

        auto canonicalize_binary(std::filesystem::path const& p) -> std::filesystem::path {
            if (p.empty()) return {};
            std::error_code ec;
            auto canon = std::filesystem::weakly_canonical(p, ec);
            return (!ec && !canon.empty()) ? canon : p;
        }

        auto resolve_tun_helper_binary(std::filesystem::path const&) -> std::optional<std::filesystem::path> {
            auto check_dir = [](std::filesystem::path const& dir) -> std::optional<std::filesystem::path> {
                if (dir.empty()) return std::nullopt;
                std::error_code ec;
                auto candidate = dir / "nexus-tun-helper.exe";
                DWORD attr = ::GetFileAttributesW(candidate.c_str());
                if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
                    return std::nullopt;
                }
                auto canon = std::filesystem::weakly_canonical(candidate, ec);
                return (!ec && !canon.empty()) ? canon : candidate;
            };
            wchar_t self_buf[MAX_PATH]{};
            if (DWORD len = ::GetModuleFileNameW(nullptr, self_buf, MAX_PATH); len > 0 && len < MAX_PATH) {
                if (auto found = check_dir(std::filesystem::path(self_buf).parent_path())) return found;
            }
            return std::nullopt;
        }

        auto win_current_user_sid_string() -> std::optional<std::string> {
            HANDLE tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tok)) return std::nullopt;
            DWORD needed = 0;
            (void)::GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
            if (needed == 0 || needed > 4096) { ::CloseHandle(tok); return std::nullopt; }
            std::vector<std::byte> buf(needed);
            bool ok = ::GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed) != FALSE;
            ::CloseHandle(tok);
            if (!ok) return std::nullopt;
            auto const* user = reinterpret_cast<TOKEN_USER const*>(buf.data());
            LPWSTR sid_w = nullptr;
            if (!::ConvertSidToStringSidW(user->User.Sid, &sid_w) || !sid_w) return std::nullopt;
            auto out = win_detail::wide_to_utf8(sid_w);
            ::LocalFree(sid_w);
            return validate_windows_sid(out) ? std::optional<std::string>(std::move(out)) : std::nullopt;
        }

        auto win_read_reg_str(HKEY key, wchar_t const* name) -> std::optional<std::string> {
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
            return win_detail::wide_to_utf8(buf);
        }

        auto win_read_pinned_helper_config() -> std::optional<TunHelperPinnedConfig> {
            HKEY key = nullptr;
            auto subkey = win_detail::utf8_to_wide(kWinTunHelperRegSubkey);
            if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
                return std::nullopt;
            }
            TunHelperPinnedConfig cfg{};
            auto bin = win_read_reg_str(key, L"Binary");
            auto staged = win_read_reg_str(key, L"StagedBinary");
            auto sha = win_read_reg_str(key, L"Sha256");
            auto cfg_p = win_read_reg_str(key, L"Config");
            auto wd = win_read_reg_str(key, L"Workdir");
            auto sid = win_read_reg_str(key, L"OwnerSid");
            ::RegCloseKey(key);
            if (!bin || !staged || staged->empty() || !sha || !cfg_p || !sid || !is_valid_sha256_hex(*sha)) return std::nullopt;
            cfg.binary = std::move(*bin);
            cfg.sha256 = std::move(*sha);
            cfg.config = std::move(*cfg_p);
            cfg.workdir = wd.value_or(std::string{});
            cfg.owner = std::move(*sid);
            cfg.staged_binary = std::move(*staged);
            return cfg;
        }

        auto run_win_uac_process(std::wstring const& file, std::wstring const& params, int timeout_ms = 30000)
            -> std::pair<bool, DWORD> {
            SHELLEXECUTEINFOW sei{};
            sei.cbSize = sizeof(sei);
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
            sei.lpVerb = L"runas";
            sei.lpFile = file.c_str();
            sei.lpParameters = params.c_str();
            sei.nShow = SW_HIDE;
            if (!::ShellExecuteExW(&sei)) return {false, ::GetLastError()};
            DWORD exit_code = 1;
            if (sei.hProcess) {
                ::WaitForSingleObject(sei.hProcess, static_cast<DWORD>(timeout_ms));
                ::GetExitCodeProcess(sei.hProcess, &exit_code);
                ::CloseHandle(sei.hProcess);
            }
            return {true, exit_code};
        }

        auto is_win_process_elevated() noexcept -> bool {
            HANDLE tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
            TOKEN_ELEVATION elev{};
            DWORD ret = 0;
            bool ok = ::GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &ret) != FALSE && elev.TokenIsElevated != 0;
            ::CloseHandle(tok);
            return ok;
        }

        auto win_tun_helper_service_exists() noexcept -> bool {
            SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
            if (!scm) return false;
            auto name_w = win_detail::utf8_to_wide(kWinTunHelperServiceName);
            SC_HANDLE svc = ::OpenServiceW(scm, name_w.c_str(), SERVICE_QUERY_STATUS);
            bool exists = svc != nullptr;
            if (svc) ::CloseServiceHandle(svc);
            ::CloseServiceHandle(scm);
            return exists;
        }
    }

    auto probe_tun_privilege(std::filesystem::path const& core_binary) -> TunPrivilegeProbe {
        TunPrivilegeProbe out{};
        auto const search_dir = core_binary.parent_path();
        if (!search_dir.empty() && !detect_wintun_dll(search_dir).has_value()) {
            out.status = TunPrivilegeStatus::unavailable;
            out.detail = "wintun.dll not found next to nexus.exe";
            return out;
        }
        out.supports_persistent = resolve_tun_helper_binary(core_binary).has_value();
        out.supports_session_only = true;
        out.has_persistent_grant = win_tun_helper_service_exists();
        if (is_win_process_elevated()) {
            out.status = TunPrivilegeStatus::ready_root_or_admin;
            out.detail = "Administrator token active";
            return out;
        }
        auto const canon = canonicalize_binary(core_binary);
        auto const cur_sha = sha256_file(canon);
        if (auto pinned = win_read_pinned_helper_config(); pinned && cur_sha && *cur_sha == pinned->sha256 &&
            canonicalize_binary(std::filesystem::path(win_detail::utf8_to_wide(pinned->binary))) == canon &&
            tun_helper_rpc(TunHelperCommand::ping, 1500).ok) {
            out.status = TunPrivilegeStatus::ready_persistent_cap;
            out.has_persistent_grant = true;
            out.helper_required_for_persistent = true;
            out.detail = "NexusTunHelper Windows service active";
            return out;
        }
        out.status = TunPrivilegeStatus::needs_elevation;
        out.detail = out.supports_persistent
            ? "Requires one-time UAC for NexusTunHelper service"
            : "Requires per-session UAC elevation for Wintun";
        return out;
    }

    auto grant_persistent_tun_privilege(
        std::filesystem::path const& core_binary, bool is_en,
        std::filesystem::path const& config_path, std::filesystem::path const& workdir) -> ElevationResult {
        auto const helper = resolve_tun_helper_binary(core_binary);
        if (!helper) return {false, false, tr_msg(is_en, "未找到 nexus-tun-helper.exe，暂不支持持久服务授权", "nexus-tun-helper.exe not found")};
        if (config_path.empty()) return {false, false, tr_msg(is_en, "缺少有效配置文件路径", "Config path required for persistent helper")};
        auto const sid = win_current_user_sid_string();
        if (!sid) return {false, false, tr_msg(is_en, "无法获取当前用户 SID", "Failed to resolve current Windows user SID")};
        auto const canon_bin = canonicalize_binary(core_binary);
        auto const wd = workdir.empty() ? config_path.parent_path() : workdir;
        std::wstring params = L"--install --binary " + win_detail::quote_win_arg(canon_bin.wstring())
            + L" --config " + win_detail::quote_win_arg(config_path.wstring())
            + L" --workdir " + win_detail::quote_win_arg(wd.wstring())
            + L" --owner-sid " + win_detail::quote_win_arg(win_detail::utf8_to_wide(*sid));
        auto [launched, code] = run_win_uac_process(helper->wstring(), params, 30000);
        if (!launched) {
            return {false, code == ERROR_CANCELLED,
                code == ERROR_CANCELLED ? tr_msg(is_en, "已取消权限授权", "Authorization cancelled") : std::format("ShellExecuteExW failed ({})", code)};
        }
        if (code != 0) return {false, false, tr_msg(is_en, "安装 Nexus TUN 服务失败", "Failed to install NexusTunHelper service")};
        if (!tun_helper_rpc(TunHelperCommand::ping, 3000).ok) {
            return {false, false, tr_msg(is_en, "服务已安装但未响应管道检测", "NexusTunHelper installed but pipe ping failed")};
        }
        return {true, false, tr_msg(is_en, "已安装并启动 Nexus TUN 持久服务", "NexusTunHelper persistent service active")};
    }

    auto revoke_persistent_tun_privilege(std::filesystem::path const& core_binary, bool is_en) -> ElevationResult {
        if (auto const helper = resolve_tun_helper_binary(core_binary)) {
            auto [launched, code] = run_win_uac_process(helper->wstring(), L"--uninstall", 30000);
            if (!launched) {
                return {false, code == ERROR_CANCELLED,
                    code == ERROR_CANCELLED ? tr_msg(is_en, "已取消撤销授权", "Revocation cancelled") : std::format("ShellExecuteExW failed ({})", code)};
            }
            return {code == 0, false,
                code == 0 ? tr_msg(is_en, "已移除 Nexus TUN 持久服务", "NexusTunHelper service removed")
                          : tr_msg(is_en, "移除 Nexus TUN 服务失败", "Failed to remove NexusTunHelper service")};
        }
        auto [launched, code] = run_win_uac_process(L"sc.exe", L"delete NexusTunHelper", 30000);
        if (!launched && code == ERROR_CANCELLED) return {false, true, tr_msg(is_en, "已取消撤销授权", "Revocation cancelled")};
        if (launched && (code == 0 || code == ERROR_SERVICE_DOES_NOT_EXIST)) {
            return {true, false, tr_msg(is_en, "已移除 Nexus TUN 持久服务", "NexusTunHelper service removed")};
        }
        return {false, false, tr_msg(is_en, "移除 Windows 服务失败", "Failed to remove Windows service")};
    }
}
