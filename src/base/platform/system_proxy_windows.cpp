module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wininet.h>

module platform.system_proxy;
import std;

namespace platform {
    namespace {
        constexpr wchar_t const* kInetKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        struct WinSnap {
            bool valid = false, has_en = false, has_pac = false, has_srv = false, has_ovr = false;
            DWORD en = 0;
            std::string pac, srv, ovr;
        };
        std::mutex g_proxy_mu;
        WinSnap g_win_snap;

        auto to_wide(std::string_view text) -> std::wstring {
            if (text.empty()) return {};
            int len = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
            if (len <= 0) return {};
            std::wstring out(static_cast<std::size_t>(len), L'\0');
            ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), len);
            return out;
        }

        auto read_reg_str(HKEY key, wchar_t const* name, bool* present = nullptr) -> std::string {
            wchar_t buf[1024]{};
            DWORD bytes = sizeof(buf) - sizeof(wchar_t), type = 0;
            bool ok = ::RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &bytes) == ERROR_SUCCESS
                && type == REG_SZ;
            if (present) *present = ok;
            if (!ok) return {};
            buf[std::min<std::size_t>(bytes / sizeof(wchar_t), std::size(buf) - 1)] = L'\0';
            int const wlen = static_cast<int>(std::wcslen(buf));
            if (wlen <= 0) return {};
            int const len = ::WideCharToMultiByte(CP_UTF8, 0, buf, wlen, nullptr, 0, nullptr, nullptr);
            if (len <= 0) return {};
            std::string out(static_cast<std::size_t>(len), '\0');
            if (::WideCharToMultiByte(CP_UTF8, 0, buf, wlen, out.data(), len, nullptr, nullptr) != len) return {};
            return out;
        }

        auto capture_win_snap() -> void {
            if (g_win_snap.valid) return;
            HKEY r = nullptr;
            if (::RegOpenKeyExW(HKEY_CURRENT_USER, kInetKey, 0, KEY_READ, &r) != ERROR_SUCCESS) return;
            DWORD sz = sizeof(g_win_snap.en);
            g_win_snap.has_en = ::RegQueryValueExW(r, L"ProxyEnable", nullptr, nullptr,
                reinterpret_cast<LPBYTE>(&g_win_snap.en), &sz) == ERROR_SUCCESS;
            g_win_snap.pac = read_reg_str(r, L"AutoConfigURL", &g_win_snap.has_pac);
            g_win_snap.srv = read_reg_str(r, L"ProxyServer", &g_win_snap.has_srv);
            g_win_snap.ovr = read_reg_str(r, L"ProxyOverride", &g_win_snap.has_ovr);
            g_win_snap.valid = true;
            ::RegCloseKey(r);
        }

        auto write_reg_str(HKEY key, wchar_t const* name, std::string const& value) -> bool {
            auto w = to_wide(value);
            auto bytes = static_cast<DWORD>((w.size() + 1) * sizeof(wchar_t));
            return ::RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<BYTE const*>(w.c_str()), bytes) == ERROR_SUCCESS;
        }

        auto notify_wininet() -> void {
            if (HMODULE h = ::LoadLibraryExW(L"wininet.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
                using fn = BOOL(WINAPI*)(HINTERNET, DWORD, LPVOID, DWORD);
                if (auto set_opt = reinterpret_cast<fn>(::GetProcAddress(h, "InternetSetOptionW"))) {
                    set_opt(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
                    set_opt(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
                }
                ::FreeLibrary(h);
            }
        }
    }

    auto query_system_proxy() -> SystemProxyStatus {
        SystemProxyStatus status;
        status.backend = "wininet";
        HKEY key = nullptr;
        if (::RegOpenKeyExW(HKEY_CURRENT_USER, kInetKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return status;
        status.supported = true;
        DWORD enabled = 0, size = sizeof(enabled);
        if (::RegQueryValueExW(key, L"ProxyEnable", nullptr, nullptr,
                reinterpret_cast<LPBYTE>(&enabled), &size) == ERROR_SUCCESS)
            status.enabled = enabled != 0;
        status.pac_url = read_reg_str(key, L"AutoConfigURL");
        if (!status.pac_url.empty()) status.enabled = true;
        status.bypass = parse_bypass_csv(read_reg_str(key, L"ProxyOverride"));
        auto srv = read_reg_str(key, L"ProxyServer");
        ::RegCloseKey(key);
        auto parse_hp = [](std::string_view s, std::string& h, std::uint16_t& p) {
            auto colon = s.rfind(':');
            if (colon == std::string_view::npos) return;
            unsigned port = 0;
            auto ps = s.substr(colon + 1);
            auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), port);
            if (ec == std::errc{} && end == ps.data() + ps.size() && port <= 65535u) {
                h = std::string(s.substr(0, colon));
                p = static_cast<std::uint16_t>(port);
            }
        };
        if (!srv.empty()) parse_hp(srv, status.http_host, status.http_port);
        return status;
    }

    auto enable_system_proxy(SystemProxyConfig const& cfg) -> std::expected<void, std::string> {
        if (auto ok = validate_system_proxy_config(cfg); !ok) return ok;
        std::lock_guard lock(g_proxy_mu);
        capture_win_snap();
        HKEY key = nullptr;
        if (::RegOpenKeyExW(HKEY_CURRENT_USER, kInetKey, 0, KEY_WRITE, &key) != ERROR_SUCCESS)
            return std::unexpected("failed opening Windows Internet Settings registry key");
        if (!cfg.pac_url.empty()) {
            bool ok = write_reg_str(key, L"AutoConfigURL", cfg.pac_url);
            DWORD off = 0;
            (void)::RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD, reinterpret_cast<BYTE const*>(&off), sizeof(off));
            ::RegCloseKey(key);
            if (!ok) return std::unexpected("failed setting Windows AutoConfigURL");
            notify_wininet();
            return {};
        }
        std::string const host_fmt = (cfg.host.contains(':') && !cfg.host.starts_with('['))
            ? std::format("[{}]", cfg.host) : cfg.host;
        std::string server;
        if (cfg.http_port && cfg.socks_port) {
            server = std::format("http={0}:{1};https={0}:{1};socks={0}:{2}", host_fmt, cfg.http_port, cfg.socks_port);
        } else if (cfg.http_port) {
            server = std::format("{}:{}", host_fmt, cfg.http_port);
        } else {
            server = std::format("socks={}:{}", host_fmt, cfg.socks_port);
        }
        auto bypass = format_windows_bypass(cfg.bypass.empty() ? default_bypass_list() : cfg.bypass);
        DWORD on = 1;
        ::RegDeleteValueW(key, L"AutoConfigURL");
        bool ok = write_reg_str(key, L"ProxyServer", server) && write_reg_str(key, L"ProxyOverride", bypass) &&
            ::RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD, reinterpret_cast<BYTE const*>(&on), sizeof(on)) == ERROR_SUCCESS;
        ::RegCloseKey(key);
        if (!ok) return std::unexpected("failed updating Windows system proxy settings");
        notify_wininet();
        return {};
    }

    auto disable_system_proxy() -> std::expected<void, std::string> {
        std::lock_guard lock(g_proxy_mu);
        HKEY key = nullptr;
        if (::RegOpenKeyExW(HKEY_CURRENT_USER, kInetKey, 0, KEY_WRITE, &key) != ERROR_SUCCESS)
            return std::unexpected("failed opening Windows Internet Settings registry key");
        bool ok = true;
        if (g_win_snap.valid) {
            auto restore_str = [&](wchar_t const* name, bool has, std::string const& v) {
                if (has) return write_reg_str(key, name, v);
                LSTATUS const rc = ::RegDeleteValueW(key, name);
                return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
            };
            ok = restore_str(L"AutoConfigURL", g_win_snap.has_pac, g_win_snap.pac) &&
                 restore_str(L"ProxyServer", g_win_snap.has_srv, g_win_snap.srv) &&
                 restore_str(L"ProxyOverride", g_win_snap.has_ovr, g_win_snap.ovr);
            if (g_win_snap.has_en)
                ok = ok && ::RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD,
                    reinterpret_cast<BYTE const*>(&g_win_snap.en), sizeof(g_win_snap.en)) == ERROR_SUCCESS;
            else
                (void)::RegDeleteValueW(key, L"ProxyEnable");
            g_win_snap = {};
        } else {
            DWORD off = 0;
            ::RegDeleteValueW(key, L"AutoConfigURL");
            ok = ::RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD, reinterpret_cast<BYTE const*>(&off), sizeof(off)) == ERROR_SUCCESS;
        }
        ::RegCloseKey(key);
        if (!ok) return std::unexpected("failed disabling Windows system proxy");
        notify_wininet();
        return {};
    }
}
