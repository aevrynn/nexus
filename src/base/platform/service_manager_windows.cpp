module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

module platform.service_manager;
import std;

namespace platform {
    namespace {
        auto write_text_file(std::filesystem::path const& path, std::string_view text)
            -> std::expected<void, std::string> {
            std::error_code ec;
            if (!path.parent_path().empty()) {
                std::filesystem::create_directories(path.parent_path(), ec);
                if (ec) return std::unexpected("failed creating directory: " + ec.message());
            }
            std::ofstream out(path, std::ios::out | std::ios::trunc);
            if (!out) return std::unexpected("failed opening service file for write: " + path.string());
            out.write(text.data(), static_cast<std::streamsize>(text.size()));
            out.close();
            return out ? std::expected<void, std::string>{}
                       : std::unexpected("failed writing service file: " + path.string());
        }

        auto to_wide(std::string_view text) -> std::wstring {
            if (text.empty()) return {};
            int len = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
            if (len <= 0) return {};
            std::wstring out(static_cast<std::size_t>(len), L'\0');
            ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), len);
            return out;
        }
    }

    auto install_service(ServiceSpec const& spec, std::string const& output_dir_override, bool dry_run)
        -> std::expected<std::string, std::string> {
        auto cmd = render_windows_service_command(spec);
        if (!cmd) return std::unexpected(cmd.error());
        if (dry_run) return *cmd;
        if (!output_dir_override.empty()) {
            auto dest = std::filesystem::path(output_dir_override) / (spec.name + ".service-cmd.txt");
            if (auto ok = write_text_file(dest, *cmd); !ok) return std::unexpected(ok.error());
            return dest.string();
        }
        SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
        if (!scm) return std::unexpected("OpenSCManagerW failed (Administrator privileges required)");
        auto wname = to_wide(spec.name), wdesc = to_wide(spec.description), wcmd = to_wide(*cmd);
        SC_HANDLE svc = ::CreateServiceW(scm, wname.c_str(), wdesc.c_str(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, wcmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!svc) {
            DWORD err = ::GetLastError();
            ::CloseServiceHandle(scm);
            return std::unexpected(std::format("CreateServiceW failed (error={})", err));
        }
        ::CloseServiceHandle(svc);
        ::CloseServiceHandle(scm);
        return spec.name;
    }

    auto uninstall_service(std::string const& name, bool, bool dry_run, std::string const& output_dir_override)
        -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name}, false); !ok) return ok;
        if (dry_run) return {};
        if (!output_dir_override.empty()) {
            std::error_code ec;
            std::filesystem::remove(std::filesystem::path(output_dir_override) / (name + ".service-cmd.txt"), ec);
            return {};
        }
        SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return std::unexpected("OpenSCManagerW failed");
        auto wname = to_wide(name);
        SC_HANDLE svc = ::OpenServiceW(scm, wname.c_str(), DELETE);
        if (!svc) {
            ::CloseServiceHandle(scm);
            return std::unexpected("service not found");
        }
        BOOL deleted = ::DeleteService(svc);
        ::CloseServiceHandle(svc);
        ::CloseServiceHandle(scm);
        return deleted ? std::expected<void, std::string>{} : std::unexpected("DeleteService failed");
    }

    auto control_service(std::string const& name, std::string_view action, bool) -> std::expected<void, std::string> {
        if (action != "start" && action != "stop" && action != "restart")
            return std::unexpected("unsupported service action: " + std::string(action));
        if (auto ok = validate_service_spec({.name = name}, false); !ok) return ok;
        SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return std::unexpected("OpenSCManagerW failed");
        auto wname = to_wide(name);
        DWORD const access = action == "start"
            ? (SERVICE_START | SERVICE_QUERY_STATUS)
            : (SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS);
        SC_HANDLE svc = ::OpenServiceW(scm, wname.c_str(), access);
        if (!svc) {
            ::CloseServiceHandle(scm);
            return std::unexpected("service not found");
        }
        bool ok = true;
        SERVICE_STATUS st{};
        if (action == "stop" || action == "restart") {
            if (!::ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
                DWORD const err = ::GetLastError();
                if (err != ERROR_SERVICE_NOT_ACTIVE) ok = false;
            } else if (action == "restart") {
                auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
                while (::QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED &&
                       std::chrono::steady_clock::now() < deadline) {
                    ::Sleep(50);
                }
                if (st.dwCurrentState != SERVICE_STOPPED) ok = false;
            }
        }
        if (ok && (action == "start" || action == "restart")) ok = ::StartServiceW(svc, 0, nullptr) != 0;
        ::CloseServiceHandle(svc);
        ::CloseServiceHandle(scm);
        return ok ? std::expected<void, std::string>{} : std::unexpected("service control operation failed");
    }

    auto query_service_status(std::string const& name, bool) -> ServiceStatus {
        ServiceStatus out{.unit_path = name, .backend = "windows-scm"};
        SC_HANDLE scm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return out;
        auto wname = to_wide(name);
        if (SC_HANDLE svc = ::OpenServiceW(scm, wname.c_str(), SERVICE_QUERY_STATUS)) {
            out.installed = true;
            SERVICE_STATUS ss{};
            if (::QueryServiceStatus(svc, &ss)) {
                out.state = ss.dwCurrentState == SERVICE_RUNNING ? ServiceState::running
                    : ss.dwCurrentState == SERVICE_STOPPED ? ServiceState::stopped : ServiceState::unknown;
            }
            ::CloseServiceHandle(svc);
        }
        ::CloseServiceHandle(scm);
        return out;
    }
}
