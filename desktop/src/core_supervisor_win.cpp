module;

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>
#include <shellapi.h>

module desktop.core_supervisor;

import std;
import platform.core_shutdown;
import desktop.win_utf;

namespace desktop::sup_os {
    namespace {
        auto read_error_excerpt(std::filesystem::path const& path) -> std::string {
            std::ifstream in(path, std::ios::binary);
            if (!in) return {};
            std::string raw(512, '\0');
            in.read(raw.data(), static_cast<std::streamsize>(raw.size()));
            raw.resize(static_cast<std::size_t>(in.gcount()));
            std::string out;
            out.reserve(raw.size());
            bool prev_space = true;
            for (unsigned char ch : raw) {
                if (ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ') {
                    if (!prev_space) { out.push_back(' '); prev_space = true; }
                } else {
                    out.push_back(static_cast<char>(ch));
                    prev_space = false;
                }
            }
            while (!out.empty() && out.back() == ' ') out.pop_back();
            if (out.size() > 220) { out.resize(217); out += "..."; }
            return out;
        }

        auto build_win_cmdline(std::vector<std::wstring> const& args) -> std::wstring {
            std::wstring cmd;
            for (std::size_t i = 0; i < args.size(); ++i) {
                if (i > 0) cmd.push_back(L' ');
                cmd += win_detail::quote_win_arg(args[i]);
            }
            return cmd;
        }

        auto format_win_exit_error(std::filesystem::path const& log_path, DWORD code) -> std::string {
            if (auto excerpt = read_error_excerpt(log_path); !excerpt.empty()) return excerpt;
            return std::format("exit code {}", code);
        }

        auto query_win_private_bytes(HANDLE proc) noexcept -> std::uint64_t {
            if (!proc) return 0;
            PROCESS_MEMORY_COUNTERS_EX pmc{};
            pmc.cb = sizeof(pmc);
            return ::K32GetProcessMemoryInfo(proc, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))
                ? static_cast<std::uint64_t>(pmc.PrivateUsage) : 0;
        }

        auto start_elevated_win(
            std::filesystem::path const& binary,
            std::filesystem::path const& config_path,
            std::filesystem::path const& workdir,
            bool has_dir,
            std::filesystem::path const& log_path) -> ChildLaunchResult {
            ChildLaunchResult out{};
            std::wstring params;
            if (has_dir) {
                params += L"-D ";
                params += win_detail::quote_win_arg(workdir.wstring());
                params += L" ";
            }
            params += L"run --config ";
            params += win_detail::quote_win_arg(config_path.wstring());

            std::wstring const bin_w = binary.wstring();
            std::wstring const dir_w = has_dir ? workdir.wstring() : std::wstring{};

            SHELLEXECUTEINFOW sei{};
            sei.cbSize = sizeof(sei);
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
            sei.lpVerb = L"runas";
            sei.lpFile = bin_w.c_str();
            sei.lpParameters = params.c_str();
            sei.lpDirectory = has_dir ? dir_w.c_str() : nullptr;
            sei.nShow = SW_HIDE;

            if (!::ShellExecuteExW(&sei)) {
                DWORD err = ::GetLastError();
                if (err == ERROR_CANCELLED) {
                    out.cancelled = true;
                    out.error = "UAC session elevation cancelled";
                } else {
                    out.error = std::format("ShellExecuteExW failed ({})", err);
                }
                return out;
            }
            if (!sei.hProcess) {
                out.error = "ShellExecuteExW did not return a process handle";
                return out;
            }
            if (::WaitForSingleObject(sei.hProcess, 250) == WAIT_OBJECT_0) {
                DWORD code = 1;
                ::GetExitCodeProcess(sei.hProcess, &code);
                ::CloseHandle(sei.hProcess);
                out.error = format_win_exit_error(log_path, code);
                return out;
            }
            out.ok = true;
            out.handle.process_handle = reinterpret_cast<std::uintptr_t>(sei.hProcess);
            out.handle.elevated_session = true;
            return out;
        }

        auto spawn_unprivileged_win(
            std::filesystem::path const& binary,
            std::filesystem::path const& config_path,
            std::filesystem::path const& workdir,
            bool has_dir,
            std::filesystem::path const& log_path) -> ChildLaunchResult {
            ChildLaunchResult out{};
            std::vector<std::wstring> args{binary.wstring()};
            if (has_dir) { args.push_back(L"-D"); args.push_back(workdir.wstring()); }
            args.push_back(L"run");
            args.push_back(L"--config");
            args.push_back(config_path.wstring());

            SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
            HANDLE log_handle = ::CreateFileW(log_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                              &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            if (log_handle != INVALID_HANDLE_VALUE) {
                si.dwFlags = STARTF_USESTDHANDLES;
                si.hStdInput = INVALID_HANDLE_VALUE;
                si.hStdOutput = log_handle;
                si.hStdError = log_handle;
            }
            auto cmd = build_win_cmdline(args);
            PROCESS_INFORMATION pi{};
            BOOL created = ::CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, log_handle != INVALID_HANDLE_VALUE ? TRUE : FALSE,
                                            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP, nullptr, nullptr, &si, &pi);
            if (log_handle != INVALID_HANDLE_VALUE) ::CloseHandle(log_handle);
            if (!created) { out.error = std::format("CreateProcessW failed ({})", ::GetLastError()); return out; }
            ::CloseHandle(pi.hThread);
            HANDLE job_h = ::CreateJobObjectW(nullptr, nullptr);
            if (job_h) {
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
                jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if (!::SetInformationJobObject(job_h, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)) ||
                    !::AssignProcessToJobObject(job_h, pi.hProcess)) {
                    ::CloseHandle(job_h);
                    job_h = nullptr;
                }
            }
            if (::WaitForSingleObject(pi.hProcess, 200) == WAIT_OBJECT_0) {
                DWORD code = 1;
                ::GetExitCodeProcess(pi.hProcess, &code);
                ::CloseHandle(pi.hProcess);
                if (job_h) ::CloseHandle(job_h);
                out.error = format_win_exit_error(log_path, code);
                return out;
            }
            out.ok = true;
            out.handle.process_handle = reinterpret_cast<std::uintptr_t>(pi.hProcess);
            out.handle.job_handle = reinterpret_cast<std::uintptr_t>(job_h);
            return out;
        }
    }

    auto query_self_pid() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(::GetCurrentProcessId()); }
    auto query_self_memory_bytes() noexcept -> std::uint64_t { return query_win_private_bytes(::GetCurrentProcess()); }

    auto has_live_child(ChildHandle const& h) noexcept -> bool {
        return h.process_handle != 0 || h.job_handle != 0;
    }

    auto poll_child_running(ChildHandle& h, std::filesystem::path const& startup_log, std::string& out_error) noexcept -> bool {
        HANDLE proc = reinterpret_cast<HANDLE>(h.process_handle);
        if (!proc) return false;
        DWORD code = 0;
        if (::GetExitCodeProcess(proc, &code) && code == STILL_ACTIVE) return true;
        ::CloseHandle(proc);
        h.process_handle = 0;
        if (h.job_handle) {
            ::CloseHandle(reinterpret_cast<HANDLE>(h.job_handle));
            h.job_handle = 0;
        }
        h.elevated_session = false;
        try { out_error = format_win_exit_error(startup_log, code); } catch (...) {}
        return false;
    }

    auto child_process_id(ChildHandle const& h) noexcept -> std::uint64_t {
        HANDLE proc = reinterpret_cast<HANDLE>(h.process_handle);
        return proc ? static_cast<std::uint64_t>(::GetProcessId(proc)) : 0;
    }

    auto child_memory_bytes(ChildHandle const& h) noexcept -> std::uint64_t {
        HANDLE proc = reinterpret_cast<HANDLE>(h.process_handle);
        return proc ? query_win_private_bytes(proc) : 0;
    }

    auto launch_child(
        std::filesystem::path const& binary,
        std::filesystem::path const& config_path,
        std::filesystem::path const& workdir,
        bool has_dir,
        std::filesystem::path const& log_path,
        bool elevate_session) -> ChildLaunchResult {
        if (elevate_session) return start_elevated_win(binary, config_path, workdir, has_dir, log_path);
        return spawn_unprivileged_win(binary, config_path, workdir, has_dir, log_path);
    }

    auto stop_child(ChildHandle const& h) -> std::string {
        HANDLE target = reinterpret_cast<HANDLE>(h.process_handle);
        HANDLE job_h = reinterpret_cast<HANDLE>(h.job_handle);
        if (!target) {
            if (job_h) ::CloseHandle(job_h);
            return {};
        }
        std::string err;
        auto ev_name = L"Local\\nexus-stop-" + std::to_wstring(::GetProcessId(target));
        if (HANDLE ev = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_name.c_str())) {
            ::SetEvent(ev);
            ::CloseHandle(ev);
            (void)::WaitForSingleObject(target, platform::core_shutdown::timeout_ms);
        }
        bool exited = (::WaitForSingleObject(target, 0) == WAIT_OBJECT_0);
        if (!exited) {
            if (::TerminateProcess(target, 0)) {
                (void)::WaitForSingleObject(target, 1000);
                exited = (::WaitForSingleObject(target, 0) == WAIT_OBJECT_0);
            } else {
                DWORD term_err = ::GetLastError();
                if (h.elevated_session && term_err == ERROR_ACCESS_DENIED) {
                    err = "Elevated core process could not be terminated from standard user (access denied)";
                } else {
                    err = std::format("TerminateProcess failed ({})", term_err);
                }
            }
        }
        ::CloseHandle(target);
        if (job_h) ::CloseHandle(job_h);
        return exited ? std::string{} : err;
    }
}
