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
#include <shellapi.h>
#include <shlobj.h>
#include "../../include/nexus/detail/windows_service_wait.hpp"

#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif

module desktop.tun_helper_protocol;

import std;

#include "win_utf_detail.hpp"
#include "tun_helper_win_impl.hpp"

namespace desktop {
    namespace {
        auto win_pipe_overlapped_wait(
            HANDLE pipe, OVERLAPPED& ov, HANDLE ev, BOOL initial_ok, DWORD timeout_ms, DWORD& n) -> bool {
            if (initial_ok) return true;
            if (::GetLastError() != ERROR_IO_PENDING) { n = 0; return false; }
            if (::WaitForSingleObject(ev, timeout_ms) == WAIT_OBJECT_0) {
                if (::GetOverlappedResult(pipe, &ov, &n, FALSE)) return true;
                n = 0;
                return false;
            }
            (void)::CancelIoEx(pipe, &ov);
            (void)::GetOverlappedResult(pipe, &ov, &n, TRUE);
            n = 0;
            return false;
        }
    }

    auto tun_helper_rpc(TunHelperCommand cmd, int timeout_ms) -> TunHelperReply {
        TunHelperReply err{};
        DWORD const io_timeout = static_cast<DWORD>(std::max(250, timeout_ms));
        auto const pipe_w = win_detail::utf8_to_wide(kWinTunHelperPipeName);
        HANDLE pipe = INVALID_HANDLE_VALUE;
        for (int attempt = 0; attempt < 5; ++attempt) {
            pipe = ::CreateFileW(
                pipe_w.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
            if (pipe != INVALID_HANDLE_VALUE) break;
            DWORD open_err = ::GetLastError();
            if (open_err == ERROR_PIPE_BUSY) {
                (void)::WaitNamedPipeW(pipe_w.c_str(), static_cast<DWORD>(std::max(200, timeout_ms / 5)));
                continue;
            }
            err.detail = std::format("helper pipe unavailable ({})", open_err);
            return err;
        }
        if (pipe == INVALID_HANDLE_VALUE) { err.detail = "helper pipe busy"; return err; }

        PSID owner_sid = nullptr;
        PSECURITY_DESCRIPTOR sec_desc = nullptr;
        bool const owner_ok = (::GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                                                 &owner_sid, nullptr, nullptr, nullptr, &sec_desc) == ERROR_SUCCESS)
                           && owner_sid != nullptr
                           && (::IsWellKnownSid(owner_sid, WinLocalSystemSid) || ::IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid));
        if (sec_desc) ::LocalFree(sec_desc);
        if (!owner_ok) {
            ::CloseHandle(pipe);
            err.detail = "helper pipe owner is not SYSTEM or Administrators";
            return err;
        }

        HANDLE ev = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ev) { ::CloseHandle(pipe); err.detail = "CreateEventW failed"; return err; }

        std::string req(format_tun_helper_request(cmd));
        req.push_back('\n');
        OVERLAPPED ov{};
        ov.hEvent = ev;
        DWORD written = 0;
        if (!win_pipe_overlapped_wait(pipe, ov, ev, ::WriteFile(pipe, req.data(), static_cast<DWORD>(req.size()), &written, &ov), io_timeout, written) ||
            written != req.size()) {
            err.detail = "helper pipe write failed or timed out";
            ::CloseHandle(ev);
            ::CloseHandle(pipe);
            return err;
        }
        std::string resp;
        char buf[256];
        while (resp.size() < kTunHelperMaxReplyBytes) {
            ::ResetEvent(ev);
            ov = {};
            ov.hEvent = ev;
            DWORD read_n = 0;
            if (!win_pipe_overlapped_wait(pipe, ov, ev, ::ReadFile(pipe, buf, sizeof(buf), &read_n, &ov), io_timeout, read_n) || read_n == 0) break;
            resp.append(buf, read_n);
            if (resp.contains('\n')) break;
        }
        ::CloseHandle(ev);
        ::CloseHandle(pipe);
        return parse_tun_helper_reply(resp);
    }
}
