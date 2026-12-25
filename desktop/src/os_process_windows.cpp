module;

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

module desktop.os;

import std;
import desktop.win_utf;

namespace desktop::os {
    namespace {
        struct CloseHandle {
            void operator()(HANDLE handle) const noexcept {
                if (handle != INVALID_HANDLE_VALUE) ::CloseHandle(handle);
            }
        };
        using OwnedHandle = std::unique_ptr<void, CloseHandle>;
        using Clock = std::chrono::steady_clock;

        auto remaining_ms(Clock::time_point deadline) noexcept -> DWORD {
            auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
            return static_cast<DWORD>(std::clamp<std::int64_t>(ms, 0, INFINITE - 1));
        }

        // Restrict inheritance to this command's handles. Concurrent captures
        // must not keep each other's stdout alive after the child exits.
        auto spawn(std::vector<std::string> const& args, HANDLE writer, HANDLE nul, CaptureOutput streams)
            -> OwnedHandle {
            std::wstring cmd;
            for (auto const& arg : args) {
                if (!cmd.empty()) cmd += L' ';
                cmd += win_detail::quote_win_arg(win_detail::utf8_to_wide(arg));
            }
            auto bin = win_detail::utf8_to_wide(args.front());
            SIZE_T bytes = 0;
            ::InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
            if (bytes == 0) return {};
            std::vector<std::byte> storage(bytes);
            auto attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
            if (!::InitializeProcThreadAttributeList(attrs, 1, 0, &bytes)) return {};
            HANDLE inherited[] = {writer, nul};
            STARTUPINFOEXW info{};
            info.StartupInfo.cb = sizeof(info);
            info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            info.StartupInfo.hStdInput = nul;
            info.StartupInfo.hStdOutput = writer;
            info.StartupInfo.hStdError = streams == CaptureOutput::combined ? writer : nul;
            info.lpAttributeList = attrs;
            PROCESS_INFORMATION pi{};
            bool created = ::UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    inherited, sizeof(inherited), nullptr, nullptr) &&
                ::CreateProcessW(bin.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                    CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &info.StartupInfo, &pi);
            DWORD error = ::GetLastError();
            ::DeleteProcThreadAttributeList(attrs);
            if (!created) { ::SetLastError(error); return {}; }
            ::CloseHandle(pi.hThread);
            return OwnedHandle(pi.hProcess);
        }
    }

    auto run_capture_bounded(std::vector<std::string> const& args, std::size_t max_bytes,
        std::chrono::milliseconds timeout, std::string_view timeout_msg, CaptureOutput streams) -> CapturedProcResult {
        if (args.empty() || args.front().empty()) return {false, -1, "empty command"};
        // CreatePipe has no overlapped mode. Only the reader needs it.
        static std::atomic<std::uint64_t> sequence{0};
        auto name = std::format(R"(\\.\pipe\nexus-capture-{}-{})",
            ::GetCurrentProcessId(), sequence.fetch_add(1, std::memory_order_relaxed));
        OwnedHandle reader(::CreateNamedPipeA(name.c_str(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 0, 65536, 0, nullptr));
        if (reader.get() == INVALID_HANDLE_VALUE) return {false, -1, "CreateNamedPipe failed"};
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        OwnedHandle writer(::CreateFileA(name.c_str(), GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, nullptr));
        OwnedHandle nul(::CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr));
        OwnedHandle ready(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!ready || writer.get() == INVALID_HANDLE_VALUE || nul.get() == INVALID_HANDLE_VALUE)
            return {false, -1, "cannot open capture handles"};
        auto process = spawn(args, writer.get(), nul.get(), streams);
        if (!process) return {false, -1, std::format("CreateProcessW failed ({})", ::GetLastError())};
        writer.reset();
        nul.reset();

        auto deadline = Clock::now() + timeout;
        auto abort_child = [&](bool timed_out) -> CapturedProcResult {
            if (::TerminateProcess(process.get(), 1)) ::WaitForSingleObject(process.get(), 2000);
            return {false, -1, timed_out ? std::string(timeout_msg) : "process capture failed"};
        };
        std::string output;
        char buffer[8192];
        for (;;) {
            if (Clock::now() >= deadline) return abort_child(true);
            OVERLAPPED op{};
            op.hEvent = ready.get();
            DWORD count = 0;
            if (!::ReadFile(reader.get(), buffer, sizeof(buffer), &count, &op)) {
                DWORD error = ::GetLastError();
                if (error == ERROR_BROKEN_PIPE) break;
                if (error != ERROR_IO_PENDING) return abort_child(false);
                auto wait = ::WaitForSingleObject(ready.get(), remaining_ms(deadline));
                if (wait != WAIT_OBJECT_0) {
                    ::CancelIoEx(reader.get(), &op);
                    ::GetOverlappedResult(reader.get(), &op, &count, TRUE);
                    return abort_child(wait == WAIT_TIMEOUT);
                }
                if (!::GetOverlappedResult(reader.get(), &op, &count, FALSE)) {
                    if (::GetLastError() == ERROR_BROKEN_PIPE) break;
                    return abort_child(false);
                }
            }
            if (count == 0) break;
            output.append(buffer, std::min<std::size_t>(count, max_bytes - output.size()));
        }
        auto wait = ::WaitForSingleObject(process.get(), remaining_ms(deadline));
        if (wait != WAIT_OBJECT_0) return abort_child(wait == WAIT_TIMEOUT);
        DWORD code = 0;
        if (!::GetExitCodeProcess(process.get(), &code)) return {false, -1, "child status unavailable"};
        return {true, static_cast<int>(code), std::move(output)};
    }
}
