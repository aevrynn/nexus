module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

module cli.proxy_control_wake;
import std;
import cli.proxy_run_state;

namespace cli::run_detail {
    namespace {
        std::atomic<HANDLE> console_stop{nullptr};

        // Windows runs the console callback on a dedicated OS thread. Give it
        // its own handle, so cleanup cannot recycle it during SetEvent.
        BOOL WINAPI console_interrupt(DWORD type) noexcept {
            if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT) return FALSE;
            if (auto handle = console_stop.exchange(nullptr, std::memory_order_acq_rel)) {
                ::SetEvent(handle);
                ::CloseHandle(handle);
            }
            return TRUE;
        }

        void CALLBACK stop_foreground_fetch(void*, BOOLEAN) noexcept { cli::request_proxy_stop(); }
    }

    auto SignalStopBridge::arm() noexcept -> bool {
        if (wait_) return true;
        auto handle = event_.emplace().native_handle();
        if (!handle || !::RegisterWaitForSingleObject(&wait_, handle, stop_foreground_fetch,
                nullptr, INFINITE, WT_EXECUTEONLYONCE)) return false;
        HANDLE copy = nullptr;
        auto process = ::GetCurrentProcess();
        if (::DuplicateHandle(process, handle, process, &copy, EVENT_MODIFY_STATE, FALSE, 0)) {
            console_stop.store(copy, std::memory_order_release);
            console_handler_ = ::SetConsoleCtrlHandler(console_interrupt, TRUE) != FALSE;
        }
        return true;
    }

    SignalStopBridge::~SignalStopBridge() {
        if (!wait_) return;
        if (console_handler_) ::SetConsoleCtrlHandler(console_interrupt, FALSE);
        if (auto handle = console_stop.exchange(nullptr, std::memory_order_acq_rel)) ::CloseHandle(handle);
        ::UnregisterWaitEx(wait_, INVALID_HANDLE_VALUE);
    }

    auto ControlEventBridge::wait_idle(std::chrono::milliseconds wait) noexcept -> void {
        wait_proxy_wakeup(wait);
    }
}
