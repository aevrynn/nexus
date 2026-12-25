module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsvc.h>

export module platform.windows_service_wait;

export namespace platform::windows_service {
    [[nodiscard]] auto wait_for_state(SC_HANDLE service, DWORD target, DWORD timeout_ms) noexcept -> bool;
    [[nodiscard]] auto stop_and_wait(SC_HANDLE service, DWORD timeout_ms) noexcept -> bool;
}

module :private;

namespace platform::windows_service {
    static auto CALLBACK notify(DWORD, void* event) noexcept -> void {
        (void)::SetEvent(event);
    }

    // The SCM does not expose a waitable service handle. Subscribe before
    // rechecking the state so a transition between query and wait is never lost.
    auto wait_for_state(SC_HANDLE service, DWORD target, DWORD timeout_ms) noexcept -> bool {
        SERVICE_STATUS status{};
        if (!::QueryServiceStatus(service, &status)) return false;
        if (status.dwCurrentState == target) return true;
        if (!timeout_ms || (target == SERVICE_RUNNING && status.dwCurrentState == SERVICE_STOPPED)) return false;

        auto const start = ::GetTickCount64();
        // The Windows SDK declares the functions but provides no import library.
        auto library = ::LoadLibraryExW(L"sechost.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!library) return false;
        auto subscribe = reinterpret_cast<decltype(&::SubscribeServiceChangeNotifications)>(
            ::GetProcAddress(library, "SubscribeServiceChangeNotifications"));
        auto unsubscribe = reinterpret_cast<decltype(&::UnsubscribeServiceChangeNotifications)>(
            ::GetProcAddress(library, "UnsubscribeServiceChangeNotifications"));
        HANDLE event = ::CreateEventW(nullptr, FALSE, FALSE, nullptr);
        PSC_NOTIFICATION_REGISTRATION subscription = nullptr;
        bool reached = false;
        if (event && subscribe && unsubscribe &&
            subscribe(service, SC_EVENT_STATUS_CHANGE, &notify, event, &subscription) == ERROR_SUCCESS) {
            while (::QueryServiceStatus(service, &status)) {
                if (status.dwCurrentState == target) { reached = true; break; }
                if (target == SERVICE_RUNNING && status.dwCurrentState == SERVICE_STOPPED) break;
                auto const elapsed = ::GetTickCount64() - start;
                if (elapsed >= timeout_ms) break;
                auto const result = ::WaitForSingleObject(event, timeout_ms - static_cast<DWORD>(elapsed));
                if (result != WAIT_OBJECT_0 && result != WAIT_TIMEOUT) break;
            }
            // Unsubscribe drains callbacks before the event is closed.
            unsubscribe(subscription);
        }
        if (event) ::CloseHandle(event);
        ::FreeLibrary(library);
        return reached;
    }

    auto stop_and_wait(SC_HANDLE service, DWORD timeout_ms) noexcept -> bool {
        SERVICE_STATUS status{};
        if (!::QueryServiceStatus(service, &status)) return false;
        if (status.dwCurrentState == SERVICE_STOPPED) return true;
        if (status.dwCurrentState != SERVICE_STOP_PENDING &&
            !::ControlService(service, SERVICE_CONTROL_STOP, &status)) {
            auto const error = ::GetLastError();
            if (error == ERROR_SERVICE_NOT_ACTIVE) return true;
            if (error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL || !::QueryServiceStatus(service, &status) ||
                (status.dwCurrentState != SERVICE_STOP_PENDING && status.dwCurrentState != SERVICE_STOPPED))
                return false;
        }
        return wait_for_state(service, SERVICE_STOPPED, timeout_ms);
    }
}
