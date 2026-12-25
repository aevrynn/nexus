module;

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

module desktop.single_instance;

import std;

namespace desktop {
    namespace {
        void CALLBACK notify(void* context, BOOLEAN) noexcept {
            auto& callback = *static_cast<std::function<void()>*>(context);
            if (callback) callback();
        }
    }

    SingleInstanceGuard::~SingleInstanceGuard() {
        // Drain callbacks before releasing their context and the event being watched.
        if (registration_) ::UnregisterWaitEx(reinterpret_cast<HANDLE>(registration_), INVALID_HANDLE_VALUE);
        if (event_) ::CloseHandle(reinterpret_cast<HANDLE>(event_));
    }

    auto SingleInstanceGuard::acquire(std::string const& app_id, std::function<void()> on_wakeup)
        -> std::unique_ptr<SingleInstanceGuard> {
        if (!valid_app_id(app_id)) return nullptr;
        std::wstring name = L"Local\\" + std::wstring(app_id.begin(), app_id.end());
        auto guard = std::unique_ptr<SingleInstanceGuard>(new SingleInstanceGuard());
        // An auto-reset event remembers a launch that races registration of the first wait.
        auto event = ::CreateEventW(nullptr, FALSE, FALSE, name.c_str());
        if (!event) return nullptr;
        bool const existing = ::GetLastError() == ERROR_ALREADY_EXISTS;
        guard->event_ = reinterpret_cast<std::uintptr_t>(event);
        if (existing) {
            ::SetEvent(event);
            return nullptr;
        }
        guard->callback_ = std::make_unique<std::function<void()>>(std::move(on_wakeup));
        HANDLE registration = nullptr;
        if (!::RegisterWaitForSingleObject(&registration, event, &notify, guard->callback_.get(),
                                           INFINITE, WT_EXECUTEINWAITTHREAD)) return nullptr;
        guard->registration_ = reinterpret_cast<std::uintptr_t>(registration);
        return guard;
    }
}
