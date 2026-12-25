module;

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

module desktop.single_instance;

import std;

namespace desktop {
    struct SingleInstanceGuard::State {
        HANDLE event = nullptr;
        HANDLE registration = nullptr;
        std::function<void()> on_wakeup;

        static void CALLBACK notify(void* context, BOOLEAN) noexcept {
            auto& self = *static_cast<State*>(context);
            if (self.on_wakeup) self.on_wakeup();
        }

        ~State() {
            // Drain callbacks before releasing the UI delegate and the event it watches.
            if (registration) ::UnregisterWaitEx(registration, INVALID_HANDLE_VALUE);
            if (event) ::CloseHandle(event);
        }
    };

    SingleInstanceGuard::SingleInstanceGuard() : state_(std::make_unique<State>()) {}
    SingleInstanceGuard::~SingleInstanceGuard() = default;
    SingleInstanceGuard::SingleInstanceGuard(SingleInstanceGuard&&) noexcept = default;
    auto SingleInstanceGuard::operator=(SingleInstanceGuard&&) noexcept -> SingleInstanceGuard& = default;

    auto SingleInstanceGuard::acquire(std::string const& app_id, std::function<void()> on_wakeup)
        -> std::unique_ptr<SingleInstanceGuard> {
        if (!valid_app_id(app_id)) return nullptr;
        std::wstring name = L"Local\\" + std::wstring(app_id.begin(), app_id.end());
        auto guard = std::unique_ptr<SingleInstanceGuard>(new SingleInstanceGuard());
        auto& state = *guard->state_;
        // An auto-reset event elects the owner and remembers a launch that races registration.
        state.event = ::CreateEventW(nullptr, FALSE, FALSE, name.c_str());
        if (!state.event) return nullptr;
        if (::GetLastError() == ERROR_ALREADY_EXISTS) {
            ::SetEvent(state.event);
            return nullptr;
        }
        state.on_wakeup = std::move(on_wakeup);
        if (!::RegisterWaitForSingleObject(&state.registration, state.event, &State::notify,
                                           &state, INFINITE, WT_EXECUTEINWAITTHREAD)) {
            return nullptr;
        }
        return guard;
    }
}
