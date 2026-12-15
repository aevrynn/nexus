module;

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

module desktop.window_blur;

import std;

namespace desktop {
    namespace win_abi {
        struct Margins { int left, right, top, bottom; };
        using FnSetAttr = HRESULT (WINAPI*)(HWND, DWORD, void const*, DWORD);
        using FnExtend = HRESULT (WINAPI*)(HWND, Margins const*);
    }

    auto WindowBlurController::release_lib() noexcept -> void { detach(); }

    auto WindowBlurController::move_from(WindowBlurController&& other) noexcept -> void {
        is_active_ = std::exchange(other.is_active_, false);
        backend_ = std::move(other.backend_);
        other.backend_.clear();
        has_synced_ = std::exchange(other.has_synced_, false);
        last_enabled_ = std::exchange(other.last_enabled_, false);
        last_dark_ = std::exchange(other.last_dark_, false);
        last_w_ = std::exchange(other.last_w_, 0);
        last_h_ = std::exchange(other.last_h_, 0);
        lib_ = std::exchange(other.lib_, nullptr);
        primary_handle_ = std::exchange(other.primary_handle_, nullptr);
        secondary_handle_ = std::exchange(other.secondary_handle_, nullptr);
        aux_handle_ = std::exchange(other.aux_handle_, nullptr);
    }

    WindowBlurController::~WindowBlurController() { release_lib(); }

    WindowBlurController::WindowBlurController(WindowBlurController&& other) noexcept {
        move_from(std::move(other));
    }

    auto WindowBlurController::operator=(WindowBlurController&& other) noexcept -> WindowBlurController& {
        if (this != &other) {
            release_lib();
            move_from(std::move(other));
        }
        return *this;
    }

    auto WindowBlurController::attach_wayland(void* wl_display_ptr, void* wl_surface_ptr) -> bool {
        detach();
        (void)wl_display_ptr;
        (void)wl_surface_ptr;
        return false;
    }

    auto WindowBlurController::attach_win32(void* hwnd_ptr) -> bool {
        detach();
        if (!hwnd_ptr) return false;
        HMODULE dwm = ::LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!dwm) return false;
        lib_ = static_cast<void*>(dwm);
        auto set_attr = reinterpret_cast<win_abi::FnSetAttr>(::GetProcAddress(dwm, "DwmSetWindowAttribute"));
        auto extend_frame = reinterpret_cast<win_abi::FnExtend>(::GetProcAddress(dwm, "DwmExtendFrameIntoClientArea"));
        if (!set_attr || !extend_frame) { detach(); return false; }
        primary_handle_ = hwnd_ptr;
        secondary_handle_ = reinterpret_cast<void*>(set_attr);
        aux_handle_ = reinterpret_cast<void*>(extend_frame);
        int probe = 1; // DWMSBT_NONE (requires Win11 22H2+ DWMWA_SYSTEMBACKDROP_TYPE)
        if (FAILED(set_attr(static_cast<HWND>(hwnd_ptr), 38, &probe, sizeof(probe)))) {
            detach();
            return false;
        }
        is_active_ = true;
        backend_ = "DWM Acrylic";
        std::clog << "[nexus-desktop] native blur attached: " << backend_ << '\n';
        return true;
    }

    auto WindowBlurController::sync(bool enabled, int logical_width, int logical_height, bool dark_mode) -> void {
        if (!is_active_) return;
        int lw = std::max(1, logical_width), lh = std::max(1, logical_height);
        if (has_synced_ && enabled == last_enabled_ && (!enabled || (lw == last_w_ && lh == last_h_ && dark_mode == last_dark_))) {
            return;
        }
        has_synced_ = true;
        last_enabled_ = enabled;
        last_dark_ = dark_mode;
        last_w_ = lw;
        last_h_ = lh;

        auto hwnd = static_cast<HWND>(primary_handle_);
        auto set_attr = reinterpret_cast<win_abi::FnSetAttr>(secondary_handle_);
        auto extend_frame = reinterpret_cast<win_abi::FnExtend>(aux_handle_);
        if (hwnd && set_attr && extend_frame) {
            BOOL dark = dark_mode ? TRUE : FALSE;
            (void)set_attr(hwnd, 20, &dark, sizeof(dark));
            int backdrop = enabled ? 3 : 1; // 3=Acrylic, 1=None
            (void)set_attr(hwnd, 38, &backdrop, sizeof(backdrop));
            win_abi::Margins m = enabled ? win_abi::Margins{-1, -1, -1, -1} : win_abi::Margins{0, 0, 0, 0};
            (void)extend_frame(hwnd, &m);
        }
    }

    auto WindowBlurController::detach() -> void {
        if (lib_) {
            ::FreeLibrary(static_cast<HMODULE>(lib_));
            lib_ = nullptr;
        }
        primary_handle_ = nullptr;
        secondary_handle_ = nullptr;
        aux_handle_ = nullptr;
        is_active_ = false;
        has_synced_ = false;
        backend_.clear();
    }
}
