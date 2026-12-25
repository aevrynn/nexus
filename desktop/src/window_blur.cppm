export module desktop.window_blur;

import std;

export namespace desktop {
#ifdef _WIN32
    auto recover_window_position(void* hwnd) noexcept -> void;
#endif

    struct BlurRegionSize {
        int width = 0;
        int height = 0;
    };

    /// Converts physical surface dimensions to rounded logical Wayland coordinates.
    [[nodiscard]] auto compute_logical_blur_size(std::uint32_t physical_width,
                                                 std::uint32_t physical_height,
                                                 float scale_factor) noexcept -> BlurRegionSize {
        if (physical_width == 0 || physical_height == 0) return {};
        float safe_scale = std::isfinite(scale_factor) && scale_factor > 0.25f ? scale_factor : 1.0f;
        // Round outwards so fractional scaling leaves no uncovered edge.
        auto logical = [safe_scale](std::uint32_t pixels) {
            return static_cast<int>(std::clamp(std::ceil(static_cast<double>(pixels) / safe_scale),
                1.0, static_cast<double>(std::numeric_limits<int>::max())));
        };
        return {logical(physical_width), logical(physical_height)};
    }

    /// Native compositor blur activates when blur is enabled and the window background is translucent.
    [[nodiscard]] auto should_enable_native_blur(bool blur_enabled, float window_opacity) noexcept -> bool {
        return blur_enabled && std::isfinite(window_opacity) && window_opacity < 0.995f;
    }

    /// Coordinates platform compositor backdrop blur (Wayland ext_background_effect_v1 / KWin, Win32 DWM).
    class WindowBlurController {
    public:
        WindowBlurController() noexcept = default;
        ~WindowBlurController();

        WindowBlurController(WindowBlurController const&) = delete;
        auto operator=(WindowBlurController const&) -> WindowBlurController& = delete;
        WindowBlurController(WindowBlurController&& other) noexcept;
        auto operator=(WindowBlurController&& other) noexcept -> WindowBlurController&;

        auto attach_wayland(void* wl_display_ptr, void* wl_surface_ptr) -> bool;
        auto attach_win32(void* hwnd_ptr) -> bool;
        auto sync(bool enabled, int logical_width, int logical_height, bool dark_mode) -> void;
        auto detach() -> void;

        [[nodiscard]] auto active() const noexcept -> bool { return is_active_; }

    private:
        auto release_lib() noexcept -> void;
        auto move_from(WindowBlurController&& other) noexcept -> void;

        bool is_active_ = false;
        std::string backend_;
        bool has_synced_ = false;
        bool last_enabled_ = false;
        bool last_dark_ = false;
        int last_w_ = 0;
        int last_h_ = 0;

        // Opaque platform handles (Wayland client/proxies on Linux/BSD, HWND/dwmapi on Win32).
        void* lib_ = nullptr;
        void* primary_handle_ = nullptr;
        void* secondary_handle_ = nullptr;
        void* aux_handle_ = nullptr;
        void* display_wrapper_ = nullptr;
        void* registry_ = nullptr;
        void* compositor_ = nullptr;
        void* ext_mgr_ = nullptr;
        void* ext_surf_ = nullptr;
        void* kwin_mgr_ = nullptr;
        void* kwin_blur_ = nullptr;
        std::uint32_t ext_caps_ = 0;
        bool lib_loaded_ = false;
        std::array<void*, 13> sym_table_{};
    };
}
