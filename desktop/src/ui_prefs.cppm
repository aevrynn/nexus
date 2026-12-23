export module desktop.ui_prefs;

import std;

export namespace desktop {
    struct ShortcutSpec {
        bool ctrl = false;
        bool alt = false;
        bool shift = false;
        std::string key;
    };

    struct UiPrefs {
        std::string theme_preference = "system";
        std::string accent_preset = "sage";
        float window_opacity = 1.0f;
        bool blur_enabled = false;
        bool reduced_motion = false;
        std::string language = "system";
        std::string outbound_mode = "rule";
        float sidebar_width = 196.0f;
        bool sidebar_collapsed = true;
        bool close_to_tray = true;
        bool start_minimized = false;
        bool tray_show_nodes = true;
        bool tray_show_speed = true;
        std::string tray_click_action = "toggle";
        bool tun_elevate_persistent = true;
        std::map<std::string, std::string> shortcuts;
    };

    [[nodiscard]] auto detect_system_locale() -> std::string;
    [[nodiscard]] auto is_known_shortcut_action(std::string_view action) noexcept -> bool;
    [[nodiscard]] auto format_shortcut_spec(ShortcutSpec const& spec) -> std::string;
    [[nodiscard]] auto parse_shortcut_spec(std::string_view text) -> std::optional<ShortcutSpec>;

    [[nodiscard]] auto ui_prefs_to_json(UiPrefs const& prefs) -> std::string;
    [[nodiscard]] auto ui_prefs_from_json(std::string_view text) -> std::expected<UiPrefs, std::string>;
}
