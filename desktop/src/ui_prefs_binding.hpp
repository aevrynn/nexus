// Slint UI preference & custom keyboard shortcut persistence bindings included by ui_binding_helpers.hpp.
#pragma once

namespace desktop_ui_helpers {
    inline auto shortcut_spec_to_slint(desktop::ShortcutSpec const& s) -> nexus_ui::KeyBinding {
        return {s.ctrl, s.alt, s.shift, slint::SharedString(s.key)};
    }

    inline auto slint_binding_to_spec(nexus_ui::KeyBinding const& b) -> desktop::ShortcutSpec {
        return {b.ctrl, b.alt, b.shift, std::string(b.key)};
    }

    inline auto apply_shortcuts_prefs_to_ui(nexus_ui::AppWindow& ui, std::map<std::string, std::string> const& map) -> void {
        if (map.empty()) return;
        auto const& sc = ui.global<nexus_ui::Shortcuts>();
        auto load = [&](std::string_view key, auto setter) {
            if (auto it = map.find(std::string(key)); it != map.end()) {
                if (auto parsed = desktop::parse_shortcut_spec(it->second)) {
                    setter(shortcut_spec_to_slint(*parsed));
                }
            }
        };
        load("command-palette", [&](auto b) { sc.set_command_palette(b); });
        load("toggle-sidebar", [&](auto b) { sc.set_toggle_sidebar(b); });
        load("reload-config", [&](auto b) { sc.set_reload_config(b); });
        load("open-rules", [&](auto b) { sc.set_open_rules(b); });
        load("quit-app", [&](auto b) { sc.set_quit_app(b); });
        load("tab-overview", [&](auto b) { sc.set_tab_overview(b); });
        load("tab-profiles", [&](auto b) { sc.set_tab_profiles(b); });
        load("tab-groups", [&](auto b) { sc.set_tab_groups(b); });
        load("tab-routing", [&](auto b) { sc.set_tab_routing(b); });
        load("tab-dns-host", [&](auto b) { sc.set_tab_dns_host(b); });
        load("tab-connections", [&](auto b) { sc.set_tab_connections(b); });
        load("tab-logs", [&](auto b) { sc.set_tab_logs(b); });
        load("tab-settings", [&](auto b) { sc.set_tab_settings(b); });
    }

    inline auto capture_shortcuts_prefs_from_ui(nexus_ui::AppWindow const& ui) -> std::map<std::string, std::string> {
        auto const& sc = ui.global<nexus_ui::Shortcuts>();
        std::map<std::string, std::string> out;
        auto save = [&](std::string_view key, nexus_ui::KeyBinding const& b) {
            out.emplace(std::string(key), desktop::format_shortcut_spec(slint_binding_to_spec(b)));
        };
        save("command-palette", sc.get_command_palette());
        save("toggle-sidebar", sc.get_toggle_sidebar());
        save("reload-config", sc.get_reload_config());
        save("open-rules", sc.get_open_rules());
        save("quit-app", sc.get_quit_app());
        save("tab-overview", sc.get_tab_overview());
        save("tab-profiles", sc.get_tab_profiles());
        save("tab-groups", sc.get_tab_groups());
        save("tab-routing", sc.get_tab_routing());
        save("tab-dns-host", sc.get_tab_dns_host());
        save("tab-connections", sc.get_tab_connections());
        save("tab-logs", sc.get_tab_logs());
        save("tab-settings", sc.get_tab_settings());
        return out;
    }

    inline auto apply_prefs_to_ui(nexus_ui::AppWindow& ui, desktop::UiPrefs const& p, std::string const& sys_locale) -> void {
        auto const& i18n = ui.global<nexus_ui::I18n>();
        i18n.set_system_locale(slint::SharedString(sys_locale));
        i18n.set_preference(
            p.language == "zh-cn" ? nexus_ui::LanguagePreference::ZhCn
            : p.language == "en-us" ? nexus_ui::LanguagePreference::EnUs
            : nexus_ui::LanguagePreference::System);

        auto const& theme = ui.global<nexus_ui::Theme>();
        theme.invoke_apply_preference(
            p.theme_preference == "paper" ? nexus_ui::ThemePreference::Paper
            : p.theme_preference == "obsidian" ? nexus_ui::ThemePreference::Obsidian
            : p.theme_preference == "amber" ? nexus_ui::ThemePreference::Amber
            : nexus_ui::ThemePreference::System);
        theme.set_accent_preset(
            p.accent_preset == "ocean" ? nexus_ui::AccentPreset::Ocean
            : p.accent_preset == "emerald" ? nexus_ui::AccentPreset::Emerald
            : p.accent_preset == "violet" ? nexus_ui::AccentPreset::Violet
            : p.accent_preset == "amber" ? nexus_ui::AccentPreset::Amber
            : p.accent_preset == "rose" ? nexus_ui::AccentPreset::Rose
            : nexus_ui::AccentPreset::Sage);
        theme.set_blur_enabled(p.blur_enabled);
        ui.global<nexus_ui::Motion>().set_reduced(p.reduced_motion);
        theme.set_window_opacity(std::clamp(p.window_opacity, 0.40f, 1.0f));

        ui.set_outbound_mode(slint::SharedString(p.outbound_mode));
        ui.set_sidebar_width(p.sidebar_width);
        ui.set_sidebar_collapsed(p.sidebar_collapsed);
        ui.set_close_to_tray(p.close_to_tray);
        ui.set_start_minimized(p.start_minimized);
        ui.set_tray_show_nodes(p.tray_show_nodes);
        ui.set_tray_show_speed(p.tray_show_speed);
        ui.set_tray_click_action(slint::SharedString(p.tray_click_action));
        ui.set_tun_elevate_persistent(p.tun_elevate_persistent);
        apply_shortcuts_prefs_to_ui(ui, p.shortcuts);
    }

    inline auto capture_prefs_from_ui(nexus_ui::AppWindow const& ui) -> desktop::UiPrefs {
        desktop::UiPrefs p{};
        auto lang = ui.global<nexus_ui::I18n>().get_preference();
        p.language = lang == nexus_ui::LanguagePreference::ZhCn ? "zh-cn"
            : lang == nexus_ui::LanguagePreference::EnUs ? "en-us" : "system";
        auto const& theme = ui.global<nexus_ui::Theme>();
        auto pref = theme.get_preference();
        p.theme_preference = pref == nexus_ui::ThemePreference::Paper ? "paper"
            : pref == nexus_ui::ThemePreference::Obsidian ? "obsidian"
            : pref == nexus_ui::ThemePreference::Amber ? "amber" : "system";
        auto accent = theme.get_accent_preset();
        p.accent_preset = accent == nexus_ui::AccentPreset::Ocean ? "ocean"
            : accent == nexus_ui::AccentPreset::Emerald ? "emerald"
            : accent == nexus_ui::AccentPreset::Violet ? "violet"
            : accent == nexus_ui::AccentPreset::Amber ? "amber"
            : accent == nexus_ui::AccentPreset::Rose ? "rose" : "sage";
        p.blur_enabled = theme.get_blur_enabled();
        p.reduced_motion = ui.global<nexus_ui::Motion>().get_reduced();
        p.window_opacity = std::clamp(theme.get_window_opacity(), 0.40f, 1.0f);
        p.outbound_mode = std::string(ui.get_outbound_mode());
        p.sidebar_width = ui.get_sidebar_width();
        p.sidebar_collapsed = ui.get_sidebar_collapsed();
        p.close_to_tray = ui.get_close_to_tray();
        p.start_minimized = ui.get_start_minimized();
        p.tray_show_nodes = ui.get_tray_show_nodes();
        p.tray_show_speed = ui.get_tray_show_speed();
        p.tray_click_action = std::string(ui.get_tray_click_action());
        p.tun_elevate_persistent = ui.get_tun_elevate_persistent();
        p.shortcuts = capture_shortcuts_prefs_from_ui(ui);
        return p;
    }
}
