module desktop.ui_prefs;

import std;
import desktop.mini_json;
import desktop.os;

namespace desktop {
    namespace {
        auto trim_str(std::string_view sv) -> std::string_view {
            while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
            while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
            return sv;
        }

        auto normalize_locale_tag(std::string_view raw) -> std::string {
            auto dot = raw.find('.');
            if (dot != std::string_view::npos) raw = raw.substr(0, dot);
            auto at = raw.find('@');
            if (at != std::string_view::npos) raw = raw.substr(0, at);
            std::string low;
            for (unsigned char ch : trim_str(raw)) {
                low.push_back(ch == '_' ? '-' : static_cast<char>(std::tolower(ch)));
            }
            if (low.starts_with("en")) return "en-US";
            if (low.starts_with("zh")) return "zh-CN";
            return "en-US";
        }

        auto normalize_theme_pref(std::string_view raw) -> std::string {
            if (raw == "obsidian" || raw == "paper" || raw == "amber") return std::string(raw);
            return "system";
        }

        constexpr std::string_view kKeyUp = "\xEF\x9C\x80";
        constexpr std::string_view kKeyDown = "\xEF\x9C\x81";
        constexpr std::string_view kKeyLeft = "\xEF\x9C\x82";
        constexpr std::string_view kKeyRight = "\xEF\x9C\x83";

        constexpr std::array<std::string_view, 13> kShortcutActions = {
            "command-palette", "toggle-sidebar", "reload-config", "open-rules", "quit-app",
            "tab-overview", "tab-profiles", "tab-groups", "tab-routing", "tab-dns-host",
            "tab-connections", "tab-logs", "tab-settings",
        };
    }

    auto is_known_shortcut_action(std::string_view action) noexcept -> bool {
        return std::ranges::find(kShortcutActions, action) != kShortcutActions.end();
    }

    auto format_shortcut_spec(ShortcutSpec const& spec) -> std::string {
        if (spec.key.empty()) return {};
        if (!spec.ctrl && !spec.alt) return {};
        std::string key_tok;
        if (spec.key == " ") key_tok = "Space";
        else if (spec.key == "\n") key_tok = "Enter";
        else if (spec.key == "\t") key_tok = "Tab";
        else if (spec.key == kKeyUp) key_tok = "Up";
        else if (spec.key == kKeyDown) key_tok = "Down";
        else if (spec.key == kKeyLeft) key_tok = "Left";
        else if (spec.key == kKeyRight) key_tok = "Right";
        else if (spec.key.size() == 1) {
            unsigned char c = static_cast<unsigned char>(spec.key[0]);
            if (c < 0x21 || c > 0x7e || c == '+') return {};
            key_tok.push_back(static_cast<char>(std::toupper(c)));
        } else {
            return {};
        }
        std::string out;
        if (spec.ctrl) out += "Ctrl+";
        if (spec.alt) out += "Alt+";
        if (spec.shift) out += "Shift+";
        out += key_tok;
        return out;
    }

    auto parse_shortcut_spec(std::string_view text) -> std::optional<ShortcutSpec> {
        auto sv = trim_str(text);
        if (sv.empty()) return ShortcutSpec{};
        ShortcutSpec spec{};
        std::string key_part;
        std::size_t pos = 0;
        while (pos <= sv.size()) {
            auto plus = sv.find('+', pos);
            auto tok = trim_str(plus == std::string_view::npos ? sv.substr(pos) : sv.substr(pos, plus - pos));
            if (tok.empty()) return std::nullopt;
            std::string low;
            low.reserve(tok.size());
            for (unsigned char c : tok) low.push_back(static_cast<char>(std::tolower(c)));
            bool const is_last = (plus == std::string_view::npos);
            if (!is_last) {
                if (low == "ctrl" || low == "control" || low == "cmd" || low == "meta") spec.ctrl = true;
                else if (low == "alt" || low == "option") spec.alt = true;
                else if (low == "shift") spec.shift = true;
                else return std::nullopt;
            } else {
                if (low == "space") key_part = " ";
                else if (low == "enter" || low == "return") key_part = "\n";
                else if (low == "tab") key_part = "\t";
                else if (low == "up") key_part = std::string(kKeyUp);
                else if (low == "down") key_part = std::string(kKeyDown);
                else if (low == "left") key_part = std::string(kKeyLeft);
                else if (low == "right") key_part = std::string(kKeyRight);
                else if (tok.size() == 1) {
                    unsigned char c = static_cast<unsigned char>(tok[0]);
                    if (c < 0x21 || c > 0x7e) return std::nullopt;
                    key_part.push_back(static_cast<char>(std::tolower(c)));
                } else {
                    return std::nullopt;
                }
            }
            if (is_last) break;
            pos = plus + 1;
        }
        if (key_part.empty() || (!spec.ctrl && !spec.alt)) return std::nullopt;
        spec.key = std::move(key_part);
        return spec;
    }

    auto detect_system_locale() -> std::string {
        if (auto raw = os::detect_system_locale_raw(); !raw.empty()) return normalize_locale_tag(raw);
        return "en-US";
    }

    auto ui_prefs_to_json(UiPrefs const& prefs) -> std::string {
        std::string_view click_action = (prefs.tray_click_action == "toggle" ||
            prefs.tray_click_action == "show" || prefs.tray_click_action == "toggle_proxy")
            ? std::string_view(prefs.tray_click_action) : std::string_view("toggle");
        JsonObject root{
            {"theme", normalize_theme_pref(prefs.theme_preference)},
            {"accent", prefs.accent_preset},
            {"window_opacity", static_cast<double>(std::clamp(prefs.window_opacity, 0.40f, 1.0f))},
            {"blur_enabled", prefs.blur_enabled},
            {"reduced_motion", prefs.reduced_motion},
            {"language", prefs.language},
            {"outbound_mode", prefs.outbound_mode},
            {"sidebar_width", static_cast<double>(std::clamp(prefs.sidebar_width, 148.0f, 240.0f))},
            {"sidebar_collapsed", prefs.sidebar_collapsed},
            {"close_to_tray", prefs.close_to_tray},
            {"start_minimized", prefs.start_minimized},
            {"tray_show_nodes", prefs.tray_show_nodes},
            {"tray_show_speed", prefs.tray_show_speed},
            {"tray_click_action", std::string(click_action)},
            {"tun_elevate_persistent", prefs.tun_elevate_persistent},
        };
        if (!prefs.shortcuts.empty()) {
            JsonObject sc;
            for (auto const& [act, raw] : prefs.shortcuts) {
                if (!is_known_shortcut_action(act)) continue;
                if (auto parsed = parse_shortcut_spec(raw)) {
                    sc.emplace_back(act, format_shortcut_spec(*parsed));
                }
            }
            if (!sc.empty()) root.emplace_back("shortcuts", JsonValue(std::move(sc)));
        }
        return json_stringify(JsonValue(std::move(root)), false);
    }

    auto ui_prefs_from_json(std::string_view text) -> std::expected<UiPrefs, std::string> {
        auto parsed = json_parse(text);
        if (!parsed) return std::unexpected(parsed.error());
        if (!parsed->is_object()) return std::unexpected("ui_prefs JSON must be an object");
        auto const& o = std::get<JsonObject>(parsed->data);
        auto get_f = [&](std::string_view k, float fb, float lo, float hi) -> float {
            if (auto const* v = json_find(o, k)) {
                double d = fb;
                if (std::holds_alternative<double>(v->data)) d = std::get<double>(v->data);
                else if (std::holds_alternative<std::int64_t>(v->data)) d = static_cast<double>(std::get<std::int64_t>(v->data));
                if (std::isfinite(d)) return std::clamp(static_cast<float>(d), lo, hi);
            }
            return fb;
        };
        UiPrefs p{};
        auto th = json_get_string(o, "theme", "system");
        p.theme_preference = normalize_theme_pref(th);
        auto ac = json_get_string(o, "accent", "sage");
        if (ac == "sage" || ac == "ocean" || ac == "emerald" || ac == "violet" || ac == "amber" || ac == "rose") p.accent_preset = std::move(ac);
        p.window_opacity = get_f("window_opacity", p.window_opacity, 0.40f, 1.0f);
        p.blur_enabled = json_get_bool(o, "blur_enabled", p.blur_enabled);
        p.reduced_motion = json_get_bool(o, "reduced_motion", p.reduced_motion);
        auto lg = json_get_string(o, "language", "system");
        if (lg == "system" || lg == "zh-cn" || lg == "en-us") p.language = std::move(lg);
        auto om = json_get_string(o, "outbound_mode", "rule");
        if (om == "rule" || om == "global" || om == "direct") p.outbound_mode = std::move(om);
        p.sidebar_width = get_f("sidebar_width", p.sidebar_width, 148.0f, 240.0f);
        p.sidebar_collapsed = json_get_bool(o, "sidebar_collapsed", p.sidebar_collapsed);
        p.close_to_tray = json_get_bool(o, "close_to_tray", p.close_to_tray);
        p.start_minimized = json_get_bool(o, "start_minimized", p.start_minimized);
        p.tray_show_nodes = json_get_bool(o, "tray_show_nodes", p.tray_show_nodes);
        p.tray_show_speed = json_get_bool(o, "tray_show_speed", p.tray_show_speed);
        auto tc = json_get_string(o, "tray_click_action", "toggle");
        p.tray_click_action = (tc == "toggle" || tc == "show" || tc == "toggle_proxy") ? std::move(tc) : std::string("toggle");
        p.tun_elevate_persistent = json_get_bool(o, "tun_elevate_persistent", p.tun_elevate_persistent);
        if (auto const* sc_v = json_find(o, "shortcuts"); sc_v && sc_v->is_object()) {
            for (auto const& [act, val] : std::get<JsonObject>(sc_v->data)) {
                if (!is_known_shortcut_action(act)) continue;
                if (!std::holds_alternative<std::string>(val.data)) continue;
                auto const& raw = std::get<std::string>(val.data);
                if (auto parsed = parse_shortcut_spec(raw)) {
                    p.shortcuts[act] = format_shortcut_spec(*parsed);
                }
            }
        }
        return p;
    }
}
