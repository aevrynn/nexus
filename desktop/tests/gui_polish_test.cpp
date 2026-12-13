import std;
import desktop.http_control;
import desktop.paths;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.ui_prefs;
import desktop.workspace_models;
import desktop.workspace_store;

#include "../src/flagship_helpers.hpp"
#include "../src/speed_wave.hpp"
#include "../src/workspace_ui_helpers.hpp"
#include "../src/workspace_form_builders.hpp"

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto test_traffic_scale_and_offline_spectrum() -> void {
        expect(std::abs(desktop_ui_helpers::compute_traffic_scale(500.0, 1000.0) - 0.5f) < 1e-4f,
            "compute_traffic_scale computes linear relative ratio");
        expect(std::abs(desktop_ui_helpers::compute_traffic_scale(1500.0, 1000.0) - 1.0f) < 1e-4f,
            "compute_traffic_scale clamps above 1.0");
        expect(desktop_ui_helpers::compute_traffic_scale(0.0, 1000.0) == 0.0f &&
               desktop_ui_helpers::compute_traffic_scale(100.0, 0.0) == 0.0f &&
               desktop_ui_helpers::compute_traffic_scale(-5.0, 100.0) == 0.0f &&
               desktop_ui_helpers::compute_traffic_scale(std::numeric_limits<double>::quiet_NaN(), 100.0) == 0.0f,
            "compute_traffic_scale handles zero, negative, and NaN safely");

        std::vector<desktop_ui_helpers::LatencySample> samples = {
            {42, false},
            {150, false},
            {260, false},
            {0, true},
            {-1, false}, // untested ignored
        };
        auto spec = desktop_ui_helpers::compute_latency_spectrum(samples);
        expect(spec.has_data && spec.p50_ms == 150 && spec.max_ms == 260,
            "offline spectrum computes odd median P50=150 and max=260 while ignoring untested");
        expect(std::abs(spec.fast_ratio - 0.25f) < 1e-4f &&
               std::abs(spec.good_ratio - 0.25f) < 1e-4f &&
               std::abs(spec.mid_ratio - 0.25f) < 1e-4f &&
               std::abs(spec.timeout_ratio - 0.25f) < 1e-4f,
            "offline spectrum buckets fast/good/mid/timeout cleanly");

        std::vector<desktop_ui_helpers::LatencySample> untested = {{-1, false}, {-1, false}};
        expect(!desktop_ui_helpers::compute_latency_spectrum(untested).has_data,
            "all-untested group produces has_data=false");
    }

    auto test_explain_rule_index_and_probe_domain() -> void {
        auto e1 = desktop_ui_helpers::parse_explain_summary("route=rule:3 outbound=proxy\n");
        expect(e1.rule_index == 2 && e1.outbound == "proxy",
            "parse_explain_summary maps 1-based route=rule:3 to 0-based index 2");

        auto e2 = desktop_ui_helpers::parse_explain_summary("matched-rule: rule=5\ntarget: HK-01\n");
        expect(e2.rule_index == 4 && e2.outbound == "HK-01",
            "parse_explain_summary maps 1-based rule=5 to 0-based index 4");

        auto e3 = desktop_ui_helpers::parse_explain_summary("matched-rule: geosite-cn\noutbound: direct\n");
        expect(e3.rule_index == -1 && e3.rule == "geosite-cn",
            "non-numeric matched-rule leaves rule_index at -1");

        expect(desktop_ui_helpers::extract_rule_probe_domain("domain:API.GitHub.com") == "api.github.com",
            "extract_rule_probe_domain strips domain: prefix and lowercases");
        expect(desktop_ui_helpers::extract_rule_probe_domain("suffix:.example.org, foo.bar") == "example.org",
            "extract_rule_probe_domain strips suffix:. and returns first valid domain");
        expect(desktop_ui_helpers::extract_rule_probe_domain("1.1.1.1/32, 10.0.0.1").empty(),
            "extract_rule_probe_domain rejects IPv4/CIDR");
        expect(desktop_ui_helpers::extract_rule_probe_domain("regex:^ads\\..*").empty(),
            "extract_rule_probe_domain rejects regex rules");
        expect(desktop_ui_helpers::extract_rule_probe_domain("geosite:cn").empty(),
            "extract_rule_probe_domain rejects geosite rules");
        expect(desktop_ui_helpers::extract_rule_probe_domain("*.example.com").empty(),
            "extract_rule_probe_domain rejects wildcard patterns");
    }

    auto test_shortcuts_prefs_persistence() -> void {
        expect(desktop::is_known_shortcut_action("command-palette") &&
               desktop::is_known_shortcut_action("tab-settings") &&
               !desktop::is_known_shortcut_action("unknown-action"),
            "is_known_shortcut_action validates canonical 13 action IDs");

        auto p1 = desktop::parse_shortcut_spec("Ctrl+Shift+p");
        expect(p1 && p1->ctrl && !p1->alt && p1->shift && p1->key == "p",
            "parse_shortcut_spec parses Ctrl+Shift+p");
        expect(desktop::format_shortcut_spec(*p1) == "Ctrl+Shift+P",
            "format_shortcut_spec formats canonical uppercase single-letter shortcut");

        auto p_sp = desktop::parse_shortcut_spec("Alt+Space");
        expect(p_sp && !p_sp->ctrl && p_sp->alt && p_sp->key == " ",
            "parse_shortcut_spec parses Alt+Space");
        expect(desktop::format_shortcut_spec(*p_sp) == "Alt+Space",
            "format_shortcut_spec formats Alt+Space");

        auto p_empty = desktop::parse_shortcut_spec("");
        expect(p_empty && p_empty->key.empty(),
            "empty shortcut string parses as valid unbound spec");
        expect(!desktop::parse_shortcut_spec("k").has_value(),
            "unmodified key shortcut rejected");

        desktop::UiPrefs in{};
        in.shortcuts["command-palette"] = "Ctrl+Shift+P";
        in.shortcuts["open-rules"] = ""; // explicitly unbound
        in.shortcuts["tab-logs"] = "Alt+Space";
        in.shortcuts["unknown-key"] = "Ctrl+Z";
        auto json = desktop::ui_prefs_to_json(in);
        auto out_exp = desktop::ui_prefs_from_json(json);
        expect(out_exp.has_value(), "UiPrefs with shortcuts round-trips JSON");
        auto const& sc = out_exp->shortcuts;
        expect(sc.contains("command-palette") && sc.at("command-palette") == "Ctrl+Shift+P",
            "bound shortcut persisted cleanly");
        expect(sc.contains("open-rules") && sc.at("open-rules").empty(),
            "explicitly unbound shortcut preserved as empty string");
        expect(sc.contains("tab-logs") && sc.at("tab-logs") == "Alt+Space",
            "named Space shortcut persisted cleanly");
        expect(!sc.contains("unknown-key"),
            "unknown shortcut action sanitized out");

        auto raw_bad = desktop::ui_prefs_from_json(R"({"shortcuts":{"command-palette":"k","reload-config":"Ctrl+Alt+R"}})");
        expect(raw_bad.has_value() && !raw_bad->shortcuts.contains("command-palette") &&
               raw_bad->shortcuts.at("reload-config") == "Ctrl+Alt+R",
            "invalid shortcut entries are ignored while valid entries load");
    }

    auto test_sanitized_path_errors_and_overrides() -> void {
        auto empty_save = desktop::save_path_overrides({}, {});
        expect(!empty_save.has_value() && !empty_save.error().contains("paths.json"),
            "empty save_path_overrides error avoids exposing internal paths.json filename");

        desktop::DesktopPaths bad_paths{};
        bad_paths.config_dir = "relative/cfg";
        bad_paths.data_dir = "/tmp/nexus-data";
        bad_paths.cache_dir = "/tmp/nexus-cache";
        bad_paths.log_dir = "/tmp/nexus-logs";
        auto v_cfg = desktop::validate_desktop_paths(bad_paths, false);
        expect(!v_cfg.has_value() && !v_cfg.error().contains("config_dir") && v_cfg.error().contains("Config directory"),
            "validate_desktop_paths uses friendly Config directory label");

        bad_paths.config_dir = "/tmp/nexus-cfg";
        bad_paths.cache_dir = "/tmp/nexus-data/cache";
        auto v_overlap = desktop::validate_desktop_paths(bad_paths, false);
        expect(!v_overlap.has_value() && !v_overlap.error().contains("cache_dir") && !v_overlap.error().contains("data_dir"),
            "overlap error avoids raw cache_dir/data_dir field names");

        auto tmp_dir = std::filesystem::temp_directory_path() / "nexus-r2-polish-paths-test";
        std::error_code ec;
        std::filesystem::remove_all(tmp_dir, ec);
        std::filesystem::create_directories(tmp_dir, ec);
        auto ov_file = tmp_dir / "paths.json";
        desktop::DesktopPathOverrides ov{};
        ov.config_dir = "/tmp/nexus-custom-cfg";
        ov.cache_dir = "/tmp/nexus-custom-cache";
        ov.data_dir = "/tmp/nexus-custom-data";
        ov.log_dir = "/tmp/nexus-custom-logs";
        auto saved = desktop::save_path_overrides(ov_file, ov);
        expect(saved.has_value(), "save_path_overrides succeeds for all 4 dir overrides");
        auto loaded = desktop::load_path_overrides(ov_file);
        expect(loaded.config_dir == ov.config_dir && loaded.cache_dir == ov.cache_dir &&
               loaded.data_dir == ov.data_dir && loaded.log_dir == ov.log_dir,
            "load_path_overrides round-trips config_dir and cache_dir alongside data/log");

        desktop::PathResolveEnv env{};
        env.platform = desktop::DesktopPlatform::linux_os;
        env.home_dir = "/tmp/fake-home";
        auto resolved = desktop::resolve_desktop_paths(env, loaded);
        expect(resolved.config_dir == std::filesystem::path(ov.config_dir) &&
               resolved.cache_dir == std::filesystem::path(ov.cache_dir),
            "resolve_desktop_paths applies config_dir and cache_dir overrides");
        std::filesystem::remove_all(tmp_dir, ec);
    }

    auto test_round3_gui_polish_invariants() -> void {
        // 1. components.endpoints health parsed & reflected in runtime_has_degraded_component
        auto m = desktop::parse_status_metrics_json(
            R"({"active_sessions":1,"components":{"listeners":{"state":"running","healthy":true,"count":1},"dns":{"state":"running","healthy":true,"count":1},"tun":{"state":"disabled","healthy":true,"count":0},"endpoints":{"state":"degraded","healthy":false,"count":2,"detail":"wg0 down"}}})");
        expect(m.has_value() && m->components.has_components && !m->components.endpoints.healthy && m->components.endpoints.count == 2,
            "parse_status_metrics_json parses components.endpoints");
        expect(desktop_ui_helpers::runtime_has_degraded_component(m->components),
            "runtime_has_degraded_component detects degraded endpoints");

        // 2. parse_outbounds_json extracts member protocol & kind
        auto grps = desktop::parse_outbounds_json(
            R"({"groups":[{"name":"proxy","mode":"selector","selected":"hk-1","members":[{"name":"hk-1","state":"up","protocol":"vless","kind":"outbound","latency_ms":42},{"name":"wg-0","state":"down","type":"wireguard","kind":"endpoint"}]}]})");
        expect(grps.size() == 1 && grps[0].members.size() == 2, "parse_outbounds_json parses 2 members");
        expect(grps[0].members[0].protocol == "vless" && grps[0].members[0].kind == "outbound", "member 0 protocol/kind parsed");
        expect(grps[0].members[1].protocol == "wireguard" && grps[0].members[1].kind == "endpoint", "member 1 type/kind parsed");
        expect(desktop_ui_helpers::is_timeout_member_state(grps[0].members[1].state), "down state classified as timeout/failed");

        // 3. DualWavePaths.has_signal distinguishes idle zeros from live traffic
        std::vector<double> idle(60, 0.0);
        auto w0 = desktop_ui_helpers::build_dual_speed_wave_paths(idle, idle, 60, 8.0, 560.0, 172.0);
        expect(!w0.has_signal, "idle 60-slot samples report has_signal=false");
        std::vector<double> active = idle;
        active.back() = 128.0;
        auto w1 = desktop_ui_helpers::build_dual_speed_wave_paths(active, idle, 60, 8.0, 560.0, 172.0);
        expect(w1.has_signal, "non-zero samples report has_signal=true");

        // 4. Custom-node edit rejection uses Subscription terminology (never Group/分组)
        desktop::OutboundItem custom{};
        custom.id = "ob-c1"; custom.kind = "custom_kdl"; custom.custom_kdl = "outbound \"ob-c1\" {}";
        custom.node.protocol = "openvpn-client"; custom.node.server = "1.2.3.4"; custom.node.port = 1194;
        desktop_ui_helpers::OutboundFormDraft changed{};
        changed.proto = "openvpn-client"; changed.host = "5.6.7.8"; changed.port = "1194";
        std::unordered_set<std::string> ids{"ob-c1"};
        auto err_zh = desktop_ui_helpers::apply_outbound_form_edit(custom, changed, ids, 1, false);
        expect(!err_zh && err_zh.error().contains("订阅") && !err_zh.error().contains("分组"),
            "ZH custom node edit error uses 订阅 and forbids 分组");
        auto err_en = desktop_ui_helpers::apply_outbound_form_edit(custom, changed, ids, 1, true);
        expect(!err_en && err_en.error().contains("subscription") && !err_en.error().contains("group"),
            "EN custom node edit error uses subscription and forbids group");
    }
}

auto main() -> int {
    try {
        test_traffic_scale_and_offline_spectrum();
        test_explain_rule_index_and_probe_domain();
        test_shortcuts_prefs_persistence();
        test_sanitized_path_errors_and_overrides();
        test_round3_gui_polish_invariants();
        std::println("nexus-desktop-r2-gui-polish-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
