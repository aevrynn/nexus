#ifndef _WIN32
#include <cstdlib>
#include <sys/stat.h>
#include <unistd.h>
#endif

import std;
import desktop.http_control;
import desktop.paths;
import desktop.regex_filter;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.tun_privilege;
import desktop.ui_actions;
import desktop.ui_prefs;
import desktop.ui_presentation;
import desktop.workspace_edit;
import desktop.workspace_models;
import desktop.workspace_store;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto test_member_order() -> void {
        struct Row {
            std::string_view name, display_name, proto_badge, state;
            int latency_ms;
            bool pinned;
        };
        std::vector<Row> rows{
            {"us", "New York", "H2", "healthy", 10, false},
            {"hk", "香港", "WG", "unknown", -1, true},
            {"ca", "new york", "SS", "healthy", 10, false},
            {"au", "", "SS", "timeout", 0, false},
            {"jp", "Tokyo", "SS", "down", 80, true},
        };
        desktop_ui_helpers::MemberOrder order;
        auto check = [&](std::vector<std::size_t> want) {
            order.rebuild(rows);
            expect(order.indices == want, "pinned order, stable ties and member filters");
        };
        check({1, 4, 0, 2, 3});
        order.sort = "name"; check({4, 1, 3, 0, 2});
        order.sort = "latency"; check({4, 1, 0, 2, 3});
        order.hide_timeout = true; check({4, 1, 0, 2});
        order.query = "ss"; check({4, 2});
        order.pinned_only = true; check({4});
        order.query = "香港"; check({1});
        order.query = "healthy"; check({});
        order.pinned_only = false; check({0, 2});
        order.query.clear(); rows.clear(); check({});
    }

    auto test_clipboard_import() -> void {
        using namespace desktop_ui_helpers;
        using Kind = ClipboardImport::Kind;
        expect(prepare_clipboard_import(" \t\n", 0).kind == Kind::empty, "empty clipboard");
        expect(prepare_clipboard_import(" nexus://bundle\n", 0).kind == Kind::bundle, "share bundle");
        expect(prepare_clipboard_import("client\nremote host.test 1194\n", 0).kind == Kind::ovpn, "OpenVPN config");
        expect(prepare_clipboard_import(" https://host.test/feed \n", 0).text == "https://host.test/feed",
               "trim subscription URL");
        auto links = prepare_clipboard_import("bad\nssh://u:p@a.test:22#Same\nssh://u:p@b.test:22#Same\n", 0);
        expect(links.kind == Kind::links && links.outbounds.size() == 2, "skip invalid lines");
        desktop::WorkspaceDocument doc;
        for (auto id : {"ob-same", "ob-same-3"}) {
            doc.outbounds.emplace_back().id = id;
        }
        append_share_outbounds(doc, std::move(links.outbounds));
        expect(doc.outbounds.size() == 4 && doc.outbounds[2].id == "ob-same-2" && doc.outbounds[3].id == "ob-same-4",
               "resolve names against the latest workspace and the current batch");
        expect(doc.outbounds[3].tag == desktop::make_outbound_tag("ob-same-4"), "retag only after resolving a collision");
        expect(desktop::sanitize_workspace_id(std::string(65536, '-') + "A/B.") == "a-b", "long leading separators");
        auto prefix = std::string(47, 'a');
        expect(desktop::sanitize_workspace_id(prefix + "----") == prefix &&
               desktop::sanitize_workspace_id(prefix + "----b") == prefix + "-", "trim before truncating workspace IDs");
    }

    auto test_workspace_labels_and_targets() -> void {
        auto doc = desktop::make_default_workspace();
        doc.outbounds = {
            {.id = "ob-a", .tag = "a", .name = "上海"},
            {.id = "ob-b", .tag = "b", .name = "Tokyo"},
            {.id = "ob-c", .tag = "c", .name = "上海"},
            {.id = "ob-d", .tag = "d", .name = "上海"},
        };
        desktop::OutboundLabels labels;
        labels.refresh(doc.outbounds);
        expect(labels.label("c", "上海") == "2 · 上海" && labels.label(doc.outbounds[0]) == "1 · 上海" &&
            labels.label("d", "上海") == "3 · 上海", "ordinals follow workspace order, not lookup order");
        expect(labels.label("b", "Tokyo") == "Tokyo" && labels.label("unknown", "上海") == "上海",
            "use original names for unique and unmanaged outbounds");
        expect(doc.outbounds[2].name == "上海" && desktop::resolve_target_id_by_tag(doc, "c") == "ob-c",
            "presentation leaves stored names and selector IDs intact");
        {
            desktop::WorkspaceTargetIndex targets(doc);
            for (auto ref : {"ob-a", "a", "ob-b", "c", "d", "grp_proxy", "proxy", "DIRECT", "Block", "reject", "missing", ""}) {
                auto target = targets.resolve(ref);
                expect(target.tag() == desktop::resolve_target_tag(doc, ref), "indexed tag agrees with workspace");
                expect(target.outbound == desktop::find_outbound(doc, ref), "indexed outbound agrees with workspace");
                for (bool en : {false, true}) {
                    expect(target.label(en, labels) == desktop::resolve_display_name(doc, ref, en, &labels),
                        "picker and indexed labels agree");
                }
            }
            expect(targets.resolve("ob-c").outbound == targets.resolve("c").outbound &&
                targets.resolve("c").label(true, labels) == "2 · 上海", "tag and ID resolve to the same entry");
            expect(targets.resolve("proxy").group == &doc.groups.front() && !targets.resolve("missing").found(),
                "group references stay distinct from missing targets");
        }
        doc.outbounds[1].name = "1 · 上海";
        labels.refresh(doc.outbounds);
        expect(labels.label(doc.outbounds[0]) == "2 · 上海" && labels.label(doc.outbounds[1]) == "1 · 上海",
            "numbered labels cannot shadow an existing name");
        doc.outbounds.pop_back();
        doc.outbounds[2].name = "Osaka";
        labels.refresh(doc.outbounds);
        expect(labels.label(doc.outbounds[0]) == "上海" && labels.label(doc.outbounds[2]) == "Osaka" &&
            labels.label("d", "removed") == "removed", "rename and removal clear obsolete ordinals");
    }

    auto test_outbound_library() -> void {
        auto doc = desktop::make_default_workspace();
        doc.subscriptions.push_back({.id = "feed"});
        doc.outbounds = {
            {.id = "a", .node = {.protocol = "shadowsocks", .server = "a.example", .port = 443}},
            {.id = "b", .subscription_id = "manual", .node = {.protocol = "tailscale"}},
            {.id = "c", .subscription_id = "feed", .node = {.protocol = "openvpn-server"}},
            {.id = "d", .subscription_id = "missing", .node = {.protocol = "masque-server"}},
        };
        using Rows = std::vector<std::size_t>;
        expect(desktop::outbound_scope(doc, "all") == Rows{0, 1, 2, 3}, "all follows workspace order");
        expect(desktop::outbound_scope(doc, "manual") == Rows{0, 1, 3}, "manual scope includes retired subscriptions");
        expect(desktop::outbound_scope(doc, "endpoints") == Rows{1, 2, 3} && desktop::outbound_scope(doc, "feed") == Rows{2},
            "endpoint and subscription scopes");
        auto badge = desktop::outbound_protocol_badge(doc.outbounds[0]);
        auto host = desktop::outbound_endpoint(doc.outbounds[0]);
        expect(badge == "SS" && host == "a.example:443", "library badge and host");
        for (auto q : {"", "上海", "ss", "a.example:44", "上海 ss", "relay"})
            expect(desktop::matches_outbound(q, "上海", badge, host, "Relay"), "search names, badges, endpoints and detours");
        expect(!desktop::matches_outbound("tokyo", "上海", badge, host, "Relay"), "skip unrelated outbounds");
    }

    auto test_offline_group_members() -> void {
        desktop::TelemetryStoreData samples{.entries = {
            {.profile_id = "a", .delay_ms = -1}, {.profile_id = "b", .delay_ms = 0}, {.profile_id = "a", .delay_ms = 23},
        }};
        auto delays = samples.delay_index();
        expect(delays.size() == 2 && delays.at("a") == 23 && delays.at("b") == 0,
            "the latest sample wins without discarding a timeout");
        auto doc = desktop::make_default_workspace();
        doc.outbounds = {
            {.id = "a", .name = "East"},
            {.id = "b", .name = "west", .subscription_id = "manual"},
            {.id = "c", .name = "EAst 2", .subscription_id = "feed"},
            {.id = "d", .name = "east backup", .subscription_id = "feed"},
            {.id = "e", .name = "East 3", .subscription_id = "other"},
        };
        auto& group = doc.groups.front();
        group.static_members = {"", group.id, "b", "b"};
        group.filters = {
            {.subscription_id = "manual"},
            {.subscription_id = "feed", .include_regex = "^east", .exclude_regex = "backup$"},
            {.subscription_id = "*", .include_regex = "west"},
        };
        auto ids = desktop::resolve_group_members_offline(doc, group);
        expect(ids == std::vector<std::string_view>{"b", "a", "c"},
            "preserve static order and remove duplicate, empty, self and excluded entries");
        expect(ids[0].data() == group.static_members[2].data() && ids[1].data() == doc.outbounds[0].id.data(),
            "member IDs borrow the workspace, not temporary match results");
        group.filters.clear();
        group.static_members.clear();
        expect(desktop::resolve_group_members_offline(doc, group).empty(), "empty group stays empty");
        desktop::FilterMatcher counted("^(hk|jp)-[0-9]{2,3}$");
        expect(counted.valid() && counted.matches("HK-001") && counted.matches("JP-20") && !counted.matches("JP-2"),
            "the same compiled filter matches multiple outbounds");
        expect(!desktop::FilterMatcher("(?i)").valid() && !desktop::FilterMatcher("[unclosed").valid(),
            "incomplete filters do not publish partial automata");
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
        constexpr std::string_view draft = R"(
inbounds { mixed "local" { listen "127.0.0.1:1081"; authentication "none"; }; }
outbounds { direct "香港 A = 1"; block; }
routing { rules { - domain "example.com" action="route" to="香港 A = 1"; }; final "香港 A = 1"; }
)";
        auto hit = desktop_ui_helpers::explain_rule("config.kdl", "local", "tcp", "example.com:443", {}, draft, true);
        expect(hit && hit->rule_index == 0 && hit->rule == "Rule #1" && hit->outbound == "香港 A = 1",
            "typed diagnosis preserves outbound names and reports the matched rule without DNS");
        auto miss = desktop_ui_helpers::explain_rule("config.kdl", "local", "tcp", "other.org:443", {}, draft, false);
        expect(miss && miss->rule_index == -1 && miss->rule == "默认规则", "default route has no rule index");
        expect(!desktop_ui_helpers::explain_rule("config.kdl", "local", "tcp", "example.com:443", "--oneline", draft, true),
            "CLI flags are not accepted as route metadata");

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
        std::vector<double> stale(70, 0.0);
        stale.front() = 100.0;
        stale.back() = std::numeric_limits<double>::infinity();
        auto flat = desktop_ui_helpers::build_dual_speed_wave_paths(stale, idle, 60);
        expect(!flat.has_signal && flat.rx_line.empty() && flat.tx_line.empty(), "expired and invalid samples stay idle");
        auto upload = desktop_ui_helpers::build_dual_speed_wave_paths(idle, active, 60);
        expect(upload.has_signal && !upload.tx_line.empty(), "upload alone wakes the chart");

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

        // 5. Control-plane parity: /v1/endpoints (Tailscale needs_login/auth_url), Snell v6 version, PQ/FinalMask URI, interactive Tailscale form
        auto eps = desktop::parse_endpoints_json(
            R"({"endpoints":[{"name":"ts-main","display_name":"Tailscale","type":"tailscale","state":"needs_login","needs_login":true,"auth_url":"https://login.tailscale.com/a/abc123","system":true,"interface_name":"ts0","peers":2,"addresses":["100.64.0.2/32"]}]})");
        expect(eps.size() == 1 && eps[0].needs_login && eps[0].auth_url == "https://login.tailscale.com/a/abc123"
            && eps[0].has_system && eps[0].system && eps[0].interface_name == "ts0" && eps[0].peers == 2
            && eps[0].addresses.size() == 1,
            "parse_endpoints_json extracts Tailscale needs_login, auth_url, system, interface_name, peers, addresses");

        auto snell_grps = desktop::parse_outbounds_json(
            R"({"groups":[{"name":"proxy","mode":"selector","selected":"sn6","members":[{"name":"sn6","state":"up","protocol":"snell","version":6,"system":false,"interface_name":"tun0","latency_ms":19}]}]})");
        expect(snell_grps.size() == 1 && snell_grps[0].members.size() == 1
            && snell_grps[0].members[0].version == 6 && snell_grps[0].members[0].has_system
            && !snell_grps[0].members[0].system && snell_grps[0].members[0].interface_name == "tun0",
            "parse_outbounds_json preserves Snell version, system, and interface_name");

        auto pq = desktop::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=example.com&pbk=PUBKEY&sid=0102&pqv=MLDSA65KEY&encryption=mlkem768x25519plus.native.0rtt&finalmask=http&finalmask-param=cdn.example.com#pq-node");
        expect(pq.has_value() && pq->vless_encryption == "mlkem768x25519plus.native.0rtt"
            && pq->reality_mldsa65_verify == "MLDSA65KEY"
            && pq->finalmask_type == "http" && pq->finalmask_param == "cdn.example.com",
            "parse_share_link preserves VLESS PQ encryption, ML-DSA-65 pqv, and FinalMask");
        desktop::OutboundItem pq_item{};
        desktop_ui_helpers::populate_outbound_from_parsed_share_link(pq_item, *pq);
        expect(pq_item.node.encryption == "mlkem768x25519plus.native.0rtt"
            && pq_item.node.tls.reality_mldsa65_verify == "MLDSA65KEY"
            && pq_item.node.extra.finalmask_type == "http" && pq_item.node.extra.finalmask_param == "cdn.example.com",
            "populate_outbound_from_parsed_share_link preserves PQ, ML-DSA-65, and FinalMask");

        desktop_ui_helpers::OutboundFormDraft ts_draft{};
        ts_draft.proto = "tailscale"; ts_draft.tag = "ts-interactive"; ts_draft.detour_target = "ob-upstream";
        std::unordered_set<std::string> empty_ids{};
        auto ts_item = desktop_ui_helpers::build_outbound_from_form(ts_draft, empty_ids, 0);
        expect(ts_item.has_value() && ts_item->detour_target == "ob-upstream",
            "Tailscale form allows interactive login without auth key and preserves detour_target");
    }

    auto test_regex_filter_linear_time_and_privileged_path() -> void {
        // P1 #1: Bounded Thompson NFA prevents UI-thread ReDoS on catastrophic backtracking patterns.
        desktop::FilterMatcher redos("(a+)+b");
        expect(redos.valid(), "pathological pattern compiles in Thompson NFA");
        std::string evil(5000, 'a');
        auto t0 = std::chrono::steady_clock::now();
        expect(!redos.matches(evil), "ReDoS input rejected in linear time");
        auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        expect(elapsed_ms < 250, "linear-time NFA finishes well under 250ms");

        desktop::FilterMatcher icase("(?i)hk|香港|jp-[0-9]+");
        expect(icase.valid() && icase.matches("HK-Edge") && icase.matches("高速香港节点") &&
               icase.matches("JP-04") && !icase.matches("US-01"),
            "FilterMatcher supports (?i), ASCII icase, UTF-8, and character classes");
        desktop::FilterMatcher too_long(std::string(600, 'a'));
        expect(!too_long.valid() && !too_long.matches(std::string(600, 'a')),
            "oversized regex pattern rejected cleanly");

#ifndef _WIN32
        // P0 #1: Privileged helper resolution ignores user-controlled PATH and rejects non-root/writable binaries.
        auto tmp = std::filesystem::temp_directory_path() / std::format("nexus-priv-path-test-{}", ::getpid());
        std::error_code ec;
        std::filesystem::remove_all(tmp, ec);
        std::filesystem::create_directories(tmp, ec);
        auto fake_sh = tmp / "sh";
        { std::ofstream(fake_sh) << "#!/bin/sh\nexit 0\n"; }
        (void)::chmod(fake_sh.c_str(), 0755);
        auto fake_world = tmp / "worldbin";
        { std::ofstream(fake_world) << "#!/bin/sh\nexit 0\n"; }
        (void)::chmod(fake_world.c_str(), 0777);

        char const* old_path = std::getenv("PATH");
        std::string saved_path = old_path ? std::string(old_path) : std::string{};
        std::string poisoned = tmp.string() + ":" + saved_path;
        (void)::setenv("PATH", poisoned.c_str(), 1);
        auto resolved_sh = desktop::resolve_privileged_executable_path("sh");
        auto resolved_via_compat = desktop::resolve_executable_path("sh");
        if (old_path) (void)::setenv("PATH", saved_path.c_str(), 1);
        else (void)::unsetenv("PATH");

        expect(resolved_sh.has_value() && resolved_sh->parent_path() != tmp,
            "resolve_privileged_executable_path ignores poisoned PATH");
        expect(resolved_via_compat.has_value() && resolved_via_compat->parent_path() != tmp,
            "resolve_executable_path ignores poisoned PATH");
        std::string tmp_s = tmp.string();
        std::array<std::string_view, 1> untrusted_dirs{tmp_s};
        expect(!desktop::resolve_privileged_executable_path("worldbin", untrusted_dirs).has_value(),
            "world-writable executable rejected even if explicitly searched");
        if (::geteuid() != 0) {
            expect(!desktop::resolve_privileged_executable_path("sh", untrusted_dirs).has_value(),
                "non-root-owned executable rejected");
        }
        expect(!desktop::resolve_privileged_executable_path("../bin/sh").has_value(),
            "path traversal rejected in privileged helper lookup");
        std::filesystem::remove_all(tmp, ec);
#endif
    }
}

auto main() -> int {
    try {
        test_clipboard_import();
        test_workspace_labels_and_targets();
        test_offline_group_members();
        test_member_order();
        test_outbound_library();
        test_traffic_scale_and_offline_spectrum();
        test_explain_rule_index_and_probe_domain();
        test_shortcuts_prefs_persistence();
        test_sanitized_path_errors_and_overrides();
        test_round3_gui_polish_invariants();
        test_regex_filter_linear_time_and_privileged_path();
        std::println("nexus-desktop-r2-gui-polish-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
