"""Local and CI regression tests for workflow dependency selection."""

import re
import runpy
import sys
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from ci_changes import ALL_JOBS, JOBS, LIVE_TESTS, changed, select


class ProtocolManifest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = runpy.run_path(str(ROOT / "scripts/generate-protocol-manifest.py"))

    def test_checked_in_consumers(self):
        outputs = self.script["generate"]()
        self.assertEqual({path.relative_to(ROOT).as_posix() for path in outputs}, {
            "plugins/plugins.list", "packaging/protocol-modules.list", "src/protocols/module_adapters.inc",
            "src/app/runtime/protocol_catalog.inc", "src/app/config/protocol_types.inc", "tools/plugin-sdk/editor.js",
            "plugins/vpn/tailscale/control_defaults.inc",
            "android/core-bridge/src/main/kotlin/org/nexus/android/bridge/workspace/TailscaleDefaults.kt",
        })
        for path, content in outputs.items():
            with self.subTest(path=path):
                self.assertEqual(path.read_text(encoding="utf-8"), content)
        modules = self.script["read"](ROOT / "plugins/plugins.toml")["module"]
        entries = {p.parent.relative_to(ROOT / "plugins").as_posix()
                   for p in (ROOT / "plugins").glob("*/*/plugin.cppm")}
        self.assertEqual(entries, {f"{spec['family']}/{name}" for name, spec in modules.items()})

    def test_platform_exclusions_survive_feature_selection(self):
        # Before expanding globs, mcpp removes every exact feature rule from
        # the base sources, including exclusions from matching target blocks.
        manifest = tomllib.loads((ROOT / "mcpp.toml").read_text(encoding="utf-8"))
        feature_rules = {rule for feature in manifest["features"].values() if isinstance(feature, dict)
                         for rule in feature.get("sources", []) if rule.startswith("!")}
        for target, config in manifest["target"].items():
            rules = config.get("build", {}).get("sources", [])
            self.assertFalse(feature_rules.intersection(rules), target)

    def generate_with_trojan(self, **override):
        source = ROOT / "plugins/plugins.toml"
        read, generate = self.script["read"], self.script["generate"]
        manifest = read(source)
        manifest["module"]["trojan"].update(override)
        with patch.dict(generate.__globals__, read=lambda path: manifest if path == source else read(path)):
            return generate()

    def test_single_edit_reaches_all_consumers(self):
        outputs = self.generate_with_trojan(
            feature="ssh", dependencies=["argon2"], platforms=["android"],
            type={"test-alias": {"inbound": "trojan", "outbound": "trojan",
                                 "selector": "alternate", "implicit": ["outbound"]}})
        self.assertIn("proxy/trojan ssh argon2", outputs[ROOT / "plugins/plugins.list"].splitlines())
        self.assertIn("trojan android", outputs[ROOT / "packaging/protocol-modules.list"].splitlines())
        self.assertIn("#ifdef MCPP_FEATURE_SSH\nNX_MODULE(trojan)", outputs[ROOT / "src/protocols/module_adapters.inc"])
        self.assertIn('{"test-alias", "trojan", NX_INBOUND | NX_OUTBOUND, "alternate"}',
                      outputs[ROOT / "src/app/runtime/protocol_catalog.inc"])
        # Both runtime roles belong to the library, only the explicit role is accepted in KDL.
        config = outputs[ROOT / "src/app/config/protocol_types.inc"]
        self.assertEqual(config.count('"test-alias"'), 1)
        self.assertIn('"test-alias"', config.split("outbound_types", 1)[0])
        self.assertIn('"test-alias"', outputs[ROOT / "tools/plugin-sdk/editor.js"])

    def test_invalid_module_declarations(self):
        for override, reason in (
                ({"platforms": ["linux", "linux"]}, "duplicate name"),
                ({"platforms": ["unknown"]}, "unknown platforms"),
                ({"feature": "missing-feature"}, "unknown static feature"),
                ({"dependencies": ["relay.plugin"]}, "unknown dependency"),
                ({"dependencies": ["plugin.sdk.unlisted"]}, "unknown dependency"),
                ({"dependencies": ["argon2", "argon2"]}, "duplicate dependencies"),
                ({"type": {"direct": {"outbound": "trojan"}}}, "reserved protocol type"),
                ({"type": {"default-foo": {"outbound": "trojan"}}}, "reserved protocol type"),
                ({"type": {"custom": {"inbound": "unknown-feature"}}}, "unknown inbound features"),
                ({"type": {"custom": {"outbound": "trojan", "implicit": ["outbound"]}}}, "explicit role"),
                ({"type": {"custom": {"outbound": "trojan", "selector": "../other"}}}, "invalid selector"),
                ({"type": {"first": {"outbound": "trojan", "selector": "same"},
                           "second": {"outbound": "trojan", "selector": "same"}}}, "duplicate or invalid selector")):
            with self.subTest(override=override), self.assertRaisesRegex(ValueError, reason):
                self.generate_with_trojan(**override)

    def test_role_gates(self):
        cases = self.script["role_cases"]
        server, client = "defined(MCPP_FEATURE_SERVER)", "defined(MCPP_FEATURE_CLIENT)"
        inbound = frozenset({"server"})
        self.assertEqual(list(cases({"inbound": inbound, "outbound": frozenset({"server", "client"})})), [
            (server, ("inbound", "outbound")), (client, ("outbound",)),
        ])
        self.assertEqual(list(cases({"inbound": inbound, "outbound": frozenset({"client"})})), [
            (f"{server} && {client}", ("inbound", "outbound")),
            (server, ("inbound",)), (client, ("outbound",)),
        ])


class JobSelection(unittest.TestCase):
    def test_client_changes(self):
        self.assertEqual(select(["docs/guide.md", "README.md", "CHANGELOG.md", "packaging/README.md"]), set())
        self.assertEqual(select(["android/App.kt", "apple/Menu.swift"]), {"android", "apple"})
        self.assertEqual(select(["desktop/main.cpp", "web/src/store.ts"]), {"windows", "linux", "web"})

    def test_macos_desktop_inputs(self):
        for path in ("desktop/src/tun_helper_macos_service.cpp", "desktop/src/os_platform_posix.cpp",
                     "desktop/src/posix_process.cppm", "desktop/src/tun_helper_socket.cppm",
                     "desktop/tests/process_lifecycle_test.cpp"):
            self.assertEqual(select([path]), {"linux", "windows", "apple", "apple_desktop"}, path)
        for path in ("desktop/mcpp.toml", "desktop/src/gui/slint.cppm", "desktop/build.mcpp"):
            self.assertEqual(select([path]), {"linux", "windows", "windows_gui", "apple", "apple_desktop"}, path)
        self.assertEqual(select(["desktop/src/os_platform_windows.cpp"]), {"linux", "windows"})

    def test_windows_desktop_inputs(self):
        for path in ("desktop/ui/shortcuts.slint", "desktop/src/gui/window.cpp", "desktop/src/ui_prefs.cpp",
                     "desktop/src/single_instance_win.cpp", "desktop/src/tray_win32.cpp"):
            self.assertEqual(select([path]), {"linux", "windows", "windows_gui"}, path)
        for path in ("tests/windows_desktop.ps1", ".github/actions/setup-slint-windows/action.yml"):
            self.assertEqual(select([path]), {"windows", "windows_gui"}, path)
        self.assertNotIn("windows_gui", select(["src/app/cli/main.cpp"]))
        self.assertIn("windows_gui", select(["src/app/cli/main.cpp", "desktop/ui/app_window.slint"]))

    def test_packaging_inputs(self):
        self.assertEqual(select(["desktop/ui/icons/nexus-prism.svg"]), {"windows", "windows_gui", "linux", "apple"})
        self.assertEqual(select(["scripts/package-linux-deb.sh", "packaging/rpm/nexus.spec"]), {"linux"})
        for path in ("scripts/package-macos-release.sh", "scripts/build-macos-workspace.sh",
                     "mcpp/apple-client/mcpp.toml", "tests/workspace_library.py"):
            self.assertEqual(select([path]), {"apple"})
        self.assertEqual(select(["packaging/launchd/org.nexus.apple.daemon.plist"]), {"apple"})

    def test_shared_client_toolchains(self):
        self.assertEqual(select([".github/actions/build-web/action.yml"]), {"web"})
        for path in (".github/actions/setup-android/action.yml", "mcpp/android-client/jni.cpp", "scripts/build-android-workspace.sh", "mcpp/android-arm64/mcpp.toml", "scripts/build-android-core.sh"):
            self.assertEqual(select([path]), {"android"})
        self.assertEqual(select([".github/actions/setup-mcpp/action.yml"]), JOBS)

    def test_isolated_builds_and_checks(self):
        self.assertEqual(select(["tests/route_mode_control_unit.cpp", "tests/support/route_mode_health.hpp"]), {"core", "network"})
        self.assertEqual(select(["tests/fuzz/fuzz_wire.cpp", "scripts/run-clang-tidy.sh"]), {"quality"})
        self.assertEqual(select(["tests/control_lifecycle_e2e.py", "tests/control_ws_probe_e2e.py", "mcpp/linux-glibc/mcpp.toml"]), {"linux"})
        self.assertEqual(select(["tests/bench_protocols.py", "tests/release_benchmarks.py", "tests/quic_active_migration.py"]), {"linux"})
        self.assertEqual(select(["tests/framed_udp.py", "tests/snell_hopping_dashboard_rule_explain_e2e.py"]), {"linux"})
        self.assertEqual(select(["tests/tun_hot_reload_e2e.py", "tests/soak_handover_stability_e2e.py"]), {"linux"})
        self.assertEqual(select(["tools/plugin-sdk/editor.js", "tests/plugin_sdk.py", "scripts/package-plugin-sdk.py"]), {"linux"})
        self.assertEqual(select(["tests/bench_ss2022_udp.py"]), {"linux"})
        self.assertEqual(select(["tests/tun_mobile_e2e.py"]), {"linux"})
        for path in ("tests/config_boundary_cli_e2e.py", "tests/provider_watch_cli.py",
                     "tests/sdk_mesh.py", "tests/ssh_outbound_e2e.py",
                     "tests/standalone_tools.py", "tests/udp_protect_e2e.py", "tests/vless_pq_finalmask_e2e.py"):
            self.assertEqual(select([path]), {"linux"})
        self.assertEqual(select(["tests/bench_fixed_udp.py"]), {"linux"})
        self.assertEqual(select(["tests/bench_native.py", "tests/bench/loopback.cpp"]), {"linux"})
        self.assertEqual(select(["mcpp/darwin-arm64/mcpp.toml", "mcpp/windows-x64/mcpp.toml"]), {"apple", "windows", "windows_core"})
        self.assertEqual(select(["tests/config.cpp", "tests/fuzz/fuzz_wire.cpp"]), {"core", "quality"})
        self.assertEqual(select(["tests/config.cpp", "src/app/config/config.cpp"]), JOBS)

    def test_plugin_builds_and_consumers(self):
        for path in ("include/nexus/protocol_plugin.h", "include/nexus/protocol_plugin.hpp",
                     "include/nexus/box.cppm", "include/nexus/stun.cppm", "plugins/plugins.list",
                     "plugins/plugins.toml", "scripts/generate-protocol-manifest.py"):
            self.assertEqual(select([path]), JOBS - {"web", "apple_desktop"}, path)
        workflow = (ROOT / ".github/workflows/ci-cross-platform.yml").read_text(encoding="utf-8")
        self.assertLess(workflow.index("python3 scripts/generate-protocol-manifest.py --check"),
                        workflow.index("python3 tests/ci_changes_test.py"))
        for path in ("scripts/build-protocol-modules.py", "scripts/protocol_toolchain.py",
                     "packaging/protocol-modules.list"):
            self.assertEqual(select([path]), {"linux", "windows_core", "windows", "android"}, path)
        self.assertEqual(select(["tests/android_protocol_modules.py"]), {"android"})
        self.assertEqual(select(["tests/windows_protocol_modules.py"]), {"windows", "windows_core"})
        self.assertEqual(select(["tests/sdk_modules.py"]), {"linux", "windows", "windows_core"})
        self.assertEqual(select(["tests/linux_module_loader.py"]), {"linux"})
        root = Path(__file__).resolve().parents[1]
        for pattern in ("tests/plugin_*.py", "tests/fixtures/*.cppm"):
            fixtures = list(root.glob(pattern))
            self.assertTrue(fixtures, pattern)
            for fixture in fixtures:
                self.assertEqual(select([fixture.relative_to(root).as_posix()]), {"linux"}, fixture)

    def test_live_linux_inputs(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/ci-cross-platform.yml").read_text()
        live = workflow.split("\n  linux-peers:\n", 1)[1]
        live = re.split(r"^  (?!linux-live:)[\w-]+:", live, maxsplit=1, flags=re.MULTILINE)[0]
        inputs = set(re.findall(r"(?:tests|scripts)/[\w-]+\.(?:py|sh)\b", live))
        # The short soak already runs on ordinary Linux changes.
        inputs.remove("tests/soak_handover_stability_e2e.py")
        inputs.update({"tests/sdk_vpn.py", "tests/e2e_harness.py", "tests/quic_loopback.py", "tests/dns_detour_support.py",
                       "tests/tun_dns_support.py", "tests/tun_resolved_support.py", "tests/tun_udp_policy_support.py"})
        self.assertEqual(LIVE_TESTS, inputs)
        for path in sorted(inputs):
            self.assertTrue((root / path).is_file(), path)
            self.assertEqual(select([path]), {"linux", "peers"}, path)
        shared, fixture = "mcpp.lock", "tests/wireguard_multi_peer_e2e.py"
        self.assertEqual(select([shared, fixture]), JOBS | {"peers"})
        self.assertEqual(select([fixture, shared]), JOBS | {"peers"})

    def test_live_implementation_changes(self):
        for path in ("plugins/vpn/wireguard/plugin.cppm", "plugins/vpn/openvpn/plugin.cppm",
                     "plugins/vpn/openconnect/plugin_exchange.cppm", "plugins/proxy/vless/plugin.cppm",
                     "plugins/proxy/shadowsocks/plugin_profile.cppm", "src/relay/plugin/plugin_stream_config.cpp",
                     "plugins/proxy/tuic/plugin.cppm", "plugins/proxy/hysteria2/plugin.cppm",
                     "plugins/proxy/anytls/plugin.cppm", "plugins/proxy/trojan/plugin.cppm",
                     "plugins/proxy/snell/plugin_config.cppm", "plugins/proxy/shadowtls/plugin.cppm",
                     "plugins/proxy/naive/plugin.cppm", "plugins/vpn/masque/plugin.cppm",
                     "src/app/provider/singbox_json.cpp", "src/app/provider/singbox_validate.cpp",
                     "src/app/provider/kdl_emit.cpp",
                     "src/relay/quic/quic_application.cppm", "src/relay/listener/stream_admission.cpp",
                     "src/app/config/tun.cpp", "src/app/runtime/tun/tun_udp.cppm", "src/net/packet/memory.cpp",
                     "src/app/runtime/tun/tun_resolved.cpp", "src/relay/endpoints/resolved_dns.cppm",
                     "src/base/platform/resolved_bus.cpp", "src/base/platform/resolved_client.cppm",
                     "src/base/platform/resolved_codec.cppm", "src/base/platform/dbus_wire.cppm",
                     "src/base/platform/netlink_watch.cpp", "src/base/platform/netlink_watch.cppm",
                     "src/net/udp/bridge.cpp", "src/net/udp-runtime/resolve.cppm",
                     "src/relay/transport/grpc_pool.cppm", "src/relay/xhttp/xhttp_http2_pool.cppm",
                     "src/relay/mux/mux_outbound_pool.cppm", "src/net/transport/mux/smux_session.cppm",
                     "src/app/runtime/dns/dns_proxy_plain.cpp", "src/net/dns/address_route.cppm",
                     "src/net/socket/connect_stage.cppm", "src/relay/l3/l3_mux.cppm",
                     "src/relay/l3/l3_mux.cpp", "src/relay/l3/l3_tunnel.cppm",
                     "src/net/tcp/receive.cpp"):
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertEqual(select([path]), JOBS | {"peers"}, path)
        for path in ("src/net/sniff/stun.cppm", "src/app/tools/stun_rfc5780.cppm", "src/net/quic/connection.cppm",
                     "plugins/service/tor/plugin.cppm", "plugins/proxy/ssh/plugin.cppm",
                     "src/app/provider/singbox_dns.cpp"):
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertEqual(select([path]), JOBS, path)
        linux = {"linux", "android", "core", "quality", "network"}
        self.assertEqual(select(["src/base/platform/socket_fast_io_linux.cpp"]), linux)
        wait = "src/app/runtime/tun/tun_event_wait_linux.cpp"
        self.assertEqual(select([wait]), linux | {"peers"})
        self.assertEqual(select([wait, "src/app/cli/main.cpp"]), JOBS | {"peers"})
        for name in ("service_manager_windows.cpp", "windows_service_wait.cppm"):
            self.assertEqual(select([f"src/base/platform/{name}"]), {"windows", "windows_core"}, name)
        self.assertEqual(select(["mcpp/ios-arm64/mcpp.toml"]), {"apple"})

    def test_network_regressions(self):
        self.assertEqual(select(["scripts/test-linux-network.sh"]), {"network"})
        for name in ("tests/quic_native_memory.cpp", "tests/hy2_stream_buffer.cpp", "tests/datagram_driver.cpp",
                     "tests/support/tailscale_derp_selection.hpp", "tests/platform/tcp_udp_datapath.cpp",
                     "tests/wireguard_udp.cpp", "tests/derp_ssmapi_memory_watchdog_unit.cpp",
                     "tests/ss2022_udp_datapath.cpp", "tests/ss2022_udp_audit_unit.cpp",
                     "tests/shadowsocks_udp_dispatch.cpp", "tests/udp_fastpath_unit.cpp",
                     "tests/core_c_api_unit.cpp", "tests/control_state_audit_unit.cpp",
                     "tests/containers_utility_process_owner_unit.cpp", "tests/tun_udp_fragments.cpp",
                     "tests/tun/tcp_table.cpp", "tests/http2/nghttp2_memory.cpp", "tests/protocol/mcpp.toml",
                     "tests/fingerprint/mcpp.toml", "tests/fingerprint/tls_fingerprint_random.cpp",
                     "tests/protocol/xudp_fixture.hpp", "tests/protocol/anytls.cpp", "tests/support/shadowsocks_packets.hpp",
                     "tests/support/wireguard_port.hpp", "tests/fixtures/core_protocol_registration.inc"):
            self.assertEqual(select([name]), {"core", "network"})
        for name in ("src/net/quic/stream_output.cppm", "plugins/vpn/tailscale/plugin_discovery.cppm", "mcpp.lock"):
            self.assertIn("network", select([name]))
        self.assertNotIn("network", select(["docs/guide.md", "web/src/index.ts"]))

    def test_network_fixture_selection(self):
        root = Path(__file__).resolve().parents[1]
        manifest = tomllib.loads((root / "tests/fixtures/mcpp.toml").read_text())
        script = (root / "scripts/test-linux-network.sh").read_text()
        features = script.split("--features ", 1)[1].split()[0].split(",")
        bins = script.split("bins=(", 1)[1].split(")", 1)[0].split()
        self.assertIn("network-bins", features)
        self.assertNotIn("test-bins", features)
        self.assertIn("network-bins", manifest["features"]["test-bins"])
        # A shared mcpp lineage can still contain a binary from an older
        # feature selection. Verify each target is enabled in this build.
        enabled = set()
        pending = list(features)
        while pending:
            name = pending.pop()
            if name not in enabled:
                enabled.add(name)
                items = manifest["features"].get(name, [])
                pending.extend(items.get("implies", []) if isinstance(items, dict) else items)
        for name in bins:
            target = manifest["targets"][name]
            self.assertFalse(set(target["required_features"]) - enabled, name)
            source = (root / "tests/fixtures" / target["main"]).resolve().relative_to(root)
            self.assertIn("network", select([source.as_posix()]), name)
        for name, target in manifest["targets"].items():
            if "network-bins" in target.get("required_features", []):
                self.assertIn(name, bins)

    def test_ci_instrumentation_matches_optimized_profile(self):
        root = Path(__file__).resolve().parents[1]
        profiles = tomllib.loads((root / "mcpp.toml").read_text())["workspace"]["profile"]
        for key in ("cxxflags", "ldflags"):
            self.assertEqual(profiles["fuzz-ci"][key], profiles["fuzz"][key])

    def test_dashboard_in_core(self):
        self.assertTrue({"core", "web", "linux"} <= select(["src/app/tools/embedded_assets/index.html"]))

    def test_full_build_on_shared_or_unknown_inputs(self):
        for name in ("src/app/cli/main.cpp", "mcpp.lock", "scripts/build.sh", ".github/workflows/ci.yml", "new/file"):
            self.assertEqual(select(["docs/guide.md", name]), JOBS)
        for base in ("", "0" * 40, "main", "--help"):
            self.assertEqual(changed(base), ALL_JOBS)


if __name__ == "__main__":
    unittest.main()
