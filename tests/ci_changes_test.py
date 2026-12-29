"""Local and CI regression tests for workflow dependency selection."""

import re
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from ci_changes import ALL_JOBS, JOBS, LIVE_TESTS, changed, select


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
        self.assertNotIn("windows_gui", select(["src/app/main.cpp"]))
        self.assertIn("windows_gui", select(["src/app/main.cpp", "desktop/ui/app_window.slint"]))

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
        self.assertEqual(select(["tests/route_mode_control_unit.cpp", "tests/support/route_mode_health.hpp"]), {"core"})
        self.assertEqual(select(["tests/fuzz/fuzz_wire.cpp", "scripts/run-clang-tidy.sh"]), {"quality"})
        self.assertEqual(select(["tests/control_lifecycle_e2e.py", "tests/control_ws_probe_e2e.py", "mcpp/linux-glibc/mcpp.toml"]), {"linux"})
        self.assertEqual(select(["tests/bench_protocols.py", "tests/release_benchmarks.py", "tests/quic_active_migration.py"]), {"linux"})
        self.assertEqual(select(["tests/framed_udp.py", "tests/snell_hopping_dashboard_rule_explain_e2e.py"]), {"linux"})
        self.assertEqual(select(["tests/tun_hot_reload_e2e.py", "tests/soak_handover_stability_e2e.py"]), {"linux"})
        self.assertEqual(select(["tools/plugin-sdk/editor.js", "include/nexus/protocol_plugin.hpp", "tests/plugin_sdk.py", "scripts/package-plugin-sdk.py"]), {"linux"})
        self.assertEqual(select(["tests/bench_ss2022_udp.py"]), {"linux"})
        self.assertEqual(select(["tests/tun_mobile_e2e.py"]), {"linux"})
        for path in ("tests/config_boundary_cli_e2e.py", "tests/provider_watch_cli.py"):
            self.assertEqual(select([path]), {"linux"})
        self.assertEqual(select(["tests/bench_fixed_udp.py"]), {"linux"})
        self.assertEqual(select(["tests/bench_native.py", "tests/bench/loopback.cpp"]), {"linux"})
        self.assertEqual(select(["mcpp/darwin-arm64/mcpp.toml", "mcpp/windows-x64/mcpp.toml"]), {"apple", "windows", "windows_core"})
        self.assertEqual(select(["tests/config.cpp", "tests/fuzz/fuzz_wire.cpp"]), {"core", "quality"})
        self.assertEqual(select(["tests/config.cpp", "src/app/config/config.cpp"]), JOBS)

    def test_live_linux_inputs(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/ci-cross-platform.yml").read_text()
        live = workflow.split("\n  linux-peers:\n", 1)[1]
        live = re.split(r"^  (?!linux-live:)[\w-]+:", live, maxsplit=1, flags=re.MULTILINE)[0]
        inputs = set(re.findall(r"(?:tests|scripts)/[\w-]+\.(?:py|sh)\b", live))
        # The short soak already runs on ordinary Linux changes.
        inputs.remove("tests/soak_handover_stability_e2e.py")
        inputs.update({"tests/e2e_harness.py", "tests/quic_loopback.py", "tests/dns_detour_support.py",
                       "tests/tun_dns_support.py", "tests/tun_resolved_support.py", "tests/tun_udp_policy_support.py"})
        self.assertEqual(LIVE_TESTS, inputs)
        for path in sorted(inputs):
            self.assertTrue((root / path).is_file(), path)
            self.assertEqual(select([path]), {"linux", "peers"}, path)
        shared, fixture = "mcpp.lock", "tests/wireguard_multi_peer_e2e.py"
        self.assertEqual(select([shared, fixture]), JOBS | {"peers"})
        self.assertEqual(select([fixture, shared]), JOBS | {"peers"})

    def test_live_implementation_changes(self):
        for path in ("src/protocols/vpn/wireguard/peer.cppm", "src/relay/endpoints/wireguard_detour.cppm",
                     "src/protocols/proxy/shadowsocks/chunk.cpp", "src/relay/shadowsocks_native.cppm",
                     "src/app/config/tun.cpp", "src/app/tools/tun_udp.cppm", "src/net/packet/memory.cpp",
                     "src/app/tools/tun_resolved.cpp", "src/relay/endpoints/resolved_dns.cppm",
                     "src/base/platform/resolved_bus.cpp", "src/base/platform/resolved_client.cppm",
                     "src/base/platform/resolved_codec.cppm", "src/base/platform/dbus_wire.cppm",
                     "src/base/platform/netlink_watch.cpp", "src/base/platform/netlink_watch.cppm",
                     "src/net/udp/bridge.cpp", "src/net/udp-runtime/resolve.cppm",
                     "src/relay/grpc_pool.cppm", "src/relay/xhttp_http2_pool.cppm", "src/relay/mux_outbound_pool.cppm",
                     "src/net/transport/mux/smux_session.cppm", "src/app/tools/dns_proxy_plain.cpp",
                     "src/net/dns/address_route.cppm", "src/net/socket/connect_stage.cppm", "src/relay/vless.cpp",
                     "src/relay/l3_mux.cppm", "src/relay/l3_mux.cpp", "src/relay/l3_tunnel.cppm",
                     "src/net/tcp/receive.cpp"):
            self.assertEqual(select([path]), JOBS | {"peers"}, path)
        for path in ("src/net/sniff/stun.cppm", "src/app/tools/stun_rfc5780.cppm", "src/net/quic/connection.cppm"):
            self.assertEqual(select([path]), JOBS, path)
        linux = {"linux", "android", "core", "quality", "network"}
        self.assertEqual(select(["src/base/platform/socket_fast_io_linux.cpp"]), linux)
        self.assertEqual(select(["src/app/tools/tun_event_wait_linux.cpp"]), linux | {"peers"})
        self.assertEqual(select(["src/app/tools/tun_event_wait_linux.cpp", "src/app/tools/main.cpp"]), JOBS | {"peers"})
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
                     "tests/tun/tcp_table.cpp", "tests/http2/nghttp2_memory.cpp"):
            self.assertEqual(select([name]), {"core", "network"})
        for name in ("src/net/quic/stream_output.cppm", "src/protocols/vpn/tailscale/discovery.cppm", "mcpp.lock"):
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
        for name in ("src/app/main.cpp", "mcpp.lock", "scripts/build.sh", ".github/workflows/ci.yml", "new/file"):
            self.assertEqual(select(["docs/guide.md", name]), JOBS)
        for base in ("", "0" * 40, "main", "--help"):
            self.assertEqual(changed(base), ALL_JOBS)


if __name__ == "__main__":
    unittest.main()
