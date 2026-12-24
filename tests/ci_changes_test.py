"""Local and CI regression tests for workflow dependency selection."""

import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from ci_changes import JOBS, changed, select


class JobSelection(unittest.TestCase):
    def test_client_changes(self):
        self.assertEqual(select(["docs/guide.md", "README.md"]), set())
        self.assertEqual(select(["android/App.kt", "apple/Menu.swift"]), {"android", "apple"})
        self.assertEqual(select(["desktop/main.cpp", "web/src/store.ts"]), {"windows", "linux", "web"})

    def test_shared_client_toolchains(self):
        self.assertEqual(select([".github/actions/build-web/action.yml"]), {"web"})
        self.assertEqual(select([".github/actions/setup-android/action.yml"]), {"android"})
        self.assertEqual(select([".github/actions/setup-mcpp/action.yml"]), JOBS)

    def test_isolated_builds_and_checks(self):
        self.assertEqual(select(["tests/route_mode_control_unit.cpp", "tests/support/route_mode_health.hpp"]), {"core"})
        self.assertEqual(select(["tests/fuzz/fuzz_wire.cpp", "scripts/run-clang-tidy.sh"]), {"quality"})
        self.assertEqual(select(["tests/control_lifecycle_e2e.py", "tests/control_sse_probe_e2e.py", "mcpp/linux-musl-mimalloc/mcpp.toml"]), {"linux"})
        self.assertEqual(select(["tests/bench_protocols.py", "tests/release_benchmarks.py", "tests/quic_loopback.py"]), {"linux"})
        self.assertEqual(select(["tests/bench_native.py", "tests/bench/loopback.cpp"]), {"linux"})
        self.assertEqual(select(["mcpp/darwin-arm64/mcpp.toml", "mcpp/windows-x64/mcpp.toml"]), {"apple", "windows", "windows_core"})
        self.assertEqual(select(["tests/config.cpp", "tests/fuzz/fuzz_wire.cpp"]), {"core", "quality"})
        self.assertEqual(select(["tests/config.cpp", "src/app/config/config.cpp"]), JOBS)

    def test_network_regressions(self):
        for name in ("tests/quic_native_memory.cpp", "tests/hy2_stream_buffer.cpp", "tests/datagram_driver.cpp",
                     "tests/support/tailscale_derp_selection.hpp", "tests/platform/tcp_udp_datapath.cpp",
                     "tests/wireguard_udp.cpp", "tests/derp_ssmapi_memory_watchdog_unit.cpp",
                     "tests/tun/tcp_table.cpp", "tests/http2/nghttp2_memory.cpp"):
            self.assertEqual(select([name]), {"core", "network"})
        for name in ("src/net/quic/stream_output.cppm", "src/protocols/vpn/tailscale/discovery.cppm", "mcpp.lock"):
            self.assertIn("network", select([name]))
        self.assertNotIn("network", select(["docs/guide.md", "web/src/index.ts"]))

    def test_ci_instrumentation_matches_optimized_profile(self):
        root = Path(__file__).resolve().parents[1]
        profiles = tomllib.loads((root / "mcpp.toml").read_text())["workspace"]["profile"]
        for key in ("cxxflags", "ldflags"):
            self.assertEqual(profiles["fuzz-ci"][key], profiles["fuzz"][key])

    def test_dashboard_in_core(self):
        self.assertTrue({"core", "web", "linux"} <= select(["src/app/control_api/embedded_assets/index.html"]))

    def test_full_build_on_shared_or_unknown_inputs(self):
        for name in ("src/app/main.cpp", "mcpp.lock", "scripts/build.sh", ".github/workflows/ci.yml", "new/file"):
            self.assertEqual(select(["docs/guide.md", name]), JOBS)
        for base in ("", "0" * 40, "main", "--help"):
            self.assertEqual(changed(base), JOBS)


if __name__ == "__main__":
    unittest.main()
