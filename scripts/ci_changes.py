"""Select CI jobs for isolated client, platform and test changes. Unknown inputs run the full suite."""

import os
import re
import subprocess

JOBS = {"windows_core", "web", "android", "windows", "apple", "apple_desktop", "linux", "core", "quality", "network"}

ALL_JOBS = JOBS | {"peers", "windows_gui"}

# Reserve Slint setup for UI changes and full verification runs.
WINDOWS_GUI_INPUTS = (
    "desktop/ui/", "desktop/src/gui/", "desktop/slint-plugin/",
    "desktop/src/ui_", "desktop/src/single_instance.cppm", "desktop/src/single_instance_win.cpp",
    "desktop/src/tray_controller", "desktop/src/tray_win32.cpp", "desktop/src/window_blur_win.cpp",
    "desktop/src/main.cpp", "desktop/mcpp.", "desktop/build.mcpp",
)

# The live job uses the same glibc binary as the ordinary Linux checks.
LIVE_TESTS = {
    "tests/tun_inbound_e2e.py", "tests/tun_dns_support.py", "tests/tun_resolved_support.py", "tests/tun_udp_policy_support.py",
    "tests/e2e_harness.py", "tests/quic_loopback.py", "tests/dns_detour_support.py", "tests/relay_http_pool_e2e.py",
    "tests/workspace_compose_cli_e2e.py", "tests/workspace_share_sync_cli_e2e.py",
    "tests/reverse_dns_ruleset_cache_e2e.py", "tests/protocols_e2e.py", "tests/tcp_tls_ech_e2e.py",
    "tests/naive_h2_h3_connect_udp_e2e.py", "tests/log_ring_drain_tls_fragment_e2e.py",
    "scripts/install-interop-peers.sh", "tests/interop_singbox_xray.py", "tests/interop_xray.py",
    "tests/interop_ss2022_udp.py", "tests/mux_e2e.py", "tests/wireguard_multi_peer_e2e.py", "tests/bench_wireguard.py",
}

# These implementations are also exercised against an independent peer or
# the host kernel. Match complete names so that STUN does not select TUN.
LIVE_IMPLEMENTATION = re.compile(
    r"src/(?:protocols/(?:vpn/wireguard|proxy/shadowsocks)/|net/(?:tun|tcp|packet|udp|udp-runtime)/"
    r"|relay/l3_(?:mux|tunnel)\.cppm?$"
    r"|relay/(?:grpc_pool|xhttp_http2_pool|mux_outbound_pool|vless|vless_outbound_common|vless_enc_outbound)\.cppm?$"
    r"|(?:app/tools/dns_proxy_plain|net/socket/connect_stage|net/dns/address_route|net/transport/mux/\w+_session)\.cppm?$"
    r"|(?:base/platform/(?:dbus_wire|resolved_\w+|netlink_watch)|relay/endpoints/resolved_dns)\.cppm?$"
    r"|(?:[^/]+/)*(?:[^/]+_)?(?:wireguard|tun|ss2022|shadowsocks)(?:[_.]|$))"
)

NETWORK_TEST = re.compile(
    r"tests/(?:support/)?(?:quic_|hy2_|tuic_|tailscale_|derp_ssmapi_|wireguard_udp|datagram_driver|packet_stream_socket"
    r"|hysteria2_(?:udp|fragment_allocation)|mux_unit|shared_pool|xhttp_wire_client_unit|grpc_retire|multiplex|dns_(?:response_race_walk|address_race_local|race_admission)"
    r"|socket_binding_tcp|core_c_api_unit|control_state_audit_unit|ss2022_udp_|shadowsocks_udp_dispatch|udp_fastpath_unit|tun_udp_fragments|containers_utility_process_owner_unit)"
    r"[^/]*\.(?:cpp|cppm|hpp)$"
)


def select(paths):
    jobs = set()
    for path in paths:
        if (path.startswith(("docs/", ".agents/")) or path.endswith("/README.md")
                or path in {"README.md", "CHANGELOG.md", "LICENSE", "CONTRIBUTING.md"}):
            continue
        if LIVE_IMPLEMENTATION.match(path):
            jobs.update(("linux", "peers"))
        if path in LIVE_TESTS:
            jobs.update(("linux", "peers"))
        elif path.startswith(("tools/nexus-tidy/", "tests/fuzz/")) or path in {
            "scripts/run-clang-tidy.sh", "scripts/run-libfuzzer.sh", "tests/nexus_tidy_plugin_test.py",
        }:
            jobs.add("quality")
        elif (path.startswith("mcpp/windows-x64/") or path in {
            "src/base/platform/windows_service_wait.cppm", "src/base/platform/service_manager_windows.cpp",
        }):
            jobs.update(("windows", "windows_core"))
        elif re.fullmatch(r"src/(?:app/tools|base/platform)/\w+_linux\.cppm?", path):
            # Keep Android's Linux-based core and the full native Linux checks.
            jobs.update(("android", "linux", "core", "quality", "network"))
        elif path.startswith(("mcpp/darwin-arm64/", "mcpp/ios-arm64/", "mcpp/apple-client/")) or path in {
            "scripts/build-macos-workspace.sh", "tests/workspace_library.py"
        }:
            jobs.add("apple")
        elif path.startswith(("mcpp/linux-glibc/", "tools/plugin-sdk/")) or path in {
            "tests/plugin_sdk.py", "tests/fixtures/protocol_session.c", "tests/fixtures/protocol_mux.c", "tests/fixtures/protocol_filter.c", "scripts/package-plugin-sdk.py", "include/nexus/protocol_plugin.hpp",
            "scripts/build-linux-glibc.sh", "scripts/link-protocol-modules.py",
            "tests/control_lifecycle_e2e.py", "tests/control_ws_probe_e2e.py", "tests/control_ws.py", "tests/control_h2_probe.py",
            "tests/corpus_cli_replay.py", "tests/quic_active_migration.py", "tests/runtime_entry.py",
            "tests/config_boundary_cli_e2e.py", "tests/provider_watch_cli.py",
            "tests/bench_xudp.py", "tests/xudp_handover.py", "tests/bench_protocols.py", "tests/bench_protocols_test.py", "tests/release_benchmarks.py",
            "tests/plugin_services.py", "tests/plugin_transport.py", "tests/fixtures/protocol_service.c",
            "tests/protocol_plugin_e2e.py", "tests/plugin_actions.py", "tests/linux_protocol_modules.py", "tests/plugin_runtime.py", "tests/fixtures/protocol_plugin.c", "tests/fixtures/protocol_udp.c", "tests/fixtures/protocol_quic.c", "tests/fixtures/protocol_tcp.c", "tests/fixtures/protocol_local.c", "tests/linux_leaf_modules.py",
            "tests/framed_udp.py", "tests/snell_hopping_dashboard_rule_explain_e2e.py",
            "tests/tun_hot_reload_e2e.py", "tests/tun_mobile_e2e.py", "tests/soak_handover_stability_e2e.py",
            "tests/bench_native.py", "tests/bench_ss2022_udp.py", "tests/bench_fixed_udp.py",
            "tests/bench/loopback.cpp", "tests/rules_format.py",
        }:
            jobs.add("linux")
        elif path == "scripts/test-linux-network.sh":
            jobs.add("network")
        elif NETWORK_TEST.fullmatch(path) or path.startswith(("tests/http2/", "tests/tun/", "tests/platform/")):
            jobs.update(("core", "network"))
        elif (path == "tests/mcpp_module_incremental.py"
              or re.fullmatch(r"tests/(?:support/)?[^/]+\.(?:cpp|hpp)", path)):
            jobs.add("core")
        elif path.startswith(("android/", "mcpp/android-client/", "mcpp/android-arm64/", ".github/actions/setup-android/")) or path.startswith("scripts/build-android"):
            jobs.add("android")
        elif path.startswith(("apple/", "packaging/launchd/")) or path == "scripts/package-macos-release.sh":
            jobs.add("apple")
        elif path in {"tests/windows_desktop.ps1", "scripts/package-windows-release.ps1"} or path.startswith(("packaging/windows/", ".github/actions/setup-slint-windows/")):
            jobs.update(("windows", "windows_gui"))
        elif path.startswith("desktop/"):
            jobs.update(("windows", "linux"))
            if path.startswith(WINDOWS_GUI_INPUTS):
                jobs.add("windows_gui")
            if ("_macos" in path or "_posix" in path or path.startswith(("desktop/slint-plugin/", "desktop/src/posix_"))
                    or path in {"desktop/mcpp.toml", "desktop/mcpp.lock", "desktop/build.mcpp",
                                "desktop/src/tun_helper_socket.cppm", "desktop/src/gui/slint.cppm",
                                "desktop/tests/process_lifecycle_test.cpp"}):
                jobs.update(("apple", "apple_desktop"))
            if path == "desktop/ui/icons/nexus-prism.svg":
                jobs.add("apple")
        elif path.startswith(("packaging/", "scripts/package-linux-")):
            jobs.add("linux")
        elif path.startswith(("web/", ".github/actions/build-web/")):
            jobs.add("web")
        elif path.startswith("src/app/tools/embedded_assets/") or path == "src/app/tools/embedded_dashboard_assets.inc":
            jobs.update(("web", "linux", "windows", "windows_core", "apple", "core"))
        else:
            # Keep checking for peer tests even if another path needs every regular job.
            jobs.update(JOBS)
    return jobs


def changed(base):
    if not re.fullmatch("[0-9a-f]{40}", base) or base == "0" * 40:
        return ALL_JOBS
    # Include both sides of a move. HEAD is the merge result on pull requests.
    result = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--"],
                            stdout=subprocess.PIPE, check=False)
    if result.returncode or not result.stdout:
        return ALL_JOBS
    return select(os.fsdecode(result.stdout).rstrip("\0").split("\0"))


if __name__ == "__main__":
    selected = changed(os.environ.get("BASE_SHA", ""))
    for job in sorted(ALL_JOBS):
        print(f"{job}={str(job in selected).lower()}")
