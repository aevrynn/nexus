#!/usr/bin/env python3
"""Verify profile-sidecar/embedded isolation, multi-platform mcpp-index, and portable sources."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_EMBEDDED = {
    "profile-embedded", "vless", "trojan", "ss2022", "anytls",
    "hy2-cli", "tuic", "wireguard-outbound", "dns-https", "dns-fakeip", "srs",
}
REQUIRED_SIDECAR = (REQUIRED_EMBEDDED - {"profile-embedded"}) | {
    "profile-sidecar", "ssh", "naive", "control-http", "ntp", "xhttp-vless", "grpc-vless",
}
FORBIDDEN_SIDECAR = {
    "io-uring", "ktls", "log-journald", "tproxy-udp", "tun-host-dns",
    "acme", "sni-demux", "dns-dhcp", "dns-mdns", "derp-server", "ssmapi",
    "openvpn", "openconnect", "reverse-tunnel", "bridge", "tor", "masque-ip-server",
}
FORBIDDEN_EMBEDDED = FORBIDDEN_SIDECAR | {
    "tls-certificate-compression", "masque-ip-endpoint", "xhttp-vless", "grpc-vless",
    "snell", "shadowtls-proxy", "ssh", "naive", "control-http", "metrics-openmetrics",
    "ntp", "dns-https3", "http-client-h3",
}


def profile_closure(root_pkg: dict, root_feature: str) -> set[str]:
    by_name = {item["name"]: item for item in root_pkg["features"]["list"]}
    seen: set[str] = set()
    stack = [root_feature]
    while stack:
        feat = stack.pop()
        if feat in seen:
            continue
        seen.add(feat)
        info = by_name.get(feat, {})
        for nxt in info.get("implies", []):
            if "/" not in nxt:
                stack.append(nxt)
    return seen


def check_sidecar_features() -> None:
    for profile, required, expected_forbidden in (
        ("profile-sidecar", REQUIRED_SIDECAR, FORBIDDEN_SIDECAR),
        ("profile-embedded", REQUIRED_EMBEDDED, FORBIDDEN_EMBEDDED),
        ("profile-desktop-client", {"client-only", "control-http-json", "metrics-openmetrics", "trojan-client", "naive-client"},
         {"ktls", "io-uring", "control-http", "trojan", "naive", "masque-ip-server"}),
    ):
        proc = subprocess.run(
            ["mcpp", "why", "features", "--format", "json", "--offline", "--locked", "--features", profile],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        payload = json.loads(proc.stdout)
        pkgs = payload.get("data", {}).get("packages", [])
        root_pkg = next(
            (pkg for pkg in pkgs if profile in pkg.get("features", {}).get("active", [])),
            None,
        )
        if root_pkg is None:
            raise SystemExit(f"{profile} isolation failed: nexus root package missing from mcpp why output")

        by_name = {item["name"]: item for item in root_pkg["features"]["list"]}
        default_features = {name for name, info in by_name.items() if info.get("default")}
        if default_features != {"io-uring"}:
            raise SystemExit(f"unexpected root default features: {sorted(default_features)}")

        active_root = set(root_pkg["features"]["active"])
        closure = profile_closure(root_pkg, profile)
        if active_root - default_features != closure:
            raise SystemExit(
                f"unexpected non-default active features under {profile}: "
                f"extra={sorted(active_root - default_features - closure)}, missing={sorted(closure - active_root)}"
            )

        missing = sorted(required - closure)
        leaked = sorted(expected_forbidden & closure)
        if missing or leaked:
            raise SystemExit(f"{profile} isolation failed: missing={missing}, leaked={leaked}")

    for consumer, expected_feature in (
        ("mcpp/android-arm64/mcpp.toml", "profile-sidecar"),
        ("mcpp/darwin-arm64/mcpp.toml", "profile-sidecar"),
        ("mcpp/windows-x64/mcpp.toml", "profile-sidecar"),
        ("mcpp/ios-arm64/mcpp.toml", "profile-embedded"),
        ("mcpp/desktop-client/mcpp.toml", "profile-desktop-client"),
    ):
        data = tomllib.loads((ROOT / consumer).read_text(encoding="utf-8"))
        nexus_dep = data.get("dependencies", {}).get("nexus", {})
        if nexus_dep.get("default-features") is not False or expected_feature not in nexus_dep.get("features", []):
            raise SystemExit(f"{consumer}: must select default-features = false and {expected_feature}")
    print("sidecar, embedded and desktop client isolation ok")


def check_macos_toolchains() -> None:
    darwin = tomllib.loads((ROOT / "mcpp/darwin-arm64/mcpp.toml").read_text(encoding="utf-8"))
    expected = darwin["toolchain"]["default"]
    for manifest in ("desktop/mcpp.toml", "mcpp/desktop-client/mcpp.toml"):
        data = tomllib.loads((ROOT / manifest).read_text(encoding="utf-8"))
        macos = data.get("target", {}).get("aarch64-macos", {})
        selected = macos.get("toolchain", data["toolchain"]["default"])
        if selected != expected:
            raise SystemExit(f"{manifest}: aarch64-macos selects {selected}, expected {expected}")


def check_index_descriptors() -> None:
    descriptors = sorted((ROOT / "3rdparty/mcpp-index/pkgs").glob("*/*.lua"))
    if not descriptors:
        raise SystemExit("no mcpp-index descriptors found")
    available = {}
    for path in descriptors:
        subprocess.run(["mcpp", "xpkg", "parse", str(path), "--all-os"],
                       cwd=ROOT, check=True, capture_output=True, text=True)
        proc = subprocess.run(["mcpp", "xpkg", "parse", str(path), "--format", "json"],
                              cwd=ROOT, check=True, capture_output=True, text=True)
        info = json.loads(proc.stdout)
        versions = info.get("data", {}).get("versions", {})
        available[path.stem] = {v for platform in versions.values() for v in platform}
        if path.name in {"liburing.lua", "mimalloc.lua"}:
            required_platforms = ("linux",)
        elif path.name == "slint-cpp-sdk.lua":
            # slint-cpp-sdk ships tarballs for Linux/macOS; Windows uses the official NSIS installer via NEXUS_SLINT_DIR.
            required_platforms = ("linux", "macosx")
        else:
            required_platforms = ("linux", "macosx", "windows")
        for plat in required_platforms:
            if not versions.get(plat):
                raise SystemExit(f"{path}: missing version entry for platform '{plat}'")
    print(f"mcpp-index descriptors ok ({len(descriptors)} packages validated)")

    # A workspace refresh can retain obsolete patched variants alongside the new pin.
    for lock in (ROOT / "mcpp.lock", ROOT / "desktop/mcpp.lock", *sorted((ROOT / "mcpp").glob("*/mcpp.lock"))):
        packages = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
        seen = set()
        for key, package in packages.items():
            name = key.partition("+p")[0]
            if name in seen:
                raise SystemExit(f"{lock}: duplicate dependency variants for {name}")
            seen.add(name)
            if package["version"] not in available.get(name, set()):
                raise SystemExit(f"{lock}: {key} {package['version']} missing from mcpp-index")
            for entry in package.get("patches", []):
                filename, _, digest = entry.partition("#sha256:")
                patch = lock.parent / filename
                if not patch.is_file() or hashlib.sha256(patch.read_bytes()).hexdigest() != digest:
                    raise SystemExit(f"{lock}: missing or stale patch for {key}: {filename}")
    print("locked dependency versions and patch digests ok")


def has_unguarded_linux_only(path: Path) -> str | None:
    linux_stack: list[bool] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#if"):
            is_linux_guard = "__linux__" in stripped and "!" not in stripped
            linux_stack.append(is_linux_guard or (bool(linux_stack) and linux_stack[-1]))
        elif stripped.startswith("#elif"):
            if linux_stack:
                linux_stack[-1] = "__linux__" in stripped and "!" not in stripped
        elif stripped.startswith("#else"):
            if linux_stack:
                linux_stack[-1] = False
        elif stripped.startswith("#endif"):
            if linux_stack:
                linux_stack.pop()
        elif not any(linux_stack):
            if re.match(r'^#include\s+<linux/', stripped) or stripped.startswith("#error"):
                return f"{path}:{lineno}: unguarded Linux-only directive in unconditional build: {stripped}"
    return None


def check_portable_sources() -> None:
    for pkg_toml in ("src/base/platform/mcpp.toml", "src/net/tun/mcpp.toml"):
        pkg_dir = (ROOT / pkg_toml).parent
        data = tomllib.loads((ROOT / pkg_toml).read_text(encoding="utf-8"))
        for pattern in data.get("build", {}).get("sources", []):
            matches = sorted(pkg_dir.glob(pattern)) if "*" in pattern else [pkg_dir / pattern]
            if not matches:
                raise SystemExit(f"{pkg_toml}: unmatched source pattern '{pattern}'")
            for src in matches:
                if err := has_unguarded_linux_only(src):
                    raise SystemExit(err)
    print("portable build sources ok (platform & tun)")


def check_subproject_opt_profiles() -> None:
    expected_size = {"opt": "z", "lto": True, "strip": True}
    production = {"ndebug": True, "trim_paths": True}
    expected_speed = {**production, "opt": 3, "lto": True, "strip": True}
    root_data = tomllib.loads((ROOT / "mcpp.toml").read_text(encoding="utf-8"))
    ws_profile = root_data.get("workspace", {}).get("profile", {})
    if ws_profile.get("release") != expected_size:
        raise SystemExit(f"mcpp.toml: unexpected [workspace.profile.release]: {ws_profile.get('release')!r}")
    if ws_profile.get("size") != {**production, **expected_size}:
        raise SystemExit(f"mcpp.toml: unexpected [workspace.profile.size]: {ws_profile.get('size')!r}")
    if ws_profile.get("speed") != expected_speed:
        raise SystemExit(f"mcpp.toml: unexpected [workspace.profile.speed]: {ws_profile.get('speed')!r}")

    if not production.items() <= ws_profile["pgo-gen"].items():
        raise SystemExit("mcpp.toml: pgo-gen must use the release assertion and path settings")

    entrypoints = 0
    for path in sorted(ROOT.glob("mcpp/*/mcpp.toml")):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        if "nexus" not in data.get("dependencies", {}):
            continue
        manifest = path.relative_to(ROOT)
        entrypoints += 1
        profile = data.get("profile", {})
        if profile.get("release") != expected_size:
            raise SystemExit(f"{manifest}: unexpected [profile.release]: {profile.get('release')!r}")
        if profile.get("size") != {**production, **expected_size}:
            raise SystemExit(f"{manifest}: unexpected [profile.size]: {profile.get('size')!r}")
        if profile.get("speed") != expected_speed:
            raise SystemExit(f"{manifest}: unexpected [profile.speed]: {profile.get('speed')!r}")
        if "pgo-gen" in profile and profile["pgo-gen"] != ws_profile["pgo-gen"]:
            raise SystemExit(f"{manifest}: [profile.pgo-gen] must match the workspace")
    print(f"workspace & subproject optimization profiles ok ({entrypoints} entrypoints)")


def check_assignable_defines() -> None:
    proc = subprocess.run(
        ["mcpp", "why", "defines", "--offline", "--locked", "--features", "profile-sidecar"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    expected_lines = (
        "net-core NEXUS_SNIFF_INLINE_BYTES = 2048u",
        "net-core NEXUS_STREAM_RELAY_LARGE_BYTES = 131072u",
        "net-core NEXUS_STREAM_RELAY_POOL_CAP = 4u",
        "protocols NEXUS_SS2022_POOL_BUF_BYTES = 131072u",
        "protocols NEXUS_SS2022_POOL_CAP = 16u",
        "relay-runtime NEXUS_RELAY_DIRECT_BUF_BYTES = 131072u",
        "relay-runtime NEXUS_RELAY_DIRECT_POOL_CAP = 32u",
    )
    for snippet in expected_lines:
        if snippet not in proc.stdout:
            raise SystemExit(f"mcpp why defines missing expected entry: {snippet!r}")
    ios_targets = (
        ("src/net/core/mcpp.toml", {"NEXUS_SNIFF_INLINE_BYTES": 1024, "NEXUS_STREAM_RELAY_LARGE_BYTES": 32768, "NEXUS_STREAM_RELAY_POOL_CAP": 2}),
        ("src/protocols/mcpp.toml", {"NEXUS_SS2022_POOL_BUF_BYTES": 32768, "NEXUS_SS2022_POOL_CAP": 4}),
        ("src/relay/mcpp.toml", {"NEXUS_RELAY_DIRECT_BUF_BYTES": 32768, "NEXUS_RELAY_DIRECT_POOL_CAP": 4}),
    )
    for manifest, expected_ios in ios_targets:
        data = tomllib.loads((ROOT / manifest).read_text(encoding="utf-8"))
        ios_defs = data.get("target", {}).get('cfg(os = "ios")', {}).get("defines", {})
        for macro, expected_val in expected_ios.items():
            actual = ios_defs.get(macro, {}).get("default")
            if actual != expected_val:
                raise SystemExit(f"{manifest}: iOS target default for {macro} expected {expected_val}, got {actual!r}")
    print("assignable [defines.<MACRO>] & iOS target defaults ok (7 core macros)")


def check_layer2_proxy_isolation() -> None:
    forbidden = {"protocols", "relay-runtime", "app-config", "app-provider", "nexus"}
    layer2_manifests = (
        "src/net/core/mcpp.toml",
        "src/net/rules/mcpp.toml",
        "src/net/tun/mcpp.toml",
        "src/net/dns/mcpp.toml",
    )
    for manifest in layer2_manifests:
        data = tomllib.loads((ROOT / manifest).read_text(encoding="utf-8"))
        deps = set(data.get("dependencies", {}).keys())
        for feat_deps in data.get("feature-deps", {}).values():
            if isinstance(feat_deps, dict):
                deps.update(feat_deps.keys())
        for target_cfg in data.get("target", {}).values():
            if not isinstance(target_cfg, dict):
                continue
            deps.update(target_cfg.get("dependencies", {}).keys())
            for feat_deps in target_cfg.get("feature-deps", {}).values():
                if isinstance(feat_deps, dict):
                    deps.update(feat_deps.keys())
        leaked = sorted(deps & forbidden)
        if leaked:
            raise SystemExit(f"{manifest}: Layer 2 package must not depend on proxy/app packages: {leaked}")
    proc = subprocess.run(
        ["mcpp", "why", "defines", "--offline", "--locked"],
        cwd=ROOT / "tests/net-core-consumer", check=True, capture_output=True, text=True,
    )
    if "net-core NEXUS_SNIFF_INLINE_BYTES = 4096u" not in proc.stdout:
        raise SystemExit(f"net-core-consumer override for NEXUS_SNIFF_INLINE_BYTES missing:\n{proc.stdout}")
    print("Layer 2 proxy-free isolation ok (net-core, policy, tun, dns + net-core-consumer)")


def check_protocol_horizontal_isolation() -> None:
    cases = (
        ("masque-outbound", ("hysteria2",)),
        ("masque-host", ("hysteria2",)),
        ("naive-client", ("masque", "hysteria2")),
        ("naive", ("masque", "hysteria2")),
        ("xhttp-vless-client", ("masque", "hysteria2")),
        ("xhttp-vless", ("masque", "hysteria2")),
    )
    for feature, forbidden_prefixes in cases:
        proc = subprocess.run(
            ["mcpp", "why", "features", "--format", "json", "--offline", "--locked", "--features", feature],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        payload = json.loads(proc.stdout)
        pkgs = payload.get("data", {}).get("packages", [])
        leaked = []
        for pkg in pkgs:
            pkg_name = pkg.get("name", "")
            for active in pkg.get("features", {}).get("active", []):
                if any(active.startswith(prefix) for prefix in forbidden_prefixes):
                    leaked.append(f"{pkg_name}/{active}")
        if leaked:
            raise SystemExit(f"horizontal protocol coupling under --features {feature}: {sorted(leaked)}")
    print(f"protocol horizontal isolation ok ({len(cases)} feature graphs)")


if __name__ == "__main__":
    check_sidecar_features()
    check_assignable_defines()
    check_layer2_proxy_isolation()
    check_protocol_horizontal_isolation()
    check_subproject_opt_profiles()
    check_macos_toolchains()
    check_index_descriptors()
    check_portable_sources()
