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


def resolve_features(features: str) -> dict[str, dict]:
    proc = subprocess.run(
        ["mcpp", "why", "features", "--format", "json", "--offline", "--locked", "--features", features],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    return {pkg["package"]["name"]: pkg for pkg in json.loads(proc.stdout)["data"]["packages"]}


def check_sidecar_features() -> None:
    for profile, required, expected_forbidden in (
        ("runtime-only", {"runtime-only"}, {"client-only", "management", "split-tools"}),
        ("split-tools", {"split-tools", "management"}, {"client-only", "runtime-only"}),
        ("profile-sidecar", REQUIRED_SIDECAR, FORBIDDEN_SIDECAR),
        ("profile-embedded", REQUIRED_EMBEDDED, FORBIDDEN_EMBEDDED),
        ("profile-desktop-client", {"client-only", "runtime-only", "control-http-json", "metrics-openmetrics", "trojan-client", "naive-client"},
         {"ktls", "io-uring", "control-http", "trojan", "naive", "masque-ip-server", "management", "split-tools"}),
    ):
        root_pkg = resolve_features(profile)["nexus"]
        by_name = {item["name"]: item for item in root_pkg["features"]["list"]}
        default_features = {name for name, info in by_name.items() if info.get("default")}
        if default_features != {"io-uring", "management", "dns-fakeip"}:
            raise SystemExit(f"unexpected root default features: {sorted(default_features)}")

        active_root = set(root_pkg["features"]["active"])
        closure = profile_closure(root_pkg, profile)
        if "protocol-modules" in active_root:
            raise SystemExit(f"{profile} must not require Linux loadable modules")
        expected_active = default_features | closure
        if active_root != expected_active:
            raise SystemExit(
                f"unexpected active features under {profile}: "
                f"extra={sorted(active_root - expected_active)}, missing={sorted(expected_active - active_root)}"
            )

        missing = sorted(required - closure)
        leaked = sorted(expected_forbidden & closure)
        if missing or leaked:
            raise SystemExit(f"{profile} isolation failed: missing={missing}, leaked={leaked}")

    for consumer, expected_features in (
        ("mcpp/android-arm64/mcpp.toml", {"profile-desktop-client", "android-sidecar"}),
        ("mcpp/darwin-arm64/mcpp.toml", {"profile-sidecar", "management"}),
        ("mcpp/windows-x64/mcpp.toml", {"profile-sidecar", "management"}),
        ("mcpp/ios-arm64/mcpp.toml", {"profile-embedded", "management"}),
        ("mcpp/desktop-client/mcpp.toml", {"profile-desktop-client"}),
        ("mcpp/linux-glibc/mcpp.toml", set()),
    ):
        data = tomllib.loads((ROOT / consumer).read_text(encoding="utf-8"))
        nexus_dep = data.get("dependencies", {}).get("nexus", {})
        if nexus_dep.get("default-features") is not False or set(nexus_dep.get("features", [])) != expected_features:
            raise SystemExit(f"{consumer}: expected default-features = false and {sorted(expected_features)}")
        if consumer in {"mcpp/android-arm64/mcpp.toml", "mcpp/ios-arm64/mcpp.toml"}:
            features = set()
            for feature in expected_features:
                features.update(profile_closure(root_pkg, feature))
            required = ({"ss2022-client", "vless-client", "hy2-client", "tuic-client", "dns-fakeip"}
                        if "android" in consumer else REQUIRED_EMBEDDED)
            if "protocol-modules" in features or not required <= features:
                raise SystemExit(f"{consumer}: invalid built-in protocols, missing {sorted(required - features)}")
        entry = "nxp" if consumer == "mcpp/android-arm64/mcpp.toml" else "nxd"
        if consumer != "mcpp/ios-arm64/mcpp.toml" and data["targets"][entry]["main"] != {"from": "nexus/nexus-cli"}:
            raise SystemExit(f"{consumer} must build nxd from the nexus-cli entry")

    glibc = tomllib.loads((ROOT / "mcpp/linux-glibc/mcpp.toml").read_text(encoding="utf-8"))
    server = {"nexus/profile-linux-base", "nexus/tailscale-outbound"}
    for preset, expected in (
        ("server", server),
        ("daemon", {"server"}),
        ("full", {"daemon", "nexus/runtime-only"}),
        ("tools", {"server", "nexus/split-tools"}),
        ("split-tools", {"daemon", "tools"}),
        ("client-only", {"nexus/profile-client-only", "nexus/distribution-client"}),
    ):
        if set(glibc["features"][preset]) != expected:
            raise SystemExit(f"unexpected glibc {preset} feature set, expected {sorted(expected)}")
    root = tomllib.loads((ROOT / "mcpp.toml").read_text(encoding="utf-8"))
    for manifest, target, feature in (
        (root, "nexus-tools-cli", "split-tools"), (root, "nxc", "split-tools"),
        (glibc, "nxd", "daemon"), (glibc, "nxc", "tools"), (glibc, "nxp", "client-only"),
    ):
        if manifest["targets"][target].get("required_features") != [feature]:
            raise SystemExit(f"{manifest['package']['name']} target {target} must require {feature}")
    for target, entry in (("nxd", "nexus-cli"), ("nxc", "nexus-tools-cli")):
        if root["targets"][target]["main"] != root["targets"][entry]["main"]:
            raise SystemExit(f"root {target} must use the {entry} entry")
    for target, entry in (("nxp", "nexus-cli"), ("nxc", "nexus-tools-cli")):
        if glibc["targets"][target]["main"] != {"from": f"nexus/{entry}"}:
            raise SystemExit(f"glibc {target} must use the {entry} entry")
    desktop = tomllib.loads((ROOT / "desktop/mcpp.toml").read_text(encoding="utf-8"))
    if desktop["targets"]["nxui"]["kind"] != "bin":
        raise SystemExit("desktop must build nxui")
    management = set(root["features"]["management"]["sources"])
    runtime = set(root["features"]["runtime-only"]["sources"])
    if not management or runtime != {"!" + source for source in management}:
        raise SystemExit("runtime-only must exclude the management sources enabled by root defaults")
    print("Linux service, management tools, sidecar and embedded isolation ok")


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
        if path.name == "liburing.lua":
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
    release = {"opt": "z", "lto": True, "strip": True}
    training = {"opt": "z", "ndebug": True, "trim_paths": True, "lto": False, "strip": False}
    root_data = tomllib.loads((ROOT / "mcpp.toml").read_text(encoding="utf-8"))
    profiles = {Path("mcpp.toml"): root_data["workspace"]["profile"]}

    for path in sorted(ROOT.glob("mcpp/*/mcpp.toml")):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        if "nexus" in data.get("dependencies", {}):
            profiles[path.relative_to(ROOT)] = data.get("profile", {})

    linux_release = {
        "opt": 3, "lto": True, "strip": True, "ndebug": True, "trim_paths": True,
        "ldflags": ["-Wl,--lto-O3", "-Wl,--lto-CGO3"],
    }
    pgo_targets = {"android-arm64", "darwin-arm64", "windows-x64", "desktop-client"}
    for manifest, profile in profiles.items():
        if manifest.parent.name == "linux-glibc":
            if profile != {"release": linux_release}:
                raise SystemExit(f"{manifest}: expected a single O3 Full LTO release profile")
            continue
        if profile.get("release") != release:
            raise SystemExit(f"{manifest}: unexpected [profile.release]: {profile.get('release')!r}")
        needs_training = manifest.parent == Path(".") or manifest.parent.name in pgo_targets
        if (needs_training or "pgo-gen" in profile) and profile.get("pgo-gen") != training:
            raise SystemExit(f"{manifest}: unexpected [profile.pgo-gen]: {profile.get('pgo-gen')!r}")
    print(f"workspace & subproject optimization profiles ok ({len(profiles) - 1} entrypoints)")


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


def check_compression_features() -> None:
    compression = {"zlib", "brotli", "zstd"}
    for features, expected in (
        ("srs", {"zlib"}),
        ("tls-certificate-compression", compression),
        ("srs,tls-certificate-compression", compression),
    ):
        packages = resolve_features(features)
        policy = set(packages["policy"]["features"]["active"])
        if compression.intersection(packages) != expected or "zlib" not in policy:
            raise SystemExit(f"{features}: incorrect compression dependencies or missing shared zlib")
        if ("srs" in policy) != ("srs" in features.split(",")):
            raise SystemExit(f"{features}: SRS must remain independently selectable")
    print("shared zlib and optional certificate compression ok")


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
        leaked = []
        for pkg_name, pkg in resolve_features(feature).items():
            for active in pkg["features"]["active"]:
                if active.startswith(forbidden_prefixes):
                    leaked.append(f"{pkg_name}/{active}")
        if leaked:
            raise SystemExit(f"horizontal protocol coupling under --features {feature}: {sorted(leaked)}")
    print(f"protocol horizontal isolation ok ({len(cases)} feature graphs)")


if __name__ == "__main__":
    check_sidecar_features()
    check_assignable_defines()
    check_layer2_proxy_isolation()
    check_compression_features()
    check_protocol_horizontal_isolation()
    check_subproject_opt_profiles()
    check_macos_toolchains()
    check_index_descriptors()
    check_portable_sources()
