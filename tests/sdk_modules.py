"""Build every distributed protocol in isolation against the unpacked SDK."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PLUGINS = ROOT / "plugins"
MANIFEST = ROOT / "packaging/protocol-modules.list"


def public_sdk(root=ROOT):
    directory = root / "include/nexus"
    return [directory / "core_c_api.h", *sorted(directory.glob("protocol_*.h")),
            *sorted(directory.glob("protocol_*.hpp")), *sorted(directory.glob("*.cppm"))]


def declared_modules():
    with (PLUGINS / "plugins.toml").open("rb") as source:
        return tomllib.load(source)["module"]


def linux_modules():
    modules = declared_modules()
    targets = [[name, *spec["platforms"]] for name, spec in sorted(modules.items())]
    packages = [line.split() for line in MANIFEST.read_text(encoding="utf-8").splitlines()]
    if packages != targets:
        raise AssertionError((packages, targets))
    return [f"nxd-{name}.so" for name, *platforms in targets if "linux" in platforms]


def declarations():
    """Keep static feature gates, dynamic packages and source declarations in sync."""
    host = ROOT / "src/protocols"
    modules = declared_modules()
    rows = [line.split() for line in (PLUGINS / "plugins.list").read_text(encoding="utf-8").splitlines()]
    expected = [[f"{spec['family']}/{name}", spec["feature"], *spec.get("dependencies", [])]
                for name, spec in sorted(modules.items())]
    if rows != expected:
        raise AssertionError((rows, expected))
    features = tomllib.loads((host / "mcpp.toml").read_text(encoding="utf-8"))["features"]
    registrations = (host / "module_adapters.inc").read_text(encoding="utf-8")
    gates = re.findall(r"#ifdef\s+MCPP_FEATURE_(\w+)\s+NX_MODULE\((\w+)\)", registrations)
    selected = []
    for directory, feature, *_ in rows:
        if feature not in features:
            raise AssertionError(feature)
        selected.append((feature.upper().replace("-", "_"), Path(directory).name))
    if sorted(gates) != sorted(selected):
        raise AssertionError((gates, selected))
    return rows


def verify_host_boundary():
    from protocol_toolchain import check_host_unit

    check_host_unit({"file": "src/relay/plugin/plugin_stream_config.cpp", "arguments": ["clang++"]})
    check_host_unit({"file": "src/protocols/plugin_keys.cppm", "arguments": ["clang++"]})
    check_host_unit({"file": "src/protocols/module_loader.cppm",
                     "arguments": ["clang-cl", "/DMCPP_FEATURE_PROTOCOL_MODULES=1"]})
    for source, flags in (
            ("plugins/proxy/trojan/plugin.cppm", []),
            (r"C:\nexus\plugins\vpn\openvpn\plugin_wire.cpp", []),
            ("/repo/plugins/service/tor/plugin_control.private.cppm", []),
            ("mcpplibs.protocols/vpn/openvpn/plugin_wire.cpp", []),
            ("src/protocols/proxy/trojan/plugin.cppm", []),  # stale host build database
            ("src/protocols/module_loader.cppm", []),
            ("src/relay/plugin/plugin_pool.cppm", ["-fmodule-file=plugin.ssh=private.pcm"]),
            ("src/relay/plugin/plugin_handshake.cpp", ["-DNEXUS_STATIC_PLUGIN"]),
            ("src/relay/plugin/plugin_handshake.cpp", ["/D", "NEXUS_STATIC_PLUGIN=1"])):
        try:
            check_host_unit({"file": source, "arguments": ["clang++", *flags]})
        except RuntimeError as error:
            if "host" not in str(error):
                raise
        else:
            raise AssertionError((source, flags))


def build_isolated(tmp, include):
    """Build the shipped set with no host tree, lock file or mcpp build results."""
    from plugin_fixtures import fixture_compiler
    from protocol_toolchain import dependency_root

    verify_host_boundary()
    root = tmp / "independent build"
    plugins = root / "external plugins"
    out = root / "bin"

    def copy(source, dest):
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)

    for filename in ("scripts/build-protocol-modules.py", "scripts/protocol_toolchain.py",
                     "packaging/protocol-modules.list"):
        copy(ROOT / filename, root / filename)
    copy(PLUGINS / "plugins.list", plugins / "plugins.list")
    names = set(linux_modules())
    dependencies = set()
    for directory, _, *deps in declarations():
        if f"nxd-{Path(directory).name}.so" not in names:
            continue
        dependencies.update(dep for dep in deps if not dep.startswith("plugin.sdk."))
        for pattern in ("plugin.cppm", "plugin_*.cppm", "plugin_*.cpp", "*.inc"):
            for source in (PLUGINS / directory).glob(pattern):
                copy(source, plugins / directory / source.name)
    args = [sys.executable, root / "scripts/build-protocol-modules.py", "--platform", "linux",
            "--clang", fixture_compiler(), "--include", include, "--source-root", plugins,
            "--out-dir", out]
    env = {**os.environ, "MCPP_HOME": str(root / "empty-registry")}
    env.pop("PYTHONPATH", None)
    # Exercise both import forms. A host module, a sibling protocol and an
    # undeclared SDK module must all fail before any compiler jobs start.
    unit = plugins / "proxy/trojan/plugin_unlisted.cppm"
    unit.write_text("export module plugin.trojan.unlisted;\n"
                    "import relay.plugin;\nimport plugin.vless;\nexport import plugin.sdk.box;\n",
                    encoding="utf-8")
    result = subprocess.run([*args, "--module", "trojan"], cwd=root, env=env, text=True,
                            capture_output=True, timeout=30)
    unit.unlink()
    if not result.returncode or "undeclared import" not in result.stderr:
        raise AssertionError(result)
    for name in ("relay.plugin", "plugin.vless", "plugin.sdk.box"):
        if name not in result.stderr:
            raise AssertionError(result.stderr)
    if any(out.iterdir()):
        raise AssertionError("a failed build published an image")
    for dep in sorted(dependencies):
        if dep in ("argon2", "boringssl-crypto"):
            recipe = Path("3rdparty/mcpp-index/pkgs") / dep[0] / (dep + ".lua")
            copy(ROOT / recipe, root / recipe)
        args.extend(["--dependency", f"{dep}={dependency_root(dep, 'linux')}"])
    subprocess.run(args, cwd=root, env=env, check=True, timeout=1200)
    built = {file.name for file in out.iterdir()}
    if not names or names != built:
        raise AssertionError(names ^ built)
    return out


def verify_traffic(core, include, *, wireguard=False):
    """Exercise SDK-built modules in a clean installation, including negative paths."""
    from e2e_harness import echo_pair, make_cert
    from naive_h2_h3_connect_udp_e2e import suite_4_naive_h2, suite_5_naive_h3_and_both
    from protocols_e2e import run_e2e
    from sdk_mesh import verify as verify_mesh
    from sdk_vpn import verify as verify_vpn

    def run(test, *args):
        subprocess.run([sys.executable, ROOT / "tests" / test, *args],
                       env={**os.environ, "NEXUS_BIN": str(core)}, check=True, timeout=240)

    run("protocol_plugin_e2e.py", core, "--include", include)
    run("snell_hopping_dashboard_rule_explain_e2e.py", "--transports-only")
    run_e2e(core)
    with echo_pair() as (port, _):
        root = core.parent / "http"
        root.mkdir()
        cert, key = make_cert(root)
        suite_4_naive_h2(core, root, port, cert, key)
        suite_5_naive_h3_and_both(core, root, port, cert, key)
    run("ssh_outbound_e2e.py")
    verify_vpn(core)
    verify_mesh(core)
    if wireguard:
        run("wireguard_multi_peer_e2e.py", core)
