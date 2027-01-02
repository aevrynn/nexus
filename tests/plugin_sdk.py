"""Use the release archive as an external C++ consumer would."""
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import argparse
import ctypes
import hashlib
import json
import shutil
import subprocess
import sys
from plugin_fixtures import FixtureBuilder
from sdk_modules import build_isolated, linux_modules, public_sdk, verify_traffic

ROOT = Path(__file__).resolve().parents[1]


def run(*args, ok=True, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=40, **kwargs)
    assert (result.returncode == 0) == ok, (args, result.stdout, result.stderr)
    return result.stdout


def unpack_sdk(tmp):
    run(sys.executable, ROOT / "scripts/package-plugin-sdk.py", "--version", "test", "--out-dir", tmp)
    sdk = tmp / "nexus-plugin-sdk-test"
    files = {f"include/nexus/{p.name}": p for p in public_sdk()}
    for tool in ("README.md", "index.html", "editor.js", "install.py"):
        files[tool] = ROOT / "tools/plugin-sdk" / tool
    with ZipFile(sdk.with_suffix(".zip")) as archive:
        assert sorted(archive.namelist()) == sorted(f"{sdk.name}/{name}" for name in files)
        archive.extractall(tmp)
    for name, source in files.items():
        assert (sdk / name).read_bytes() == source.read_bytes(), name
    return sdk


def verify_views(builder, tmp):
    # This module runs with the same release flags as the packaged plugins.
    # Execute each check even under NDEBUG and contain failures at the C entry.
    source = tmp / "sdk_views.cppm"
    shutil.copyfile(ROOT / "tests/fixtures/sdk_views.cppm", source)
    include = builder.include / "nexus"
    module = builder(tmp / "views.so", "-Wall", "-Wextra", "-Werror", source=source,
                     imports=[include / "box.cppm", include / "stun.cppm"])
    entry = ctypes.CDLL(str(module)).nexus_protocol
    entry.argtypes, entry.restype = [], ctypes.c_void_p
    if not entry():
        raise AssertionError("C++26 SDK consumer rejected the descriptor")


def verify(host, tmp, *, wireguard=False):
    sdk = unpack_sdk(tmp)
    builder = FixtureBuilder(tmp, include=sdk / "include")
    verify_views(builder, tmp)
    library = builder(tmp / "probe.so")
    if any(host.with_name(name).is_file() for name in linux_modules()):
        from linux_protocol_modules import verify_module_abi
        verify_module_abi(host)
        standalone = build_isolated(tmp, sdk / "include")
        independent = standalone / "nxd"
        shutil.copy2(host, independent)
        verify_module_abi(independent)
        verify_install_locations(host, standalone, library, tmp)
        verify_traffic(independent, sdk / "include", wireguard=wireguard)
    verify_editor(host, sdk, library, tmp)


def verify_install_locations(host, standalone, library, tmp):
    # The host must reject a different descriptor.
    if host.with_name("nxd-trojan.so").is_file():
        from linux_protocol_modules import outbound_config
        from e2e_harness import nexus_process, reload_signal
        from quic_loopback import free_port
        import socket
        local = tmp / "nxd"
        shutil.copy2(host, local)
        socks = host.with_name("nxd-socks5.so")
        if not local.with_name(socks.name).exists():
            shutil.copy2(socks, local.with_name(socks.name))
        module = tmp / "nxd-trojan.so"
        password = tmp / "password"
        password.write_text("test-only-password")
        password.chmod(0o600)
        cfg = tmp / "trojan.kdl"
        cert = tmp / "ca.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", "/CN=localhost", "-days", "1", "-keyout", tmp / "key.pem", "-out", cert)
        cfg.write_text(outbound_config("trojan", free_port(socket.SOCK_STREAM), password, None, cert))
        shutil.copyfile(library, module)
        bad = subprocess.run([local, "run", "--config", cfg], capture_output=True, timeout=5)
        assert bad.returncode == 1 and b"incompatible protocol module nxd-trojan" in bad.stderr, bad
        shutil.copyfile(standalone / module.name, module)
        with nexus_process(local, cfg) as proc:
            reload_signal(proc)
        # Exercise installed prefixes independently of the build directory.
        prefix = tmp / "prefix"
        program = prefix / "bin/nxd"
        program.parent.mkdir(parents=True)
        shutil.copy2(host, program)
        shutil.copy2(socks, program.with_name(socks.name))
        for relative in ("bin", "lib64/nexus", "lib/nexus"):
            candidate = prefix / relative / module.name
            candidate.parent.mkdir(parents=True, exist_ok=True)
            # A broken higher-priority module must not silently select a
            # working lower-priority copy. Missing modules also need guidance.
            if relative != "bin":
                candidate.write_bytes(b"broken")
            bad = subprocess.run([program, "run", "--config", cfg], capture_output=True, timeout=5)
            assert bad.returncode == 1 and b"restart nxd" in bad.stderr, bad
            shutil.copy2(module, candidate)
            with nexus_process(program, cfg) as proc:
                reload_signal(proc)
                assert str(candidate.resolve()) in Path(f"/proc/{proc.pid}/maps").read_text()
    if host.with_name("nxd-shadowsocks.so").is_file():
        from bench_ss2022_udp import configs
        from e2e_harness import nexus_process, reload_signal
        local = tmp / "nxd"
        shutil.copy2(host, local)
        socks = host.with_name("nxd-socks5.so")
        if not local.with_name(socks.name).exists():
            shutil.copy2(socks, local.with_name(socks.name))
        module = tmp / "nxd-shadowsocks.so"
        server, _, client, _ = configs(tmp, "aes-128-gcm")
        shutil.copyfile(library, module)
        for cfg in (server, client):
            cfg.write_text('log { privacy "verbose"; }\n' + cfg.read_text())
            bad = subprocess.run([local, "run", "--config", cfg], capture_output=True, timeout=5)
            assert bad.returncode == 1 and b"incompatible protocol module nxd-shadowsocks" in bad.stderr, bad
        shutil.copyfile(standalone / module.name, module)
        for cfg in (server, client):
            with nexus_process(local, cfg) as proc:
                reload_signal(proc)


def verify_editor(host, sdk, library, tmp):
    destination = tmp / 'installed "native"'
    manifest = tmp / "source.json"
    manifest.write_text(json.dumps({"library": "probe", "protocols": [
        {"role": "outbounds", "name": "block", "fields": [{"name": "mode", "type": "enum", "values": ["client", "server"], "default": "client"}]}]}))
    digest = hashlib.sha256(library.read_bytes()).hexdigest()
    install = [sys.executable, sdk / "install.py", library, manifest, destination, "--sha256"]
    run(*install, "0" * 64, ok=False)
    assert not destination.exists()
    installed = Path(run(*install, digest).strip())
    run(*install, digest, ok=False)
    assert (destination / library.name).read_bytes() == library.read_bytes()
    result = run("node", "-e", r'''
const {renderKdl,validate} = require("./editor.js");
const assert = require("node:assert/strict");
const info = validate(JSON.parse(require("node:fs").readFileSync(process.argv[1])));
const p = info.protocols[0];
const values = {tag:"edge",host:"127.0.0.1",port:"443",fields:{mode:"client"}};
assert.throws(() => renderKdl(info,p,{...values, port:"65536"}));
assert.throws(() => validate({...info,library:'x" {}'}));
assert.throws(() => validate({...info,library:"a".repeat(256)}));
assert.throws(() => validate({...info,protocols:[{...p,name:"a.b"}]}));
assert.throws(() => validate({library:"local", module:"bad.name",protocols:[p]}));
assert.throws(() => validate({library:"local", module:"a".repeat(256),protocols:[p]}));
assert.throws(() => validate({...info,protocols:[p,p]}));
assert.throws(() => validate({...info,path:"relative.so"}));
assert.throws(() => renderKdl(info,p,{...values,fields:{mode:"x\n"}}));
for (const role of ["inbounds","services","endpoints","outbounds"]) {
    const q = {role,fields:[{name:"a",type:"integer"},{name:"b",type:"boolean"}]};
    const data = validate({library:"probe",module:"local",protocols:[q]});
    const text = renderKdl(data,q,{...values,fields:{a:"42",b:"true"}});
    assert(text.includes('- "probe" module="local"'));
    assert(text.includes(role + " {") && text.includes("a 42") && text.includes("b #true"));
}
assert.throws(() => renderKdl(info,p,{...values,fields:{mode:"invalid"}}));
const schema = q => validate({...info,protocols:[q]});
for (const field of [
    {type:"enum",values:["a","a"]}, {type:"enum",values:["a"],default:"b"},
    {type:"integer",default:"1"}, {type:"integer",default:1.5},
    {type:"string",secret:true}, {type:"boolean",optional:"yes"}
]) assert.throws(() => schema({...p,fields:[{name:"mode",...field}]}));
for (const common of [["host-tls"], ["unknown"], ["detour","detour"]])
    assert.throws(() => schema({...p,common}));
const q = {...p,common:["host-stream","host-tls","host-password-file","detour"],fields:[
    {name:"count",type:"integer",default:0}, {name:"flag",type:"boolean",default:false},
    {name:"opt",type:"string",optional:true,default:"hint"}
]};
const common = {"host-stream":"direct","host-tls":"localhost","host-password-file":"/private/key",detour:"up"};
const text = renderKdl(schema(q),q,{...values,fields:{opt:""},common});
assert(text.includes("count 0") && text.includes("flag #false") && !text.includes("hint"));
assert(text.includes('host-tls { server-name "localhost"; verify #true; }') &&
       text.includes('host-password-file "/private/key"') && text.includes('detour "up"'));
assert.throws(() => renderKdl(info,q,{...values,common:{...common,"host-password-file":"relative"}}));
const handler = {role:"services",common:["control-http"],listenerUsers:true};
const grant = {tag:"accounts",common:{"control-http":"/server/v1 /panel"}};
assert.throws(() => renderKdl(schema(handler),handler,grant));
const renderPanel = path => renderKdl(schema(handler),handler,{...grant,allowUsers:true,common:{"control-http":path}});
for (const bad of ["/v1", "/v1/users", "/metrics", "/a/..", "/a /a/users", "/a//b", "/"])
    assert.throws(() => renderPanel(bad));
const panel = renderPanel("/server/v1/ /panel");
assert(panel.includes("listener-users") && panel.includes('control-http "/server/v1" "/panel" users=#true'));
console.log(renderKdl(info,p,{...values,fields:{}}));
''', installed, cwd=sdk)
    cfg = tmp / "check.kdl"
    cfg.write_text(result.replace('outbounds {', 'outbounds {\n    direct') + '''inbounds { socks5 "local" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
routing { final "edge"; }
''')
    run(host, "check", "--config", cfg)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", type=Path)
    parser.add_argument("--require-modules", action="store_true")
    parser.add_argument("--wireguard", action="store_true",
                        help="also run isolated WireGuard peer tests (requires network namespaces, ip and wg)")
    args = parser.parse_args()
    host = args.host.resolve(strict=True)
    if args.require_modules or args.wireguard:
        for module in linux_modules():
            if not host.with_name(module).is_file():
                parser.error(f"expected {module} beside the modular host")
    with TemporaryDirectory() as tmp:
        verify(host, Path(tmp), wireguard=args.wireguard)
    print("SDK archive, C++ consumers, installation and rendered KDL passed")
