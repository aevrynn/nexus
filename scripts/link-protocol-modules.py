#!/usr/bin/env python3
"""Link matching optional protocol modules from the same LLVM objects as the host."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile


def symbols(nm, objects, *flags):
    output = subprocess.check_output([nm, "--format=just-symbols", *flags, *objects], text=True)
    return {s for s in output.splitlines() if s and not s.endswith(":")}


def link(record, program, output):
    last = json.loads(record.read_text())["data"]
    if last["status"] != "ok":
        raise RuntimeError("no successful build to link")
    result = Path(last["result"])
    data = json.loads(result.read_text())["data"]
    if not any(item["name"] == program and item["kind"] == "bin" for item in data["artifacts"]):
        raise RuntimeError("executable missing from the selected mcpp build")
    os.chdir(data["configuration"]["outputDir"])
    plan = result.with_name("build.ninja").read_text()
    cxx = Path(re.search(r"^cxx\s+= (.+)", plan, re.M)[1])
    nm = cxx.with_name("llvm-nm")
    match = re.search(rf"^build bin/{program} : cxx_link (.+)\n  unit_ldflags = (.*)", plan, re.M)
    if not match:
        raise RuntimeError("missing mcpp executable link plan")
    args = shlex.split(re.search(r"^ldflags\s+= (.+)", plan, re.M)[1]) + shlex.split(match[2])
    args = [a for a in args if not a.startswith("-Wl,-rpath,")]
    entry_points = {
        "snell": ("nx_snell", "nx_snell_inbound", "nx_snell_registry"),
        "ssh": ("nx_ssh",),
        "shadowtls": ("nx_shadowtls", "nx_shadowtls_inbound"),
        "openconnect": ("nx_openconnect", "nx_openconnect_raw"),
        "openvpn": ("nx_openvpn", "nx_openvpn_raw"),
    }
    if program == "nxd":
        entry_points["openvpn"] += ("nx_openvpn_server",)
    groups = {name: [] for name in entry_points}
    host = []
    for obj in shlex.split(match[1]):
        # Ninja passes only explicit inputs to $in. PGO profiles are implicit dependencies.
        if obj in ("|", "||", "|@"):
            break
        leaf = Path(obj).name
        stream = leaf.split(".", 1)[0].split("_", 1)[0]
        if "/mcpplibs_relay-runtime/" in obj and stream in {"snell", "ssh", "shadowtls"}:
            groups[stream].append(obj)
        elif "/proxy/" in obj and Path(obj).parent.name in {"snell", "ssh", "shadowtls"}:
            groups[Path(obj).parent.name].append(obj)
        elif "/endpoints/openvpn_server" in obj:
            # Only the interface belongs to the host. Client builds never
            # include a server implementation, even inside their module.
            if obj.endswith("/openvpn_server.m.o"):
                host.append(obj)
            elif program == "nxd":
                groups["openvpn"].append(obj)
        elif "/endpoints/openvpn_" in obj and not obj.endswith("/openvpn_dispatch.o"):
            groups["openvpn"].append(obj)
        elif "/vpn/openvpn/" in obj and not obj.endswith(("/ovpn_parser.o", "/ovpn_parser.m.o")):
            groups["openvpn"].append(obj)
        elif "/vpn/openconnect/" in obj or "/endpoints/openconnect_" in obj:
            groups["openconnect"].append(obj)
        else:
            host.append(obj)
    output.parent.mkdir(parents=True, exist_ok=True)
    if not any(path.endswith("/protocol_modules.o") for path in host):
        raise RuntimeError("protocol module dispatch missing from host")
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        # Do not let an updated process bind to an older C++ module, even when
        # its entry symbol still happens to have the same spelling.
        stamp = hashlib.sha256(program.encode())
        inputs = [p for p in host if "/mcpplibs_relay-runtime/" in p or "/mcpplibs_app-config/" in p]
        for objects in groups.values():
            inputs.extend(objects)
        for path in sorted(inputs):
            stamp.update(Path(path).read_bytes())
        key = "nx_build_" + stamp.hexdigest()[:32]
        def marker(name, body):
            obj = temp / (name + ".o")
            subprocess.run([cxx, "-x", "c", "-fPIC", "-c", "-", "-o", obj], input=body, text=True, check=True)
            return obj
        host.append(str(marker("host", f"void {key}(void) {{}}")))
        guard = marker("guard", f"extern void {key}(void); __attribute__((constructor)) static void verify(void) {{ {key}(); }}")
        imports = set()
        for group, objects in groups.items():
            entries = entry_points[group]
            exports = symbols(nm, objects, "--defined-only", "--extern-only")
            aliases = []
            for entry in entries:
                # Match the factory declaration, never a template instantiated
                # with one of its local lambdas as a parameter.
                prefix = re.compile(rf"^_ZN5relay(?:9endpoints)?W5relay(?:W9endpointsW14openvpn_server)?{len(entry)}{entry}E")
                matches = [s for s in exports if prefix.match(s)]
                if len(matches) != 1:
                    raise RuntimeError(f"expected one {entry} factory, found {len(matches)}")
                symbol = matches[0]
                aliases.extend([f"-Wl,-u,{symbol}", f"-Wl,--defsym,{entry}={symbol}"])
            version = temp / "public.map"
            version.write_text("{ global: " + "; ".join(entries) + "; local: *; };\n")
            dest = output.with_name(program + "-" + group + ".so")
            subprocess.run([cxx, "--no-default-config", "-fuse-ld=lld", "-shared", "-nostdlib++",
                            "-s", "--rtlib=compiler-rt", "--unwindlib=none", "-flto", "-Wl,--gc-sections,-z,now,-z,relro,-z,noexecstack",
                            "-Wl,--version-script=" + str(version), *aliases, *objects, guard, "-o", dest], check=True)
            dest.chmod(0o755)
            required = symbols(nm, [dest], "--undefined-only", "--dynamic")
            if group == "openvpn" and any(re.match(r"_ZN[KVR]*7openvpn", sym) for sym in required):
                raise RuntimeError("OpenVPN module still depends on host protocol code")
            imports.update(required)
        dynamic = temp / "exports.list"
        dynamic.write_text("{\n" + "".join(f"  {s};\n" for s in sorted(imports) if re.fullmatch(r"\w+", s)) + "};\n")
        rsp = temp / "host.rsp"
        rsp.write_text("\n".join(host))
        subprocess.run([cxx, "@" + str(rsp), "-o", output, *args,
                        "-Wl,--export-dynamic-symbol-list=" + str(dynamic)], check=True)
        output.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("record", type=Path)
    parser.add_argument("program", choices=["nxd", "nxp"])
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    link(options.record.resolve(), options.program, options.output.absolute())
