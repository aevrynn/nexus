#!/usr/bin/env python3
"""Link matching optional protocol modules from the same LLVM objects as the host."""
from pathlib import Path
import argparse
import hashlib
import os
import re
import shlex
import subprocess
import tempfile


def symbols(nm, objects, *flags):
    output = subprocess.check_output([nm, "--format=just-symbols", *flags, *objects], text=True)
    return {s for s in output.splitlines() if s and not s.endswith(":")}


def link(build, program, output):
    os.chdir(build)
    plan = Path("build.ninja").read_text()
    cxx = Path(re.search(r"^cxx\s+= (.+)", plan, re.M)[1])
    nm = cxx.with_name("llvm-nm")
    match = re.search(rf"^build bin/{program} : cxx_link (.+)\n  unit_ldflags = (.*)", plan, re.M)
    if not match:
        raise RuntimeError("missing mcpp executable link plan")
    args = shlex.split(re.search(r"^ldflags\s+= (.+)", plan, re.M)[1]) + shlex.split(match[2])
    args = [a for a in args if not a.startswith("-Wl,-rpath,")]
    groups = {"snell": [], "openconnect": []}
    host = []
    for obj in shlex.split(match[1]):
        if "/mcpplibs_relay-runtime/" in obj and obj.endswith(("/snell.o", "/snell_inbound.o")):
            groups["snell"].append(obj)
        elif "/vpn/openconnect/" in obj or "/endpoints/openconnect_" in obj:
            groups["openconnect"].append(obj)
        elif obj.endswith(("/snell/http_obfs.o", "/snell/tls_obfs.o")):
            groups["snell"].append(obj)
        else:
            host.append(obj)
    output.parent.mkdir(parents=True, exist_ok=True)
    if not any(path.endswith("/protocol_modules.o") for path in host):
        raise RuntimeError("protocol module dispatch missing from host")
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        # Do not let an updated process bind to an older C++ module, even when
        # its entry symbol still happens to have the same spelling.
        stamp = hashlib.sha256()
        for path in sorted(host + groups["snell"] + groups["openconnect"]):
            if "/mcpplibs_relay-runtime/" in path or "/mcpplibs_app-config/" in path:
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
            entries = ["nx_snell_v4", "nx_snell_v5"] if group == "snell" else ["nx_openconnect", "nx_openconnect_raw"]
            exports = symbols(nm, objects, "--defined-only", "--extern-only")
            aliases = []
            for entry in entries:
                symbol, = [s for s in exports if s.startswith("_ZN5relay") and f"{len(entry)}{entry}ERK" in s]
                aliases.extend([f"-Wl,-u,{symbol}", f"-Wl,--defsym,{entry}={symbol}"])
            version = temp / "public.map"
            version.write_text("{ global: " + "; ".join(entries) + "; local: *; };\n")
            dest = output.with_name(program + "-" + group + ".so")
            subprocess.run([cxx, "--no-default-config", "-fuse-ld=lld", "-shared", "-nostdlib++",
                            "-s", "--rtlib=compiler-rt", "--unwindlib=none", "-flto", "-Wl,--gc-sections,-z,now,-z,relro,-z,noexecstack",
                            "-Wl,--version-script=" + str(version), *aliases, *objects, guard, "-o", dest], check=True)
            dest.chmod(0o755)
            imports.update(symbols(nm, [dest], "--undefined-only", "--dynamic"))
        dynamic = temp / "exports.list"
        dynamic.write_text("{\n" + "".join(f"  {s};\n" for s in sorted(imports) if re.fullmatch(r"\w+", s)) + "};\n")
        rsp = temp / "host.rsp"
        rsp.write_text("\n".join(host))
        subprocess.run([cxx, "@" + str(rsp), "-o", output, *args,
                        "-Wl,--export-dynamic-symbol-list=" + str(dynamic)], check=True)
        output.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("program", choices=["nxd", "nxp"])
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    link(options.build.resolve(), options.program, options.output.absolute())
