"""Verify every ARM64 protocol module after Gradle packaging."""
from hashlib import sha256
from pathlib import Path
import argparse
import os
import re
import subprocess
import sys
import zipfile


def verify_library(path):
    """Check the final stripped AArch64 image with the host's GNU readelf."""
    elf = subprocess.check_output(["readelf", "-W", "-h", "-l", "-d", "--dyn-syms", path],
                                  env={**os.environ, "LC_ALL": "C"}, text=True)
    for key, value in (("Class", "ELF64"), ("Type", "DYN"), ("Machine", "AArch64")):
        assert re.search(rf"(?m)^\s*{key}:\s+{value}\b", elf), (path, key)
    load = [row.split() for row in elf.splitlines() if row.lstrip().startswith("LOAD ")]
    assert load and all(int(row[-1], 16) >= 16384 for row in load), (path, load)
    assert "INTERP" not in elf and "(RUNPATH)" not in elf and "(RPATH)" not in elf, path
    assert re.findall(r"\(SONAME\).*?\[(.*?)\]", elf) == [path.name], path
    needed = set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", elf))
    assert needed <= {"libc.so", "libdl.so", "libm.so"}, (path, needed)
    exports = []
    for line in elf.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[0].endswith(":") or not fields[0][:-1].isdigit():
            continue
        kind, binding, visibility, section, symbol = fields[3:8]
        if section == "UND":
            assert not symbol.startswith(("_Z", "nx_", "nexus_")), (path, symbol)
        elif binding != "LOCAL":
            exports.append((kind, binding, visibility, symbol))
    assert exports == [("FUNC", "GLOBAL", "DEFAULT", "nexus_protocol")], (path, exports)


def verify(apk, core):
    builder = Path(__file__).resolve().parents[1] / "scripts/build-protocol-modules.py"
    names = subprocess.check_output([sys.executable, builder, "--platform", "android", "--list"],
                                    text=True).splitlines()
    assert names and len(set(names)) == len(names)
    files = {"libnxd.so": core, **{name: core.with_name(name) for name in sorted(names)}}
    prefix = "lib/arm64-v8a/"
    with zipfile.ZipFile(apk) as archive:
        actual = sorted(name for name in archive.namelist() if name.startswith(prefix + "libnxd"))
        assert actual == sorted(prefix + name for name in files), actual
        assert prefix + "libnxp.so" not in archive.namelist()
        lines = []
        for name, file in files.items():
            value = archive.read(prefix + name)
            assert file.read_bytes() == value, f"Unexpected packaged {name}"
            if name != "libnxd.so":
                verify_library(file)
            lines.append(f"{sha256(value).hexdigest()}  {name}\n")
        assert archive.read("assets/nxd.sha256") == "".join(lines).encode()
    print(f"Verified Android nxd and {len(names)} protocol modules")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("core", type=Path)
    args = parser.parse_args()
    verify(args.apk, args.core)
