#!/usr/bin/env python3
"""Package the public SDK headers, C++26 modules and installation tools."""
import argparse
from pathlib import Path
import re
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
INCLUDE = ROOT / "include/nexus"
HEADERS = (INCLUDE / "core_c_api.h", *sorted(INCLUDE.glob("protocol_*.h")), *sorted(INCLUDE.glob("protocol_*.hpp")), *sorted(INCLUDE.glob("*.cppm")))


def package(version, out):
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", version):
        raise ValueError("invalid version")
    out.mkdir(parents=True, exist_ok=True)
    name = "nexus-plugin-sdk-" + version
    files = {f"include/nexus/{header.name}": header for header in HEADERS}
    for item in ("README.md", "install.py", "index.html", "editor.js"):
        files[item] = ROOT / "tools/plugin-sdk" / item
    target = out / (name + ".zip")
    with ZipFile(target, "w") as archive:
        for path, source in files.items():
            entry = ZipInfo(name + "/" + path)
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, source.read_bytes(), compress_type=ZIP_DEFLATED)
    return target


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", required=True)
    cli.add_argument("--out-dir", type=Path, required=True)
    args = cli.parse_args()
    print(package(args.version, args.out_dir))
