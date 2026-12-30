#!/usr/bin/env python3
"""Make a portable, header-only plugin SDK. No compiler or kernel required."""
import argparse
from pathlib import Path
import re
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
HEADERS = ("core_c_api.h", "protocol_buffer.h", "protocol_datagram.h", "protocol_mux.h", "protocol_filter.h",
           "protocol_plugin.h", "protocol_runtime.h", "protocol_plugin.hpp")


def package(version, out):
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", version):
        raise ValueError("invalid version")
    out.mkdir(parents=True, exist_ok=True)
    name = "nexus-plugin-sdk-" + version
    files = {f"include/nexus/{h}": ROOT / "include/nexus" / h for h in HEADERS}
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
