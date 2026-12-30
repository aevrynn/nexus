#!/usr/bin/env python3
"""Pure-Python Debian (.deb) packager and package contract verifier.

Used as a fallback when dpkg-deb is unavailable (e.g., Arch/macOS build hosts)
and to verify the service, optional management tools and desktop packages.
Produces standard Debian format 2.0 `ar` archives containing `debian-binary`,
`control.tar.gz`, and `data.tar.xz` with root:root ownership.
"""

from __future__ import annotations

import argparse
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time


AR_MAGIC = b"!<arch>\n"


def _root_filter(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    return ti


def _make_tar_bytes(root_dir: Path, mode: str, exclude_debian: bool = False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode, format=tarfile.GNU_FORMAT) as tf:
        root_info = tarfile.TarInfo("./")
        root_info.type = tarfile.DIRTYPE
        root_info.mode = 0o755
        root_info.mtime = int(time.time())
        tf.addfile(_root_filter(root_info))

        for dirpath, dirnames, filenames in os.walk(root_dir):
            dirnames.sort()
            filenames.sort()
            rel_dir = Path(dirpath).relative_to(root_dir)
            if exclude_debian and rel_dir == Path(".") and "DEBIAN" in dirnames:
                dirnames.remove("DEBIAN")
            for name in dirnames:
                full = Path(dirpath) / name
                arc = "./" + (rel_dir / name).as_posix()
                ti = tf.gettarinfo(full, arcname=arc)
                tf.addfile(_root_filter(ti))
            for name in filenames:
                full = Path(dirpath) / name
                arc = "./" + (rel_dir / name).as_posix()
                ti = tf.gettarinfo(full, arcname=arc)
                if ti.isfile():
                    with full.open("rb") as fh:
                        tf.addfile(_root_filter(ti), fh)
                else:
                    tf.addfile(_root_filter(ti))
    return buf.getvalue()


def _ar_entry(name: str, payload: bytes, mtime: int) -> bytes:
    header = (
        f"{name:<16}"
        f"{mtime:<12}"
        f"{'0':<6}"
        f"{'0':<6}"
        f"{'100644':<8}"
        f"{len(payload):<10}"
        "`\n"
    ).encode("ascii")
    assert len(header) == 60
    pad = b"\n" if len(payload) % 2 == 1 else b""
    return header + payload + pad


def build_deb(stage_dir: Path, out_deb: Path) -> None:
    debian_dir = stage_dir / "DEBIAN"
    if not (debian_dir / "control").is_file():
        raise RuntimeError(f"missing DEBIAN/control in {stage_dir}")
    out_deb.parent.mkdir(parents=True, exist_ok=True)
    if shutil.which("dpkg-deb"):
        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(stage_dir), str(out_deb)],
            check=True,
        )
        return

    now = int(time.time())
    control_tar = _make_tar_bytes(debian_dir, "w:gz")
    data_tar = _make_tar_bytes(stage_dir, "w:xz", exclude_debian=True)
    if shutil.which("ar"):
        with tempfile.TemporaryDirectory(dir=out_deb.parent, prefix=".nexus-deb-") as temporary:
            tmp_dir = Path(temporary)
            (tmp_dir / "debian-binary").write_bytes(b"2.0\n")
            (tmp_dir / "control.tar.gz").write_bytes(control_tar)
            (tmp_dir / "data.tar.xz").write_bytes(data_tar)
            subprocess.run(
                ["ar", "rcD", "package.deb", "debian-binary", "control.tar.gz", "data.tar.xz"],
                cwd=tmp_dir,
                check=True,
            )
            (tmp_dir / "package.deb").replace(out_deb)
            return

    with out_deb.open("wb") as fh:
        fh.write(AR_MAGIC)
        fh.write(_ar_entry("debian-binary", b"2.0\n", now))
        fh.write(_ar_entry("control.tar.gz", control_tar, now))
        fh.write(_ar_entry("data.tar.xz", data_tar, now))


def read_deb_members(deb_path: Path) -> dict[str, bytes]:
    raw = deb_path.read_bytes()
    if not raw.startswith(AR_MAGIC):
        raise RuntimeError(f"{deb_path} is not a valid ar/.deb archive")
    pos = len(AR_MAGIC)
    members: dict[str, bytes] = {}
    while pos + 60 <= len(raw):
        hdr = raw[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise RuntimeError(f"corrupt ar member header at offset {pos} in {deb_path}")
        name = hdr[0:16].decode("ascii").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip())
        pos += 60
        members[name] = raw[pos : pos + size]
        pos += size + (size % 2)
    return members


def list_deb_files(deb_path: Path) -> tuple[str, list[str]]:
    members = read_deb_members(deb_path)
    if members.get("debian-binary") != b"2.0\n":
        raise RuntimeError(f"{deb_path}: invalid debian-binary member")
    ctrl_name = next((k for k in members if k.startswith("control.tar")), None)
    data_name = next((k for k in members if k.startswith("data.tar")), None)
    if not ctrl_name or not data_name:
        raise RuntimeError(f"{deb_path}: missing control.tar or data.tar")

    control_txt = ""
    with tarfile.open(fileobj=io.BytesIO(members[ctrl_name]), mode="r:*") as tf:
        for m in tf.getmembers():
            if m.name.lstrip("./") == "control":
                f = tf.extractfile(m)
                if f is not None:
                    control_txt = f.read().decode("utf-8")

    files: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(members[data_name]), mode="r:*") as tf:
        for m in tf.getmembers():
            if not m.isdir():
                norm = "/" + m.name.lstrip("./")
                files.append(norm)
    return control_txt, sorted(files)


def verify_debs(core_deb: Path | None, desktop_deb: Path | None, tools_deb: Path | None = None) -> None:
    packages = {"nexus": core_deb, "nexus-tools": tools_deb, "nexus-desktop": desktop_deb}
    programs = {"nexus": "nxd", "nexus-tools": "nxc", "nexus-desktop": "nxui"}
    manifest = Path(__file__).resolve().parents[1] / "linux-modules.list"
    modules = [line.split()[0] for line in manifest.read_text().splitlines()]
    required = {
        "nexus": {
            *(f"/usr/lib/nexus/{name}" for name in modules if name.startswith("nxd-")),
            "/usr/include/nexus/core_c_api.h",
            "/usr/include/nexus/protocol_plugin.h",
            "/usr/include/nexus/protocol_buffer.h",
            "/usr/include/nexus/protocol_datagram.h",
            "/usr/include/nexus/protocol_mux.h",
            "/usr/include/nexus/protocol_filter.h",
            "/usr/include/nexus/protocol_runtime.h",
            "/usr/lib/sysusers.d/nexus.conf",
            "/usr/lib/systemd/system/nxd.service",
            "/usr/lib/systemd/system/nxd@.service",
            "/usr/share/polkit-1/rules.d/50-nexus.rules",
        },
        "nexus-tools": {"/usr/lib/systemd/system/nxc-acme.service"},
        "nexus-desktop": {
            "/usr/lib/nexus-desktop/nxd",
            *(f"/usr/lib/nexus-desktop/{name}" for name in modules if name.startswith("nxd-")),
            "/usr/share/applications/nexus-desktop.desktop",
            "/usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg",
        },
    }
    installed: set[str] = set()
    for name, deb in packages.items():
        if deb is None:
            continue
        ctrl, files = list_deb_files(deb)
        if f"Package: {name}" not in ctrl.splitlines():
            raise RuntimeError(f"{deb.name} control missing 'Package: {name}'")
        paths = set(files)
        program = programs[name]
        required[name].add(f"/usr/bin/{program}")
        if name != "nexus-desktop":
            required[name].update({
                f"/usr/share/bash-completion/completions/{program}",
                f"/usr/share/zsh/site-functions/_{program}",
                f"/usr/share/fish/vendor_completions.d/{program}.fish",
            })
        missing = sorted(required[name] - paths)
        if missing:
            raise RuntimeError(f"{deb.name} missing required files: {missing}")
        excluded = set(programs.values()) | set(packages)
        forbidden = {f"/usr/bin/{other}" for other in excluded if other != program} & paths
        if name != "nexus-desktop":
            forbidden.update(paths & {"/usr/lib/nexus-desktop/nxd"})
        forbidden.update(f for f in paths - required[name]
                         if "/systemd/" in f or "/sysusers.d/" in f or f.endswith(".service")
                         or (Path(f).name.startswith("nxd-") and f.endswith(".so")))
        if forbidden:
            raise RuntimeError(f"{deb.name} contains forbidden files: {sorted(forbidden)}")
        overlap = sorted(installed & paths)
        if overlap:
            raise RuntimeError(f"{deb.name} overlaps another package: {overlap}")
        installed.update(paths)
        print(f"==> Verified {deb.name} ({len(files)} files)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_build = sub.add_parser("build")
    p_build.add_argument("stage_dir", type=Path)
    p_build.add_argument("out_deb", type=Path)
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--core", type=Path)
    p_verify.add_argument("--tools", type=Path)
    p_verify.add_argument("--desktop", type=Path)
    args = parser.parse_args()
    if args.cmd == "build":
        build_deb(args.stage_dir, args.out_deb)
    else:
        verify_debs(args.core, args.desktop, args.tools)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
