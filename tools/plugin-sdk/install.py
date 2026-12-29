#!/usr/bin/env python3
"""Install a trusted native plugin in a fresh directory without loading it."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile


def install(source, manifest, destination, sha256):
    expected = sha256
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError("choose a new directory, existing installations are never replaced")
    if source.suffix.lower() not in (".so", ".dll", ".dylib") or not source.is_file():
        raise ValueError("expected a local .so, .dll or .dylib")
    if not re.fullmatch("[0-9a-fA-F]{64}", expected):
        raise ValueError("expected a SHA-256 digest")
    if manifest.stat().st_size > 262144:
        raise ValueError("manifest exceeds 256 KiB")
    info = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(info, dict) or not isinstance(info.get("library"), str) or not info.get("protocols"):
        raise ValueError("manifest needs a library and protocols")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as stage:
        payload = Path(stage) / source.name
        shutil.copyfile(source, payload)
        digest = hashlib.sha256()
        with payload.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected.lower():
            raise ValueError("SHA-256 mismatch")
        info.pop("builtin", None)
        info["path"] = str(destination / payload.name)
        info["sha256"] = digest.hexdigest()
        encoded = json.dumps(info, ensure_ascii=False, indent=2, allow_nan=False)
        (Path(stage) / "plugin.json").write_text(encoded + "\n", encoding="utf-8")
        destination.mkdir()
        try:
            payload.rename(destination / payload.name)
            (Path(stage) / "plugin.json").rename(destination / "plugin.json")
        except BaseException:
            (destination / payload.name).unlink(missing_ok=True)
            destination.rmdir()
            raise
    return destination / "plugin.json"


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    cli.add_argument("manifest", type=Path)
    cli.add_argument("destination", type=Path)
    cli.add_argument("--sha256", required=True)
    args = cli.parse_args()
    try:
        print(install(**vars(args)))
    except (ValueError, OSError) as error:
        cli.error(str(error))
