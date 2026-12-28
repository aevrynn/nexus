#!/usr/bin/env python3
"""Verify the installed runtime, without PATH, a GUI or management commands."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--client", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve()
    examples = Path(__file__).resolve().parents[1] / "docs/configuration/examples"

    with tempfile.TemporaryDirectory() as tmp:
        def call(*argv, code=0):
            proc = subprocess.run(
                [binary, *argv], env={**os.environ, "PATH": ""}, cwd=tmp,
                capture_output=True, text=True, timeout=30,
            )
            if proc.returncode != code:
                raise AssertionError((argv, proc.returncode, proc.stdout, proc.stderr))
            return proc.stdout

        version = json.loads(call("version", "--json"))
        assert "runtime-only" in version["features"]
        assert ("client-only" in version["features"]) == args.client
        commands = [line.strip() for line in call("--help").splitlines() if line.startswith("  ") and not line.startswith("   ")]
        assert commands == ["run", "check", "version"], commands
        for command in ("generate", "workspace", "convert-config", "provider", "rule",
                        "control", "service", "state", "system-proxy", "tools"):
            call(command, "--help", code=2)
        assert "configuration valid" in call("check", "--config", examples / "socks5.kdl")
        # Text validation alone cannot catch a missing external rule file.
        draft = Path(tmp) / "candidate.kdl"
        draft.write_bytes((examples / "socks5.kdl").read_bytes())
        call("check", "--config", draft, code=1)
    print("Runtime entry verified without management tools, including relative rule files")


if __name__ == "__main__":
    main()
