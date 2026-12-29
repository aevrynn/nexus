#!/usr/bin/env python3
"""Check the standalone runtime and, when supplied, its separate management CLI."""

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
    parser.add_argument("--tools", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    examples = Path(__file__).resolve().parents[1] / "docs/configuration/examples"

    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "PATH": ""}
        env.pop("NEXUS_TOOLS_BIN", None)

        def call(*argv, code=0, exe=binary):
            proc = subprocess.run(
                [exe, *argv], env=env, cwd=tmp,
                capture_output=True, text=True, timeout=30,
            )
            if proc.returncode != code:
                raise AssertionError((exe, argv, proc.returncode, proc.stdout, proc.stderr))
            return proc.stdout

        version = json.loads(call("version", "--json"))
        assert "runtime-only" in version["features"]
        assert ("client-only" in version["features"]) == args.client

        def commands(exe, name):
            help_text = call("--help", exe=exe)
            assert help_text.startswith(f"usage: {name} "), help_text
            return [line.strip() for line in help_text.splitlines()
                    if line.startswith("  ") and not line.startswith("   ")]

        management = {"generate", "workspace", "convert-config", "provider", "rule", "control",
                      "service", "state", "system-proxy", "tools", "acme", "dashboard"}
        assert commands(binary, "nxp" if args.client else "nxd") == ["run", "check", "version"]
        for command in sorted(management):
            call(command, "--help", code=2)
        assert "configuration valid" in call("check", "--config", examples / "socks5.kdl")
        # Text validation alone cannot catch a missing external rule file.
        draft = Path(tmp) / "candidate.kdl"
        draft.write_bytes((examples / "socks5.kdl").read_bytes())
        call("check", "--config", draft, code=1)

        if args.tools:
            tools = args.tools.resolve(strict=True)
            assert set(commands(tools, "nxc")) == management | {"version"}
            assert json.loads(call("-V", "--json", exe=tools)) == {
                "name": "nxc", "version": version["version"], "features": ["management"],
            }
            for command in ("run", "check", "--cleanup-tun"):
                call(command, code=2, exe=tools)
            assert "nxc workspace" in call("workspace", "--help", exe=tools)
            assert "nxc provider watch" in call("provider", "--help", exe=tools)
            assert len(call("generate", "uuid", exe=tools).strip()) == 36
            unit = call("service", "install", "--dry-run", "--render-target", "systemd",
                        "--config", examples / "socks5.kdl", exe=tools)
            service = tools.with_name("nxd")
            assert f'ExecStartPre="{service}" check ' in unit, unit
            assert f'ExecStart="{service}" run ' in unit, unit
            assert f'ExecStopPost="{service}" --cleanup-tun' in unit, unit
            assert str(tools) not in unit, unit
    print("Verified runtime commands and relative rule files" + (" and the standalone tools" if args.tools else ""))


if __name__ == "__main__":
    main()
