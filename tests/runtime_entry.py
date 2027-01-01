#!/usr/bin/env python3
"""Check the runtime entry and its management commands when enabled."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--management", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve()
    examples = Path(__file__).resolve().parents[1] / "docs/configuration/examples"

    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "PATH": ""}
        env.pop("NEXUS_TOOLS_BIN", None)

        def call(*argv, code=0):
            proc = subprocess.run(
                [binary, *argv], env=env, cwd=tmp,
                capture_output=True, text=True, timeout=30,
            )
            if proc.returncode != code:
                raise AssertionError((binary, argv, proc.returncode, proc.stdout, proc.stderr))
            return proc.stdout

        version = json.loads(call("version", "--json"))
        assert ("runtime-only" in version["features"]) != args.management

        def commands():
            help_text = call("--help")
            assert help_text.startswith("usage: nxd "), help_text
            return [line.strip() for line in help_text.splitlines()
                    if line.startswith("  ") and not line.startswith("   ")]

        management = {"generate", "workspace", "convert-config", "provider", "rule", "control",
                      "service", "state", "tools", "dashboard"}
        runtime = {"run", "check", "version"}
        assert set(commands()) == (runtime | management if args.management else runtime)
        if not args.management:
            for command in sorted(management):
                call(command, "--help", code=2)
        assert "configuration valid" in call("check", "--config", examples / "socks5.kdl")
        # Text validation alone cannot catch a missing external rule file.
        draft = Path(tmp) / "candidate.kdl"
        draft.write_bytes((examples / "socks5.kdl").read_bytes())
        call("check", "--config", draft, code=1)

        if args.management:
            assert json.loads(call("-V", "--json")) == version
            assert "nxd workspace" in call("workspace", "--help")
            assert "nxd provider watch" in call("provider", "--help")
            assert len(call("generate", "uuid").strip()) == 36
            call("system-proxy", "--help", code=2)
            call("acme", "--help", code=2)
            for subcommand in ("stun", "udp-probe"):
                call("tools", subcommand, "--help", code=2)
            unit = call("service", "install", "--dry-run", "--render-target", "systemd",
                        "--config", examples / "socks5.kdl")
            assert f'ExecStartPre="{binary}" check ' in unit, unit
            assert f'ExecStart="{binary}" run ' in unit, unit
            assert f'ExecStopPost="{binary}" --cleanup-tun' in unit, unit
    print("Verified runtime commands and relative rule files" + (" and management commands" if args.management else ""))


if __name__ == "__main__":
    main()
