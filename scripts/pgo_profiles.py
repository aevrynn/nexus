"""Merge one training run and report executed LLVM IR functions without exposing symbols."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess


# Symbols may include module names and multiple protocols. These counts diagnose
# coverage gaps, not time spent in a protocol or mutually exclusive percentages.
GROUPS = {
    "DNS": rb"dns", "SOCKS": rb"socks", "HTTP": rb"http",
    "Shadowsocks": rb"ss2022|shadowsocks", "VLESS": rb"vless",
    "Trojan": rb"trojan", "Hysteria 2": rb"hy2|hysteria", "TUIC": rb"tuic",
    "TLS": rb"tls", "QUIC": rb"quic", "UDP": rb"udp", "Network change": rb"network_change|networkchange",
}


def check_process(directory: Path, prefix: str, pid: int) -> None:
    files = list(directory.glob(f"{prefix}-{pid}-*.profraw"))
    if not files or any(not file.stat().st_size for file in files):
        raise ValueError(f"{prefix} (PID {pid}) did not flush a profile")


def merge(tool: str, directory: Path, output: Path) -> str:
    samples = sorted(directory.glob("*.profraw"))
    if not samples or any(p.stat().st_size == 0 for p in samples):
        raise ValueError(f"missing or empty PGO samples in {directory}")
    subprocess.run([tool, "merge", "--failure-mode=any", "-o", output, *samples], check=True)
    names = subprocess.check_output([tool, "show", "--covered", output]).lower().splitlines()
    covered = len(names)
    if not covered:
        raise ValueError("profile contains no executed functions")
    counts = {}
    for key, pattern in GROUPS.items():
        tokens = pattern.split(b"|")
        counts[key] = sum(any(token in symbol for token in tokens) for symbol in names)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    workload = "full" if any("-srv-" in p.name for p in samples) else "client"
    return (f"### PGO ({workload})\n\n{len(samples)} profiles, {covered} executed functions. "
            f"Merged profile SHA-256 `{digest}`\n\n"
            "| Symbol match | Executed functions |\n| --- | ---: |\n"
            + "".join(f"| {key} | {count} |\n" for key, count in counts.items())
            + "\nSymbol matches overlap and depend on compiler naming and inlining.\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", help="llvm-profdata matching the instrumented core")
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    summary = merge(args.tool, args.directory, args.output)
    print(summary)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as stream:
            print(summary, file=stream)


if __name__ == "__main__":
    main()
