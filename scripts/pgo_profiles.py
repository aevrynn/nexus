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


def merge(tool: str, directory: Path, output: Path, dual_backend: bool = False) -> str:
    if dual_backend:
        batches = [sorted((directory / backend).glob("*.profraw")) for backend in ("epoll", "io_uring")]
        # Exclude the process ID and LLVM module suffix when comparing training phases.
        phases = [sorted(p.name.rsplit("-", 2)[0] for p in batch) for batch in batches]
        if not phases[0] or phases[0] != phases[1]:
            raise ValueError("epoll and io_uring training phases differ")
        samples = batches[0] + batches[1]
    else:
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
    if dual_backend:
        workload += ", epoll + io_uring"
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
    parser.add_argument("--dual-backend", action="store_true", help="Require matching epoll and io_uring samples")
    args = parser.parse_args()
    summary = merge(args.tool, args.directory, args.output, args.dual_backend)
    print(summary)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as stream:
            print(summary, file=stream)


if __name__ == "__main__":
    main()
