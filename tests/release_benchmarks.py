#!/usr/bin/env python3
"""Generate and verify both Linux reports before packaging a release."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys

from bench_protocols import DIRECT, QUIC

BACKENDS = ("epoll", "io_uring")


def check_usage(usage):
    delta = usage["fds_end"] - usage["fds_start"]
    if usage["fd_delta"] != delta or delta > 8 or min(usage["fds_start"], usage["fds_end"]) <= 0:
        raise ValueError("invalid FD measurements or excessive growth")
    if not (0 < usage["rss_start_mib"] and 0 < usage["rss_end_mib"] <= 96):
        raise ValueError("invalid RSS measurements or excessive memory use")


def verify(report, backend, commit, digest):
    binary = report["binary"]
    if (report["commit"], binary["sha256"], binary["backend"]) != (commit, digest, backend):
        raise ValueError(f"incorrect build or backend in {backend} report")
    if not binary["version"] or binary["os"] != "linux" or binary["arch"] != "x86_64":
        raise ValueError("expected a versioned Linux x86_64 binary")
    check_usage(report)
    rows = report["benchmarks"]
    if tuple(row["protocol"] for row in rows) != DIRECT + QUIC:
        raise ValueError("missing, duplicate or unexpected benchmark scenario")
    for row in rows:
        if (row["payload_mib"], row["iterations"]) != (2, 2):
            raise ValueError("unexpected release workload")
        rate, p50, p95 = (row[k] for k in ("throughput_mbps", "p50_connect_ms", "p95_connect_ms"))
        if not (0 < rate < math.inf and 0 <= p50 <= p95 < math.inf):
            raise ValueError("invalid throughput or latency")
        if row["protocol"] in QUIC:
            check_usage(row["client"])
            check_usage(row["server"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA"))
    args = parser.parse_args()
    if not args.commit:
        parser.error("supply the build commit with --commit or GITHUB_SHA")
    args.out.mkdir(parents=True, exist_ok=True)
    with args.nexus.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    for backend in BACKENDS:
        result = subprocess.check_output(
            [sys.executable, Path(__file__).with_name("bench_protocols.py"), "--quick",
             "--nexus", args.nexus, "--commit", args.commit],
            env={**os.environ, "NEXUS_IO_BACKEND": backend}, text=True, timeout=240)
        verify(json.loads(result), backend, args.commit, digest)
        (args.out / f"benchmark-{backend}.json").write_text(result, encoding="utf-8")
        print(result)


if __name__ == "__main__":
    main()
