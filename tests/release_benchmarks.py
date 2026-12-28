#!/usr/bin/env python3
"""Generate and verify both Linux reports before packaging a release."""
import argparse
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys

from bench_protocols import DIRECT, METHOD, QUICK, QUIC, file_sha256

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
    if report["method"] != METHOD or report["control"]["protocol"] != "loopback":
        raise ValueError("incorrect measurement method or missing loopback control")
    rows = report["benchmarks"]
    if tuple(row["protocol"] for row in rows) != DIRECT + QUIC:
        raise ValueError("missing, duplicate or unexpected benchmark scenario")
    for row in [report["control"], *rows]:
        if (row["payload_mib"], row["iterations"]) != QUICK:
            raise ValueError("unexpected release workload")
        rate, p50, p95 = (row[k] for k in ("throughput_mbps", "p50_connect_ms", "p95_connect_ms"))
        if not (0 < rate < math.inf and 0 <= p50 <= p95 < math.inf):
            raise ValueError("invalid throughput or latency")
        bits = row["payload_mib"] * 1024 * 1024 * 8 * row["iterations"]
        up, down = row["upload_ns"], row["download_ns"]
        samples = row["samples"]
        if len(samples) != row["iterations"] or any(not 0 <= s["connect_ms"] < math.inf for s in samples):
            raise ValueError("invalid benchmark samples")
        latencies = sorted(s["connect_ms"] for s in samples)
        if (p50 != round(statistics.median(latencies), 3)
                or p95 != round(latencies[math.ceil(len(latencies) * 0.95) - 1], 3)):
            raise ValueError("inconsistent connection latency")
        for field in ("upload_ns", "download_ns"):
            times = [s[field] for s in samples]
            if any(not 0 < t < math.inf for t in times) or sum(times) != row[field]:
                raise ValueError("invalid transfer duration")
        if (row["upload_mbps"] != round(bits * 1000 / up, 2)
                or row["download_mbps"] != round(bits * 1000 / down, 2)
                or rate != round(bits * 2000 / (up + down), 2)):
            raise ValueError("inconsistent directional throughput")
        if row["protocol"] in QUIC:
            check_usage(row["client"])
            check_usage(row["server"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", metavar="nxd", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA"))
    args = parser.parse_args()
    if not args.commit:
        parser.error("supply the build commit with --commit or GITHUB_SHA")
    args.out.mkdir(parents=True, exist_ok=True)
    digest = file_sha256(args.nexus)
    for backend in BACKENDS:
        result = subprocess.check_output(
            [sys.executable, Path(__file__).with_name("bench_protocols.py"), "--quick",
             "--nexus", args.nexus, "--commit", args.commit],
            env={**os.environ, "NEXUS_IO_BACKEND": backend}, text=True, timeout=240)
        verify(json.loads(result), backend, args.commit, digest)
        xudp = json.loads(subprocess.check_output(
            [sys.executable, Path(__file__).with_name("bench_xudp.py"), args.nexus],
            env={**os.environ, "NEXUS_IO_BACKEND": backend}, text=True, timeout=200))
        if xudp["binary"]["sha256"] != digest or xudp["binary"]["backend"] != backend:
            raise ValueError("XUDP benchmark binary or backend mismatch")
        if [row["sessions"] for row in xudp["rows"]] != [1, 32, 128, 512]:
            raise ValueError("missing XUDP session scale")
        for row in xudp["rows"]:
            if not (0 < row["p50_us"] <= row["p95_us"] <= row["p99_us"] < math.inf
                    and row["packets"] == 2048 and 0 < row["packets_s"] < math.inf):
                raise ValueError("inconsistent XUDP metrics")
        result = json.dumps({**json.loads(result), "xudp": xudp["rows"]}, indent=2) + "\n"
        (args.out / f"benchmark-{backend}.json").write_text(result, encoding="utf-8")
        print(result)


if __name__ == "__main__":
    main()
