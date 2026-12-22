#!/usr/bin/env python3
"""Measure verified Linux loopback transfers through direct, Hysteria 2 and TUIC routes."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import os
import pathlib
import platform
import random
import socket
import statistics
import subprocess
import tempfile
import time

from quic_loopback import echo, free_port, generate_self_signed, quic_pair, run_core, socks5_connect, wait_tcp

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIRECT = ("socks5-direct", "http-connect-direct", "mixed-socks5-direct")
QUIC = ("hysteria2", "tuic")


def find_nexus_bin(cli_arg: str | None) -> pathlib.Path:
    requested = cli_arg or os.environ.get("NEXUS_BIN")
    if requested:
        return pathlib.Path(requested).resolve(strict=True)
    binaries = sorted((ROOT / "target").glob("*/*/bin/nexus"))
    if len(binaries) != 1:
        raise ValueError("pass --nexus to select exactly one binary")
    return binaries[0]


def metadata(nexus: pathlib.Path) -> dict:
    info = json.loads(subprocess.check_output([nexus, "--version", "--json"], timeout=10))
    requested = os.environ.get("NEXUS_IO_BACKEND", "auto")
    if requested not in ("auto", info["backend"]):
        raise RuntimeError(f"requested {requested}, binary selected {info['backend']}")
    with nexus.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {**{k: info[k] for k in ("version", "backend", "os", "arch", "compiler")},
            "sha256": digest, "kernel": platform.release()}


def resources(pid: int) -> tuple[float, int]:
    proc = pathlib.Path("/proc") / str(pid)
    status = (proc / "status").read_text().splitlines()
    rss = next(line for line in status if line.startswith("VmRSS:"))
    return int(rss.split()[1]) / 1024, len(list((proc / "fd").iterdir()))


async def baseline(pid: int) -> tuple[float, int]:
    # Readiness sockets may briefly remain open on the core after the client closes.
    last = resources(pid)
    for _ in range(20):
        await asyncio.sleep(0.025)
        current = resources(pid)
        if current[1] == last[1]:
            return current
        last = current
    raise RuntimeError("file descriptor count did not stabilize")


async def drained(pid: int, start: tuple[float, int]) -> dict:
    # Splice pipes are pooled until idle. Stop sampling as soon as the baseline returns.
    deadline = time.monotonic() + 3
    while True:
        rss, fds = resources(pid)
        if fds <= start[1] or time.monotonic() >= deadline:
            break
        await asyncio.sleep(0.025)
    delta = fds - start[1]
    if delta > 8 or rss > 96:
        raise RuntimeError(f"resource budget exceeded: {delta=}, {rss=:.2f} MiB")
    return {"rss_start_mib": round(start[0], 2), "rss_end_mib": round(rss, 2),
            "fds_start": start[1], "fds_end": fds, "fd_delta": delta}


async def transfer(port: int, dst: int, payload: bytes, http: bool) -> float:
    begin = time.perf_counter()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        if http:
            host = f"127.0.0.1:{dst}"
            writer.write(f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            response = await reader.readuntil(b"\r\n\r\n")
            if response.split(b"\r\n", 1)[0].split()[1] != b"200":
                raise RuntimeError(f"CONNECT failed: {response[:120]!r}")
        else:
            await socks5_connect(reader, writer, dst)
        latency = (time.perf_counter() - begin) * 1000
        data = memoryview(payload)

        async def send():
            for pos in range(0, len(data), 65536):
                writer.write(data[pos:pos + 65536])
                await writer.drain()

        async with asyncio.TaskGroup() as group:
            group.create_task(send())
            pos = 0
            while pos < len(data):
                chunk = await reader.read(min(65536, len(data) - pos))
                if not chunk or chunk != data[pos:pos + len(chunk)]:
                    raise RuntimeError(f"incorrect echo or early EOF at byte {pos}")
                pos += len(chunk)
        return latency
    finally:
        writer.close()
        await writer.wait_closed()


async def measure(name: str, port: int, dst: int, payload: bytes, iterations: int) -> dict:
    samples = []
    begin = time.perf_counter()
    for _ in range(iterations):
        async with asyncio.timeout(30):
            samples.append(await transfer(port, dst, payload, name == "http-connect-direct"))
    elapsed = time.perf_counter() - begin
    return {
        "protocol": name, "payload_mib": len(payload) // (1024 * 1024), "iterations": iterations,
        "throughput_mbps": round(len(payload) * iterations * 16 / elapsed / 1_000_000, 2),
        "p50_connect_ms": round(statistics.median(samples), 3),
        "p95_connect_ms": round(sorted(samples)[math.ceil(0.95 * iterations) - 1], 3),
    }


async def benchmark(nexus: pathlib.Path, root: pathlib.Path, dst: int, mib: int, iterations: int) -> dict:
    payload = random.Random(0).randbytes(mib * 1024 * 1024)
    ports = []
    while len(ports) < len(DIRECT):
        port = free_port(socket.SOCK_STREAM)
        if port not in ports:
            ports.append(port)
    cfg = root / "bench.kdl"
    entries = "".join(
        f'  inbound "{kind}" type="{kind}" {{ listen host="127.0.0.1" port={port}; authentication "none"; }}\n'
        for kind, port in zip(("socks5", "http", "mixed"), ports, strict=True))
    cfg.write_text('schema-version 1\nrole "client"\ninbounds {\n' + entries +
                   '}\noutbounds { outbound "direct" type="direct"; }\nrouting { final "direct"; }\n')
    results = []
    async with run_core(nexus, cfg) as pid:
        await asyncio.wait_for(asyncio.gather(*(wait_tcp(port) for port in ports)), 8)
        start = await baseline(pid)
        for name, port in zip(DIRECT, ports, strict=True):
            results.append(await measure(name, port, dst, payload, iterations))
        usage = await drained(pid, start)

    cert, key = await asyncio.to_thread(generate_self_signed, root)
    for proto in QUIC:
        async with quic_pair(nexus, root, cert, key, proto) as (client, server, port, _, _):
            # Establish the QUIC session before measuring new streams on that connection.
            async with asyncio.timeout(15):
                await transfer(port, dst, payload[:65536], False)
            before = await asyncio.gather(baseline(client), baseline(server))
            result = await measure(proto, port, dst, payload, iterations)
            result["client"], result["server"] = await asyncio.gather(
                drained(client, before[0]), drained(server, before[1]))
            results.append(result)
    return {**usage, "benchmarks": results}


async def run(args) -> dict:
    nexus = find_nexus_bin(args.nexus)
    binary = await asyncio.to_thread(metadata, nexus)
    mib, iterations = (2, 2) if args.quick else (args.payload_mib, args.iterations)
    with tempfile.TemporaryDirectory(prefix="nexus-bench-") as td:
        async with await asyncio.start_server(echo, "127.0.0.1", 0) as server:
            report = await benchmark(nexus, pathlib.Path(td), server.sockets[0].getsockname()[1], mib, iterations)
    return {"binary": binary, "commit": args.commit, **report}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nexus")
    ap.add_argument("--commit", default=os.environ.get("GITHUB_SHA"), help="commit used to build the supplied binary")
    ap.add_argument("--quick", action="store_true", help="2 MiB x 2 iterations per case")
    ap.add_argument("--payload-mib", type=int, default=8)
    ap.add_argument("--iterations", type=int, default=3)
    ap.add_argument("--json-out", type=pathlib.Path)
    args = ap.parse_args()
    if min(args.payload_mib, args.iterations) <= 0:
        ap.error("payload and iterations must be positive")
    text = json.dumps(asyncio.run(run(args)), indent=2, allow_nan=False)
    if args.json_out:
        args.json_out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
