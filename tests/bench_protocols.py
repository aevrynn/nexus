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

from quic_loopback import free_port, generate_self_signed, quic_pair, run_core, wait_tcp

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIRECT = ("socks5-direct", "http-connect-direct", "mixed-socks5-direct")
QUIC = ("hysteria2", "tuic")
METHOD = "sequential-v2"
QUICK = (2, 20)


def find_nexus_bin(cli_arg: str | None) -> pathlib.Path:
    requested = cli_arg or os.environ.get("NEXUS_BIN")
    if requested:
        return pathlib.Path(requested).resolve(strict=True)
    binaries = sorted((ROOT / "target").glob("*/*/bin/nexus"))
    if len(binaries) != 1:
        raise ValueError("pass --nexus to select exactly one binary")
    return binaries[0]


def file_sha256(path: pathlib.Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def metadata(nexus: pathlib.Path) -> dict:
    info = json.loads(subprocess.check_output([nexus, "--version", "--json"], timeout=10))
    requested = os.environ.get("NEXUS_IO_BACKEND", "auto")
    if requested not in ("auto", info["backend"]):
        raise RuntimeError(f"requested {requested}, binary selected {info['backend']}")
    return {**{k: info[k] for k in ("version", "backend", "os", "arch", "compiler")},
            "sha256": file_sha256(nexus), "kernel": platform.release()}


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


async def receive(sock: socket.socket, buffer: bytearray) -> None:
    loop = asyncio.get_running_loop()
    remaining = memoryview(buffer)
    while remaining:
        count = await loop.sock_recv_into(sock, remaining)
        if not count:
            raise EOFError(f"stream closed with {len(remaining)} bytes missing")
        remaining = remaining[count:]


async def connect(sock: socket.socket, proxy: int, dst: int, http: bool) -> None:
    loop = asyncio.get_running_loop()
    await loop.sock_connect(sock, ("127.0.0.1", proxy or dst))
    if not proxy:
        return
    if http:
        host = f"127.0.0.1:{dst}"
        await loop.sock_sendall(sock, f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            part = await loop.sock_recv(sock, 4096)
            if not part or len(header) + len(part) > 8192:
                raise RuntimeError("truncated or oversized CONNECT response")
            header.extend(part)
        if header.split(b"\r\n", 1)[0].split()[1:2] != [b"200"]:
            raise RuntimeError(f"CONNECT failed: {header[:120]!r}")
    else:
        await loop.sock_sendall(sock, b"\x05\x01\x00")
        reply = bytearray(2)
        await receive(sock, reply)
        if reply != b"\x05\x00":
            raise RuntimeError("SOCKS5 greeting failed")
        await loop.sock_sendall(sock, b"\x05\x01\x00\x01\x7f\x00\x00\x01" + dst.to_bytes(2, "big"))
        reply = bytearray(10)
        await receive(sock, reply)
        if reply[:4] != b"\x05\x00\x00\x01":
            raise RuntimeError(f"SOCKS5 CONNECT failed: {reply!r}")


async def pump(sender: socket.socket, receiver: socket.socket, payload: bytes, buffer: bytearray) -> int:
    """Time kernel delivery into preallocated storage, then validate every byte."""
    loop = asyncio.get_running_loop()
    start = time.perf_counter_ns()
    async with asyncio.TaskGroup() as group:
        group.create_task(loop.sock_sendall(sender, payload))
        await receive(receiver, buffer)
    elapsed = time.perf_counter_ns() - start
    if payload != buffer:
        raise RuntimeError("payload mismatch")
    return elapsed


async def transfer(port: int, listener: socket.socket, payload: bytes, buffer: bytearray,
                   http: bool) -> tuple[float, int, int]:
    loop = asyncio.get_running_loop()
    with socket.socket() as client:
        client.setblocking(False)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        start = time.perf_counter_ns()
        await connect(client, port, listener.getsockname()[1], http)
        latency = (time.perf_counter_ns() - start) / 1e6
        # The ingress can acknowledge CONNECT before the remote stream is ready.
        await loop.sock_sendall(client, b"\x01")
        peer, _ = await loop.sock_accept(listener)
        with peer:
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if await loop.sock_recv(peer, 1) != b"\x01":
                raise RuntimeError("upstream not ready")
            await loop.sock_sendall(peer, b"\x02")
            if await loop.sock_recv(client, 1) != b"\x02":
                raise RuntimeError("downstream not ready")
            up = await pump(client, peer, payload, buffer)
            down = await pump(peer, client, payload, buffer)
            return latency, up, down


def summarize(name: str, size: int, samples: list[tuple[float, int, int]]) -> dict:
    latency, upload, download = zip(*samples)
    bits = size * len(samples) * 8
    up_ns, down_ns = sum(upload), sum(download)
    return {
        "protocol": name, "payload_mib": size // (1024 * 1024), "iterations": len(samples),
        "upload_ns": up_ns, "download_ns": down_ns,
        "upload_mbps": round(bits * 1000 / up_ns, 2),
        "download_mbps": round(bits * 1000 / down_ns, 2),
        # Each direction runs separately. Use the sum of their times, never sum the rates.
        "throughput_mbps": round(bits * 2000 / (up_ns + down_ns), 2),
        "p50_connect_ms": round(statistics.median(latency), 3),
        "p95_connect_ms": round(sorted(latency)[math.ceil(0.95 * len(samples)) - 1], 3),
        "samples": [{"connect_ms": ms, "upload_ns": up, "download_ns": down} for ms, up, down in samples],
    }


async def measure(name: str, port: int, listener: socket.socket, payload: bytes, iterations: int) -> dict:
    buffer = bytearray(len(payload))
    http = name == "http-connect-direct"
    samples = []
    for _ in range(iterations + 1):
        async with asyncio.timeout(30):
            samples.append(await transfer(port, listener, payload, buffer, http))
    return summarize(name, len(payload), samples[1:])


async def benchmark(nexus: pathlib.Path, root: pathlib.Path, dst: socket.socket, mib: int, iterations: int) -> dict:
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
    control = await measure("loopback", 0, dst, payload, iterations)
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
                await transfer(port, dst, payload[:65536], bytearray(65536), False)
            before = await asyncio.gather(baseline(client), baseline(server))
            result = await measure(proto, port, dst, payload, iterations)
            result["client"], result["server"] = await asyncio.gather(
                drained(client, before[0]), drained(server, before[1]))
            results.append(result)
    return {"method": METHOD, "control": control, **usage, "benchmarks": results}


async def run(args) -> dict:
    nexus = find_nexus_bin(args.nexus)
    binary = await asyncio.to_thread(metadata, nexus)
    mib, iterations = QUICK if args.quick else (args.payload_mib, args.iterations)
    with tempfile.TemporaryDirectory(prefix="nexus-bench-") as td:
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            server.setblocking(False)
            report = await benchmark(nexus, pathlib.Path(td), server, mib, iterations)
    return {"binary": binary, "commit": args.commit, **report}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nexus")
    ap.add_argument("--commit", default=os.environ.get("GITHUB_SHA"), help="commit used to build the supplied binary")
    ap.add_argument("--quick", action="store_true", help="2 MiB x 20 iterations per case")
    ap.add_argument("--payload-mib", type=int, default=8)
    ap.add_argument("--iterations", type=int, default=20)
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
