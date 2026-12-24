#!/usr/bin/env python3
"""Run the Linux C++ loopback load generator against the selected Nexus core."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import socket
import tempfile

from bench_protocols import baseline, drained, file_sha256, find_nexus_bin, metadata, transfer
from quic_loopback import echo, free_port, generate_self_signed, quic_pair, run_core, socks5_connect, wait_tcp

ROUTES = ("loopback", "socks5-direct", "hysteria2", "tuic")
CASES = [(kind, lanes) for lanes in (1, 8) for kind in ("upload", "download")] + [("connections", 32)]


def parse(text, mib, connections, roles):
    rows = []
    for line, expected in zip(text.splitlines(), CASES, strict=True):
        kind, *fields = line.split()
        lanes, amount, elapsed, p50, p95, p99, *cpu = map(int, fields)
        cps = kind == "connections"
        if (kind, lanes) != expected or amount != (connections if cps else mib << 20) or elapsed <= 0:
            raise ValueError(f"invalid native workload: {line}")
        if any(value < 0 for value in cpu) or (cps and not 0 < p50 <= p95 <= p99 <= elapsed):
            raise ValueError(f"invalid time measurements: {line}")
        row = dict(kind=kind, lanes=lanes, elapsed_ns=elapsed, cpu_ns=dict(zip(roles, cpu, strict=True)),
                   cpu_cores=round(sum(cpu) / elapsed, 4))
        if cps:
            row.update(connections=amount, cps=round(amount * 1e9 / elapsed, 1),
                       p50_ready_ms=p50 / 1e6, p95_ready_ms=p95 / 1e6, p99_ready_ms=p99 / 1e6)
        else:
            row.update(bytes=amount, gbps=round(amount * 8 / elapsed, 3),
                       cpu_ms_per_gib=round(sum(cpu) * (1 << 30) / amount / 1e6, 3))
        rows.append(row)
    return rows


def resident_kib(pid):
    # smaps_rollup avoids the delayed per-CPU accounting of /proc/<pid>/statm.
    with Path(f"/proc/{pid}/smaps_rollup").open() as lines:
        return next(int(line.split()[1]) for line in lines if line.startswith("Rss:"))


async def held_connections(port, pids, count):
    """Sample warmed processes outside the throughput and latency intervals."""
    writers = []
    async with await asyncio.start_server(echo, "127.0.0.1", 0) as server:
        target = server.sockets[0].getsockname()[1]
        before = {role: resident_kib(pid) for role, pid in pids.items()}
        try:
            for _ in range(count):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writers.append(writer)
                await socks5_connect(reader, writer, target)
                writer.write(b"x")
                await writer.drain()
                if await reader.readexactly(1) != b"x":
                    raise ValueError("held connection echo mismatch")
            held = {role: resident_kib(pid) for role, pid in pids.items()}
        finally:
            for writer in writers:
                writer.close()
            await asyncio.gather(*(writer.wait_closed() for writer in writers))
    return dict(connections=count, idle_rss_kib=before, held_rss_kib=held,
                delta_kib_per_connection=round((sum(held.values()) - sum(before.values())) / count, 2))


async def measure(args, name, port, **pids):
    if "server" in pids:
        # Count the reusable QUIC session in the baseline, as in sequential-v2.
        with socket.socket() as dst:
            dst.bind(("127.0.0.1", 0))
            dst.listen()
            dst.setblocking(False)
            async with asyncio.timeout(15):
                await transfer(port, dst, bytes(65536), bytearray(65536), False)
    before = await asyncio.gather(*(baseline(pid) for pid in pids.values()))
    command = [args.load, str(port), str(args.mib), str(args.connections), *map(str, pids.values())]
    if args.load_cpus:
        command = ["taskset", "-c", args.load_cpus, *command]
    proc = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE)
    try:
        async with asyncio.timeout(args.timeout):
            output, _ = await proc.communicate()
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
    if proc.returncode:
        raise RuntimeError(f"{name} load generator exited {proc.returncode}")
    rows = parse(output.decode(), args.mib, args.connections, pids)
    usage = await asyncio.gather(*(drained(pid, start) for pid, start in zip(pids.values(), before, strict=True)))
    report = dict(protocol=name, samples=rows, resources=dict(zip(pids, usage, strict=True)))
    if args.memory_connections and pids:
        async with asyncio.timeout(args.timeout):
            report["memory"] = await held_connections(port, pids, args.memory_connections)
            await asyncio.gather(*(drained(pid, start) for pid, start in zip(pids.values(), before, strict=True)))
    return report


async def run(args, root):
    nexus = find_nexus_bin(args.nexus)
    binary, load_digest = await asyncio.gather(asyncio.to_thread(metadata, nexus),
                                               asyncio.to_thread(file_sha256, args.load))
    results = []
    if "loopback" in args.routes:
        results.append(await measure(args, "loopback", 0))
    if "socks5-direct" in args.routes:
        port = free_port(socket.SOCK_STREAM)
        config = root / "direct.kdl"
        config.write_text('schema-version 1\nrole "client"\n'
                          f'inbounds {{ inbound "socks" type="socks5" {{ listen host="127.0.0.1" port={port}; '
                          'authentication "none"; }; }\noutbounds { outbound "direct" type="direct"; }\n'
                          'routing { final "direct"; }\n')
        async with run_core(nexus, config) as pid:
            await asyncio.wait_for(wait_tcp(port), 8)
            results.append(await measure(args, "socks5-direct", port, client=pid))
    quic = [proto for proto in ROUTES[2:] if proto in args.routes]
    if quic:
        cert, key = await asyncio.to_thread(generate_self_signed, root)
        for proto in quic:
            async with quic_pair(nexus, root, cert, key, proto) as (client, server, port, _, _):
                results.append(await measure(args, proto, port, client=client, server=server))
    return dict(method="native-v2", binary=binary, load_sha256=load_digest,
                core_cpus=sorted(os.sched_getaffinity(0)),
                load_cpus=args.load_cpus or "inherit", benchmarks=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nexus")
    parser.add_argument("--load", required=True, type=Path, help="compiled tests/bench/loopback.cpp")
    parser.add_argument("--load-cpus", help="taskset CPU list for the load generator only")
    parser.add_argument("--routes", choices=ROUTES, nargs="+", default=ROUTES)
    parser.add_argument("--mib", type=int, default=1024, help="total MiB per direction and stream count")
    parser.add_argument("--connections", type=int, default=4096)
    parser.add_argument("--memory-connections", type=int, default=0, help="hold this many additional connections for RSS sampling")
    parser.add_argument("--timeout", type=int, default=90, help="deadline per route in seconds")
    args = parser.parse_args()
    args.load = args.load.resolve(strict=True)
    if args.memory_connections < 0:
        parser.error("memory connections must be nonnegative")
    if args.mib < 8 or args.mib % 8 or not 32 <= args.connections <= 1000000 or args.timeout <= 0:
        parser.error("use a positive multiple of 8 MiB, 32–1000000 connections and a positive timeout")
    with tempfile.TemporaryDirectory(prefix="nexus-native-") as td:
        print(json.dumps(asyncio.run(run(args, Path(td))), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
