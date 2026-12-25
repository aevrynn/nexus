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
import time

from bench_protocols import baseline, drained, file_sha256, find_nexus_bin, metadata, transfer
from quic_loopback import echo, free_port, generate_self_signed, quic_pair, run_core, socks5_connect, wait_tcp

ROUTES = ("loopback", "socks5-direct", "hysteria2", "tuic")
CASES = [(kind, lanes) for lanes in (1, 8) for kind in ("upload", "download")] + [("connections", 32)]


SEQUENCES = {"full": 0, "duplex8": 2, "download8": 3}


def parse(text, mib, connections, roles, sequence="full"):
    rows = []
    cases = CASES[SEQUENCES[sequence]:None if connections else -1]
    for line, expected in zip(text.splitlines(), cases, strict=True):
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


def memory_kib(pid):
    # A single rollup separates anonymous allocations from resident executable
    # pages, without the delayed per-CPU accounting of /proc/<pid>/statm.
    with Path(f"/proc/{pid}/smaps_rollup").open() as lines:
        fields = {line.split(":", 1)[0]: int(line.split()[1])
                  for line in lines if line.startswith(("Rss:", "Anonymous:"))}
    return dict(rss_kib=fields["Rss"], anonymous_kib=fields["Anonymous"])


def resident_kib(pid):
    return memory_kib(pid)["rss_kib"]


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


def thread_siblings(cpu):
    path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
    try:
        text = path.read_text().strip()
    except OSError:
        return None
    ids = set()
    for item in text.split(","):
        first, _, last = item.partition("-")
        ids.update(range(int(first), int(last or first) + 1))
    return sorted(ids - {cpu})


def cpu_ticks(cpus):
    # User and nice already include guest time. Keep iowait separate from work.
    wanted = {f"cpu{cpu}": cpu for cpu in cpus}
    ticks = {}
    if not wanted:
        return ticks
    with Path("/proc/stat").open() as stats:
        for line in stats:
            name, *values = line.split()
            if name in wanted:
                user, nice, system, idle, wait, irq, softirq, steal = map(int, values[:8])
                busy = user + nice + system + irq + softirq
                ticks[wanted[name]] = (busy, busy + idle + wait + steal)
    return ticks


def sibling_activity(topology, start, end):
    def fraction(cpu):
        if cpu not in start or cpu not in end:
            return None
        busy = end[cpu][0] - start[cpu][0]
        total = end[cpu][1] - start[cpu][1]
        return round(busy / total, 4) if total > 0 and 0 <= busy <= total else None

    return {role: None if cpus is None else {cpu: fraction(cpu) for cpu in cpus}
            for role, cpus in topology.items()}


def scheduler_snapshot(pid):
    """Read cumulative on-CPU time, runnable wait and timeslices for each thread."""
    tasks = Path(f"/proc/{pid}/task")
    try:
        counters = {}
        for thread in tasks.iterdir():
            runtime, wait, slices = map(int, (thread / "schedstat").read_text().split())
            counters[thread.name] = (runtime, wait, slices)
        return counters or None
    except (OSError, ValueError):
        # A disappearing worker can invalidate the whole process delta.
        return None


def scheduler_delta(start, end):
    if not start or not end or start.keys() != end.keys():
        return None
    totals = [0, 0, 0]
    for tid in start:
        for i, (before, after) in enumerate(zip(start[tid], end[tid], strict=True)):
            if after < before:
                return None
            totals[i] += after - before
    return dict(runtime_ns=totals[0], runqueue_wait_ns=totals[1], timeslices=totals[2])


def core_throttle_ms(cpu):
    path = Path(f"/sys/devices/system/cpu/cpu{cpu}/thermal_throttle/core_throttle_total_time_ms")
    try:
        return int(path.read_text())
    except (OSError, ValueError):
        return None


def scheduling_snapshot(pids, affinity):
    return {role: (scheduler_snapshot(pids[role]), core_throttle_ms(cpu)) for role, cpu in affinity.items()}


def scheduling_report(start, end):
    report = {}
    for role, (threads, throttle) in start.items():
        final_threads, final_throttle = end[role]
        measured = throttle is not None and final_throttle is not None and final_throttle >= throttle
        report[role] = dict(scheduler=scheduler_delta(threads, final_threads),
                            core_throttle_ms=final_throttle - throttle if measured else None)
    return report


def verify_affinity(pids, requested):
    """Check every live thread, including workers created after startup."""
    for role, cpu in requested.items():
        pid = pids[role]
        for tid in os.listdir(f"/proc/{pid}/task"):
            try:
                mask = os.sched_getaffinity(int(tid))
            except ProcessLookupError:
                continue
            if mask != {cpu}:
                raise RuntimeError(f"{role} thread {tid} uses CPUs {sorted(mask)}, expected CPU {cpu}")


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
    affinity = {role: cpu for role in pids if (cpu := getattr(args, f"{role}_cpu")) is not None}
    verify_affinity(pids, affinity)
    command = [args.load, str(port), str(args.mib), str(args.connections), *map(str, pids.values())]
    if args.load_cpus:
        command = ["taskset", "-c", args.load_cpus, *command]
    topology = {role: thread_siblings(cpu) for role, cpu in affinity.items()}
    siblings = {cpu for group in topology.values() for cpu in group or ()}
    initial_schedule = scheduling_snapshot(pids, affinity)
    initial_ticks = cpu_ticks(siblings)
    started = time.monotonic_ns()
    proc = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE,
                                                env=dict(os.environ, NEXUS_BENCH_SEQUENCE=args.sequence))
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
    interval = time.monotonic_ns() - started
    final_ticks = cpu_ticks(siblings)
    final_schedule = scheduling_snapshot(pids, affinity)
    if proc.returncode:
        raise RuntimeError(f"{name} load generator exited {proc.returncode}")
    verify_affinity(pids, affinity)
    rows = parse(output.decode(), args.mib, args.connections, pids, args.sequence)
    usage = await asyncio.gather(*(drained(pid, start) for pid, start in zip(pids.values(), before, strict=True)))
    report = dict(protocol=name, sequence=args.sequence, samples=rows, resources=dict(zip(pids, usage, strict=True)))
    if affinity:
        report["affinity"] = affinity
        report["observation_ns"] = interval
        report["scheduling"] = scheduling_report(initial_schedule, final_schedule)
        report["sibling_busy_fraction"] = sibling_activity(topology, initial_ticks, final_ticks)
    if args.memory_connections and pids:
        async with asyncio.timeout(args.timeout):
            report["memory"] = await held_connections(port, pids, args.memory_connections)
            await asyncio.gather(*(drained(pid, start) for pid, start in zip(pids.values(), before, strict=True)))
    return report


async def run(args, root):
    nexus = find_nexus_bin(args.nexus)
    binary, load_digest = await asyncio.gather(asyncio.to_thread(metadata, nexus),
                                               asyncio.to_thread(file_sha256, args.load))
    server_binary = find_nexus_bin(args.server_nexus) if args.server_nexus else nexus
    server_info = binary if server_binary == nexus else await asyncio.to_thread(metadata, server_binary)
    if binary["backend"] != server_info["backend"]:
        raise ValueError("client and server selected different I/O backends")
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
        async with run_core(nexus, config, cpu=args.client_cpu) as pid:
            await asyncio.wait_for(wait_tcp(port), 8)
            results.append(await measure(args, "socks5-direct", port, client=pid))
    quic = [proto for proto in ROUTES[2:] if proto in args.routes]
    if quic:
        cert, key = await asyncio.to_thread(generate_self_signed, root)
        for proto in quic:
            async with quic_pair(nexus, root, cert, key, proto, server_binary=server_binary,
                                 client_cpu=args.client_cpu, server_cpu=args.server_cpu) as (client, server, port, _, _):
                results.append(await measure(args, proto, port, client=client, server=server))
    return dict(method="native-v2", binary=binary, server_binary=server_info if quic else None, load_sha256=load_digest,
                core_cpus=sorted(os.sched_getaffinity(0)),
                load_cpus=args.load_cpus or "inherit", benchmarks=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nexus")
    parser.add_argument("--server-nexus", help="override the QUIC server binary for interoperability comparisons")
    parser.add_argument("--client-cpu", type=int, help="pin the client before startup")
    parser.add_argument("--server-cpu", type=int, help="pin the QUIC server before startup")
    parser.add_argument("--load", required=True, type=Path, help="compiled tests/bench/loopback.cpp")
    parser.add_argument("--load-cpus", help="taskset CPU list for the load generator only")
    parser.add_argument("--routes", choices=ROUTES, nargs="+", default=ROUTES)
    parser.add_argument("--sequence", choices=SEQUENCES, default="full", help="load sequence before the 8-stream download")
    parser.add_argument("--mib", type=int, default=1024, help="total MiB per direction and stream count")
    parser.add_argument("--connections", type=int, default=4096, help="short connections, or 0 to skip them")
    parser.add_argument("--memory-connections", type=int, default=0, help="hold this many additional connections for RSS sampling")
    parser.add_argument("--timeout", type=int, default=90, help="deadline per route in seconds")
    args = parser.parse_args()
    args.load = args.load.resolve(strict=True)
    if any(cpu is not None and cpu < 0 for cpu in (args.client_cpu, args.server_cpu)):
        parser.error("CPU indices must be nonnegative")
    if not set(args.routes).intersection(ROUTES[2:]) and (args.server_nexus or args.server_cpu is not None):
        parser.error("server options require a QUIC route")
    if args.client_cpu is not None and set(args.routes) == {"loopback"}:
        parser.error("client CPU requires a Nexus route")
    if args.memory_connections < 0:
        parser.error("memory connections must be nonnegative")
    if not (args.connections == 0 or 32 <= args.connections <= 1_000_000):
        parser.error("use 0 or 32–1000000 connections")
    if args.mib < 8 or args.mib % 8 or args.timeout <= 0:
        parser.error("use a positive multiple of 8 MiB and a positive timeout")
    with tempfile.TemporaryDirectory(prefix="nexus-native-") as td:
        print(json.dumps(asyncio.run(run(args, Path(td))), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
