"""Paired WireGuard downloads from two Linux peers, one private network per sample."""
import argparse
import asyncio
from functools import partial
import json
import os
from pathlib import Path
import random
import statistics
import tempfile
import time

from bench_protocols import file_sha256, metadata
from e2e_harness import enter_test_network, isolated_network
from quic_loopback import run_core, wait_tcp
from wireguard_multi_peer_e2e import command, connect, setup

ADDRESSES = ("10.40.0.2", "fd40::3", "10.40.0.3", "fd40::2")
DEVICES = ("wg2", "wg3")
LINKS = {
    "clean": "delay 4ms",
    "mix": "delay 4ms reorder 8%",
    "gap": "delay 5ms reorder 100% gap 4",
    "loss": "delay 4ms loss random 0.6%",
}
COUNTERS = ("RetransSegs", "TCPSackRecovery", "TCPTimeouts", "TCPDSACKRecv", "TCPDSACKUndo")
BLOCKS = 32
CHUNK = 65536


def tcp_stats():
    values = {}
    for name in ("snmp", "netstat"):
        lines = Path("/proc/self/net", name).read_text().splitlines()
        for header, row in zip(lines[::2], lines[1::2]):
            if header.startswith(("Tcp:", "TcpExt:")):
                values.update(zip(header.split()[1:], map(int, row.split()[1:]), strict=True))
    return {key: values[key] for key in COUNTERS}


async def download(reader, writer, blocks):
    try:
        if await reader.readexactly(1) != b"?":
            raise ValueError("missing start marker")
        for block in blocks:
            writer.write(block)
            await writer.drain()
    finally:
        writer.close()


async def receive(addr, barrier, blocks):
    reader, writer = await asyncio.open_connection("127.0.0.1", 1080)
    try:
        await connect(reader, writer, addr)
        await barrier.wait()
        start = time.monotonic_ns()
        writer.write(b"?")
        for block in blocks:
            if await reader.readexactly(len(block)) != block:
                raise ValueError(f"payload mismatch for {addr}")
        return start, time.monotonic_ns()
    finally:
        writer.close()
        await writer.wait_closed()


async def measure(binary, root, mode, seed, cpu):
    enter_test_network()
    config = setup(root)
    # Reuse the same bytes for each pair, with distinct payloads for every path.
    rng = random.Random(seed)
    blocks = {a: [rng.randbytes(CHUNK) for _ in range(BLOCKS)] for a in ADDRESSES}
    servers = []
    try:
        for addr in ADDRESSES:
            servers.append(await asyncio.start_server(partial(download, blocks=blocks[addr]), addr, 17777))
        async with run_core(binary, config, cpu=cpu):
            await wait_tcp(1080)
            for addr in ADDRESSES[:2]:
                await receive(addr, asyncio.Barrier(1), blocks[addr])
            # A loopback smoke test needs no traffic shaper on a hosted runner.
            devices = () if mode == "loopback" else DEVICES
            for i, dev in enumerate(devices):
                command("ethtool", "-K", dev, "gso", "off", "tso", "off")
                opts = LINKS[mode].split()
                if mode in ("mix", "loss"):
                    opts.extend(("seed", str(seed + i)))
                command("tc", "qdisc", "add", "dev", dev, "root", "netem", *opts)
            before = tcp_stats()
            barrier = asyncio.Barrier(len(ADDRESSES))
            times = await asyncio.gather(*(receive(a, barrier, blocks[a]) for a in ADDRESSES))
            elapsed = max(end for _, end in times) - min(start for start, _ in times)
            after = tcp_stats()
            queues = [json.loads(command("tc", "-j", "-s", "qdisc", "show", "dev", d))[0] for d in devices]
            return {"scenario": mode, "seed": seed, "elapsed_ns": elapsed,
                    "drops": sum(q["drops"] for q in queues) if queues else None,
                    "packets": sum(q["packets"] for q in queues) if queues else None,
                    "netns": {key: after[key] - before[key] for key in COUNTERS}}
    finally:
        for server in servers:
            server.close()
            await server.wait_closed()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--core-cpu", type=int)
    parser.add_argument("--scenario", choices=(*LINKS, "loopback"), action="append")
    parser.add_argument("--sample", nargs=3, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be positive")
    if args.sample:
        mode, seed, result = args.sample
        with tempfile.TemporaryDirectory() as tmp:
            sample = asyncio.run(asyncio.wait_for(
                measure(args.nexus, Path(tmp), mode, int(seed), args.core_cpu), 60))
            Path(result).write_text(json.dumps(sample))
        return
    binaries = {"candidate": args.nexus.resolve(strict=True)}
    if args.baseline:
        binaries = {"baseline": args.baseline.resolve(strict=True), **binaries}
    modes = list(dict.fromkeys(args.scenario or LINKS))
    reports = {label: {"binary": metadata(exe), "samples": []} for label, exe in binaries.items()}
    if len({r["binary"]["backend"] for r in reports.values()}) != 1:
        parser.error("both binaries must select the same backend")
    cpu = [] if args.core_cpu is None else ["--core-cpu", str(args.core_cpu)]
    with tempfile.TemporaryDirectory() as tmp:
        result = Path(tmp) / "result.json"
        for i in range(args.trials):
            for mode in modes:
                for label in (reversed(binaries) if i % 2 else binaries):
                    isolated_network(__file__, str(binaries[label]), *cpu, "--sample", mode, str(501 + i),
                                     str(result), timeout=75)
                    reports[label]["samples"].append(json.loads(result.read_text()))
                    result.unlink()
    for report in reports.values():
        report["median_ms"] = {
            mode: statistics.median(s["elapsed_ns"] for s in report["samples"] if s["scenario"] == mode) / 1e6
            for mode in modes
        }
    print(json.dumps({"driver_sha256": file_sha256(Path(__file__)), "core_cpu": args.core_cpu,
                      "driver_cpus": sorted(os.sched_getaffinity(0)), "links": {m: LINKS.get(m) for m in modes},
                      "streams": len(ADDRESSES), "bytes_per_stream": CHUNK * BLOCKS, "reports": reports}, indent=2))


if __name__ == "__main__":
    main()
