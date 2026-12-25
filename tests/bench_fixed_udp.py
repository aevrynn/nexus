#!/usr/bin/env python3
"""Measure fixed-UDP queue residency on Linux with a verified loopback peer."""
import argparse
import asyncio
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import struct
import tempfile

from bench_native import memory_kib, verify_affinity
from bench_protocols import metadata, resources
from bench_ss2022_udp import LOCAL, udp_socket
from quic_loopback import free_port, run_core, wait_udp


async def exchange(client, relay, peer, epoch, count):
    loop = asyncio.get_running_loop()
    payloads = {struct.pack("!II", epoch, i).ljust(128, b".") for i in range(count)}
    for data in payloads:
        await loop.sock_sendto(client, data, relay)
    source = None
    pending = payloads.copy()
    for _ in range(count):
        data, address = await loop.sock_recvfrom(peer, 65535)
        if data not in pending or (source is not None and address != source):
            raise ValueError("duplicate, corrupted or misrouted fixed-UDP request")
        source = address
        pending.remove(data)
        await loop.sock_sendto(peer, data, address)
    for _ in range(count):
        data, address = await loop.sock_recvfrom(client, 65535)
        if data not in payloads or address != relay:
            raise ValueError("duplicate, corrupted or misrouted fixed-UDP reply")
        payloads.remove(data)
    return source


async def measure(pid, relay, peer, args):
    def sample():
        if args.cpu is not None:
            verify_affinity({"relay": pid}, {"relay": args.cpu})
        return dict(**memory_kib(pid), fds=resources(pid)[1])

    samples = {"empty": sample()}
    with ExitStack() as stack:
        clients = []
        for i in range(args.sessions):
            client = stack.enter_context(udp_socket())
            source = await exchange(client, relay, peer, i, args.burst)
            clients.append((client, source))
        if len({source for _, source in clients}) != args.sessions:
            raise ValueError("upstream ports were reused during setup")
        samples["active"] = sample()
        if args.drain:
            # Allow the normal idle sweep to reclaim empty queues before flow expiry.
            await asyncio.sleep(2)
            samples["idle"] = sample()
        for i, (client, source) in enumerate(clients, args.sessions):
            if await exchange(client, relay, peer, i, 1) != source:
                raise ValueError("UDP mapping expired before verification")
    if args.drain:
        while resources(pid)[1] > samples["empty"]["fds"]:
            await asyncio.sleep(0.1)
        samples["drained"] = sample()
    return samples


async def trial(args, binary):
    with tempfile.TemporaryDirectory() as folder, udp_socket() as peer:
        port = free_port(socket.SOCK_DGRAM)
        config = Path(folder) / "fixed-udp.kdl"
        config.write_text(f'''schema-version 1
role "client"
workers 1
inbounds {{
    inbound "relay" type="fixed-udp" {{
        listen host="{LOCAL}" port={port}
        target host="{LOCAL}" port={peer.getsockname()[1]}
        idle-timeout-ms 5000
    }}
}}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
''', encoding="utf-8")
        async with run_core(binary, config, cpu=args.cpu) as pid:
            async with asyncio.timeout(10):
                await wait_udp(pid, set(), port)
            async with asyncio.timeout(30):
                return await measure(pid, (LOCAL, port), peer, args)


async def run(args):
    builds = [("candidate", args.nexus)]
    if args.baseline:
        builds.insert(0, ("baseline", args.baseline))
    info = {label: metadata(binary) for label, binary in builds}
    if len({item["backend"] for item in info.values()}) != 1:
        raise ValueError("the baseline and candidate must use the same backend")
    for i in range(args.rounds):
        for order, (label, binary) in enumerate(builds, 1):
            samples = await trial(args, binary)
            print(json.dumps(dict(**info[label], build=label, round=i + 1, order=order,
                                  sessions=args.sessions, burst=args.burst, cpu=args.cpu,
                                  samples=samples)), flush=True)
        builds.reverse()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--sessions", type=int, default=256)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--burst", type=int, default=1)
    parser.add_argument("--drain", action="store_true", help="also sample idle and fully drained flows")
    args = parser.parse_args()
    if args.rounds < 1 or args.sessions < 1 or not 1 <= args.burst <= 64:
        parser.error("use positive rounds and sessions, and a burst of 1..64")
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
