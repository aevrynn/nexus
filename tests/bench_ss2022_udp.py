#!/usr/bin/env python3
"""Verify and measure native SS2022 UDP over a Linux loopback SOCKS5 association."""
import argparse
import asyncio
import base64
from contextlib import AsyncExitStack, asynccontextmanager
import json
import math
import os
from pathlib import Path
import socket
import struct
import tempfile
import time

from bench_native import resident_kib, scheduler_delta, scheduler_snapshot, verify_affinity
from bench_protocols import metadata, resources
from quic_loopback import free_port, run_core, wait_tcp, wait_udp

LOCAL = "127.0.0.1"
METHODS = {"aes-128-gcm": 16, "aes-256-gcm": 32, "chacha20-poly1305": 32}


def dual_port():
    for _ in range(32):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((LOCAL, 0))
            try:
                udp.bind(tcp.getsockname())
            except OSError:
                continue
            return tcp.getsockname()[1]
    raise RuntimeError("no free TCP/UDP loopback port")


def configs(root, method, *, uot=False):
    key = root / "key"
    key.write_bytes(base64.b64encode(os.urandom(METHODS[method])) + b"\n")
    key.chmod(0o600)
    server, client = root / "server.kdl", root / "client.kdl"
    port = dual_port()
    proxy = free_port(socket.SOCK_STREAM)
    while proxy == port:
        proxy = free_port(socket.SOCK_STREAM)
    transport = 'udp-over-tcp "v2"' if uot else 'udp-mode "native"'
    settings = f'method "2022-blake3-{method}"; key-file "{key}";'
    server.write_text(f'''schema-version 1
role "server"
workers 1
inbounds {{
  shadowsocks "ss" {{ listen host="{LOCAL}" port={port}; {settings} }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
''')
    client.write_text(f'''schema-version 1
role "client"
workers 1
inbounds {{
  inbound "local" type="socks5" {{ listen host="{LOCAL}" port={proxy}; authentication "none"; }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "edge" type="shadowsocks" {{ server host="{LOCAL}" port={port}; {settings} {transport}; }}
}}
routing {{ final "edge"; }}
''')
    return server, port, client, proxy


async def associate(reader, writer):
    writer.write(b"\x05\x01\x00")
    if await reader.readexactly(2) != b"\x05\x00":
        raise ValueError("SOCKS5 greeting failed")
    writer.write(b"\x05\x03\x00\x01" + bytes(6))
    reply = await reader.readexactly(10)
    if reply[:4] != b"\x05\x00\x00\x01" or reply[8:] == bytes(2):
        raise ValueError(f"UDP ASSOCIATE failed: {reply!r}")
    return LOCAL, int.from_bytes(reply[8:], "big")


async def exchange(client, echo, relay, epoch, packets, window, size):
    loop = asyncio.get_running_loop()
    header = b"\0\0\0\1" + socket.inet_aton(LOCAL) + struct.pack("!H", echo.getsockname()[1])
    padding = bytes((i % 251 for i in range(size - 8)))
    samples, pending, echoed = [], {}, set()

    async def echo_requests():
        for _ in range(packets):
            data, peer = await loop.sock_recvfrom(echo, 65535)
            seq = data[:8]
            if peer[0] != LOCAL or seq in echoed or seq not in pending or data != pending[seq][0]:
                raise ValueError("unexpected, duplicate or corrupt upstream datagram")
            echoed.add(seq)
            await loop.sock_sendto(echo, data, peer)

    try:
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(echo_requests())
            for first in range(0, packets, window):
                for number in range(first, min(first + window, packets)):
                    seq = struct.pack("!II", epoch, number)
                    payload = seq + padding
                    pending[seq] = (payload, time.perf_counter_ns())
                    await loop.sock_sendto(client, header + payload, relay)
                # Native UDP can reorder replies within the window.
                while pending:
                    data, peer = await loop.sock_recvfrom(client, 65535)
                    arrived = time.perf_counter_ns()
                    seq = data[len(header):len(header) + 8]
                    if peer != relay or seq not in echoed or seq not in pending:
                        raise ValueError("unexpected or duplicate downstream datagram")
                    payload, sent = pending.pop(seq)
                    echoed.remove(seq)
                    if data != header + payload:
                        raise ValueError("incorrect SOCKS endpoint or downstream payload")
                    samples.append(arrived - sent)
    except asyncio.CancelledError as error:
        received = len(samples)
        error.add_note(f"UDP epoch={epoch}, size={size}, relay={relay[1]}, client={client.getsockname()[1]}, "
                       f"echo={echo.getsockname()[1]}, submitted={received + len(pending)}, "
                       f"echoed={received + len(echoed)}, received={received}/{packets}")
        raise
    return samples


def udp_socket():
    sock = socket.socket(type=socket.SOCK_DGRAM)
    try:
        sock.bind((LOCAL, 0))
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


@asynccontextmanager
async def association(proxy):
    reader, writer = await asyncio.open_connection(LOCAL, proxy)
    try:
        relay = await associate(reader, writer)
        with udp_socket() as client:
            yield client, relay
    finally:
        writer.close()
        await writer.wait_closed()


async def measure(args, proxy, pids):
    async with association(proxy) as (client, relay):
        with udp_socket() as echo:
            await exchange(client, echo, relay, 0, 1, 1, args.size)
            await exchange(client, echo, relay, 1, 4 * args.window, args.window, args.size)
            affinity = {k: cpu for k in pids if (cpu := getattr(args, f"{k}_cpu")) is not None}
            verify_affinity(pids, affinity)
            initial = {k: scheduler_snapshot(pid) for k, pid in pids.items()}
            start = time.perf_counter_ns()
            samples = await exchange(client, echo, relay, 2, args.packets, args.window, args.size)
            elapsed = time.perf_counter_ns() - start
            usage = {k: scheduler_delta(initial[k], scheduler_snapshot(pid)) for k, pid in pids.items()}
            verify_affinity(pids, affinity)
            samples.sort()
            memory = {k: resources(pid) for k, pid in pids.items()}
            return dict(packets=len(samples), window=args.window, size=args.size, elapsed_ns=elapsed,
                        packets_s=round(len(samples) * 1e9 / elapsed, 1), affinity=affinity,
                        scheduling=usage, rss_mib={k: value[0] for k, value in memory.items()},
                        fds={k: value[1] for k, value in memory.items()},
                        **{f"p{p}_us": samples[math.ceil(len(samples) * p / 100) - 1] / 1000
                           for p in (50, 95, 99)})


async def measure_associations(args, proxy, pids):
    """Keep associations open, recheck each at every step, and sample outside timed exchanges."""
    affinity = {k: cpu for k in pids if (cpu := getattr(args, f"{k}_cpu")) is not None}
    snapshots = {}

    def record(label):
        verify_affinity(pids, affinity)
        snapshots[str(label)] = {role: dict(rss_kib=resident_kib(pid), fds=resources(pid)[1])
                                 for role, pid in pids.items()}

    record(0)
    epoch = 0
    sessions = []
    with udp_socket() as echo:
        async with AsyncExitStack() as stack:
            for count in sorted({1, 8, 64, 128, 256, args.associations}):
                if count > args.associations:
                    break
                while len(sessions) < count:
                    client, relay = await stack.enter_async_context(association(proxy))
                    sessions.append((client, relay))
                    await exchange(client, echo, relay, epoch, 1, 1, args.size)
                    epoch += 1
                for client, relay in sessions:
                    await exchange(client, echo, relay, epoch, 1, 1, 128)
                    epoch += 1
                record(count)
    record("closed")
    if args.drain:
        start = time.monotonic()
        while any(resources(pid)[1] > snapshots["0"][role]["fds"] for role, pid in pids.items()):
            await asyncio.sleep(0.25)
        record("drained")
        snapshots["drain_seconds"] = round(time.monotonic() - start, 2)
    return dict(associations=args.associations, size=args.size, affinity=affinity, snapshots=snapshots)


async def trial(args, binary, method):
    with tempfile.TemporaryDirectory() as folder:
        server, port, client, proxy = configs(Path(folder), method)
        async with run_core(binary, server, cpu=args.server_cpu) as sid:
            async with asyncio.timeout(10):
                await wait_udp(sid, set(), port)
            async with run_core(binary, client, cpu=args.client_cpu) as cid:
                async with asyncio.timeout(10):
                    await wait_tcp(proxy)
                async with asyncio.timeout(args.timeout):
                    run_trial = measure_associations if args.associations else measure
                    return await run_trial(args, proxy, {"server": sid, "client": cid})


async def run(args):
    builds = [("candidate", args.nexus)]
    if args.baseline:
        builds.insert(0, ("baseline", args.baseline))
    info = {label: metadata(binary) for label, binary in builds}
    if len({entry["backend"] for entry in info.values()}) != 1:
        raise ValueError("the baseline and candidate must use the same backend")
    for index in range(args.rounds):
        for method in args.method or METHODS:
            for order, (label, binary) in enumerate(builds):
                result = await trial(args, binary, method)
                print(json.dumps(dict(build=label, round=index + 1, order=order + 1, method=method,
                                      **info[label], **result)), flush=True)
        builds.reverse()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--method", action="append", choices=METHODS)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--packets", type=int, default=4096)
    parser.add_argument("--window", type=int, default=8)
    parser.add_argument("--size", type=int, default=1200)
    parser.add_argument("--server-cpu", type=int)
    parser.add_argument("--client-cpu", type=int)
    parser.add_argument("--associations", type=int, default=0, help="measure memory and FDs for N live associations")
    parser.add_argument("--drain", action="store_true", help="wait for the idle sockets to close after --associations")
    parser.add_argument("--timeout", type=float, help="seconds per trial after startup, default 60 or 90 with --drain")
    args = parser.parse_args()
    if args.timeout is None:
        args.timeout = 90 if args.drain else 60
    if args.associations < 0 or (args.drain and not args.associations):
        parser.error("--associations requires a nonnegative count and --drain requires live associations")
    if not (1 <= args.window <= args.packets <= 2**32 and 8 <= args.size <= 65400 and args.rounds > 0
            and math.isfinite(args.timeout) and args.timeout > 0):
        parser.error("require positive rounds and timeout, 1 <= window <= packets <= 2^32, 8 <= size <= 65400")
    args.nexus = args.nexus.resolve(strict=True)
    if args.baseline:
        args.baseline = args.baseline.resolve(strict=True)
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
