"""Linux VLESS/TLS XUDP loopback, with several requests outstanding on one connection."""
import argparse
import asyncio
import json
import math
import os
from pathlib import Path
import socket
import ssl
import struct
import tempfile
import time
import uuid

from bench_protocols import metadata, resources
from quic_loopback import free_port, generate_self_signed, run_core, wait_tcp

SCALES = (1, 32, 128, 512)


def counters(pid):
    root = Path(f"/proc/{pid}")
    fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
    cpu = sum(map(int, fields[11:13])) * 1000 / os.sysconf("SC_CLK_TCK")
    switches = 0
    for status in (root / "task").glob("*/status"):
        try:
            switches += sum(int(line.split()[1]) for line in status.read_text().splitlines()
                            if line.startswith("voluntary_ctxt_switches:"))
        except FileNotFoundError:
            continue
    return cpu, switches


async def exchange(reader, writer, udp, address, sessions, epoch, window):
    loop = asyncio.get_running_loop()
    samples = []
    for start in range(1, sessions + 1, window):
        requests = {}
        for sid in range(start, min(start + window, sessions + 1)):
            body = struct.pack("!II", epoch, sid) + bytes(504)
            meta = struct.pack("!HBB", sid, 1 if epoch == 0 else 2, 1) + address
            packet = struct.pack("!H", len(meta)) + meta + struct.pack("!H", len(body)) + body
            requests[sid] = (body, time.perf_counter_ns())
            writer.write(packet)
        await writer.drain()
        if epoch == 0 and start == 1 and await reader.readexactly(2) != b"\0\0":
            raise ValueError("unexpected VLESS response")
        # Echo before reading replies. UDP and mux replies can both arrive out of order.
        for _ in range(len(requests)):
            packet, peer = await loop.sock_recvfrom(udp, 65535)
            sid = struct.unpack_from("!I", packet, 4)[0]
            if packet != requests[sid][0]:
                raise ValueError("upstream data mismatch")
            await loop.sock_sendto(udp, packet, peer)
        for _ in range(len(requests)):
            size = int.from_bytes(await reader.readexactly(2), "big")
            sid, kind, flags = struct.unpack_from("!HBB", await reader.readexactly(size))
            body, sent = requests.pop(sid)
            if kind != 2 or flags != 1 or await reader.readexactly(2) != b"\x02\x00":
                raise ValueError("unexpected XUDP header")
            if await reader.readexactly(512) != body:
                raise ValueError("downstream data mismatch")
            samples.append(time.perf_counter_ns() - sent)
    return samples


async def measure(pid, port, ctx, user, sessions, packets, window, idle):
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname="localhost")
    try:
        writer.write(b"\0" + user.bytes + b"\0\3")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.setblocking(False)
            udp.bind(("127.0.0.1", 0))
            address = struct.pack("!BHB", 2, udp.getsockname()[1], 1) + socket.inet_aton("127.0.0.1")
            args = (reader, writer, udp, address, sessions)
            await exchange(*args, 0, window)
            await exchange(*args, 1, window)
            before, switches = counters(pid)
            await asyncio.sleep(idle)
            cpu, after = counters(pid)
            samples = []
            start = time.perf_counter_ns()
            for epoch in range(2, 2 + math.ceil(packets / sessions)):
                samples.extend(await exchange(*args, epoch, window))
            elapsed = time.perf_counter_ns() - start
            used, _ = counters(pid)
            rss, fds = resources(pid)
            writer.write(b"".join(struct.pack("!HHBB", 4, sid, 3, 0) for sid in range(1, sessions + 1)))
            await writer.drain()
            samples.sort()
            return {"sessions": sessions, "window": min(window, sessions), "packets": len(samples),
                    "packets_s": round(len(samples) * 1e9 / elapsed, 1),
                    "cpu_ms": used - cpu, "rss_mib": rss, "fds": fds, "idle_s": idle,
                    "idle_cpu_ms": cpu - before, "idle_voluntary_switches": after - switches,
                    **{f"p{p}_us": samples[math.ceil(len(samples) * p / 100) - 1] / 1000
                       for p in (50, 95, 99)}}
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


def server_config(root, *, transport=""):
    cert, key = generate_self_signed(root)
    user = uuid.uuid4()
    path = root / "uuid"
    path.write_text(str(user) + "\n")
    path.chmod(0o600)
    key.chmod(0o600)
    port = free_port(socket.SOCK_STREAM)
    cfg = root / "srv.kdl"
    cfg.write_text(f'''
workers 1
inbounds {{
  inbound "vless-in" type="vless" {{
    listen host="127.0.0.1" port={port}
    authentication {{ user "alice" uuid-file="{path}"; }}
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
    {transport}
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
''')
    ctx = ssl.create_default_context(cafile=str(cert))
    return cfg, port, ctx, user


async def run(args, root):
    cfg, port, ctx, user = server_config(root)
    rows = []
    for count in args.sessions:
        async with run_core(args.nexus, cfg) as pid:
            async with asyncio.timeout(45):
                await asyncio.wait_for(wait_tcp(port), 5)
                rows.append(await measure(pid, port, ctx, user, count, args.packets, args.window, args.idle))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", metavar="nxd", type=Path)
    parser.add_argument("--sessions", nargs="+", type=int, default=SCALES)
    parser.add_argument("--packets", type=int, default=2048)
    parser.add_argument("--window", type=int, default=32)
    parser.add_argument("--idle", type=float, default=1.0)
    args = parser.parse_args()
    if not all(1 <= n <= 65535 for n in args.sessions) or min(args.packets, args.window) < 1 or not 0 <= args.idle < 45:
        parser.error("invalid workload")
    binary = metadata(args.nexus)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps({"binary": binary, "rows": asyncio.run(run(args, Path(tmp)))}))


if __name__ == "__main__":
    main()
