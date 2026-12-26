"""Linux WireGuard interoperability in a private network namespace.

Run with python3 tests/wireguard_multi_peer_e2e.py /path/to/nexus.
Requires iproute2, wireguard-tools, unshare and Linux WireGuard support.
"""
import asyncio
import ipaddress
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

from e2e_harness import enter_test_network, isolated_network
from quic_loopback import run_core, wait_tcp


def command(*args, data=None):
    return subprocess.check_output(args, input=data)


def setup(root, family=0):
    def addresses(i):
        values = {4: f"10.40.0.{i}/32", 6: f"fd40::{i}/128"}
        return " ".join(f'"{addr}"' for version, addr in values.items() if not family or family == version)

    # Only Nexus needs a key file. Keep the kernel peers' one-use keys in pipes.
    private = root / "client"
    private.touch(mode=0o600, exist_ok=False)
    key = command("wg", "genkey")
    private.write_bytes(key)
    local = command("wg", "pubkey", data=key).strip().decode()
    peers = []
    for i, host in [(2, "127.0.0.1"), (3, "::1")]:
        dev, port = f"wg{i}", 51820 + i
        command("ip", "link", "add", dev, "type", "wireguard")
        command("wg", "set", dev, "listen-port", str(port), "private-key", "/dev/stdin",
                "peer", local, "allowed-ips", "10.40.0.1/32,fd40::1/128", data=command("wg", "genkey"))
        (root / f"{dev}.pub").write_bytes(command("wg", "show", dev, "public-key").strip())
        command("ip", "addr", "add", f"10.40.0.{i}/32", "dev", dev)
        command("ip", "-6", "addr", "add", f"fd40::{i}/128", "dev", dev, "nodad")
        command("ip", "link", "set", dev, "up")
        for flag, src, dst in [("-4", f"10.40.0.{i}", "10.40.0.1"), ("-6", f"fd40::{i}", "fd40::1")]:
            command("ip", flag, "rule", "add", "from", src, "lookup", str(i))
            command("ip", flag, "route", "add", dst, "dev", dev, "table", str(i))
        peers.append(f'''    peer {{
      server host="{host}" port={port}
      public-key-file "{root}/{dev}.pub"
      allowed-ips {addresses(i)}
    }}
''')
    config = root / "wg.kdl"
    config.write_text(f'''schema-version 1
role "client"
workers 1
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{ direct; }}
endpoints {{
  wireguard "tunnel" {{
    private-key-file "{root}/client"
    local-address {addresses(1)}
    on-demand #true
    idle-timeout-s 10
{''.join(peers)}  }}
}}
routing {{ final "tunnel"; }}
''')
    return config


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def connect(reader, writer, addr, *, reject=False):
    writer.write(b"\x05\x01\x00")
    if await reader.readexactly(2) != b"\x05\0":
        raise AssertionError("SOCKS5 greeting failed")
    ip = ipaddress.ip_address(addr)
    writer.write(bytes([5, 1, 0, 1 if ip.version == 4 else 4]) + ip.packed + struct.pack("!H", 17777))
    reply = await reader.readexactly(4)
    if reject:
        if reply[0] != 5 or not 1 <= reply[1] <= 8:
            raise AssertionError(("disabled inner address family", addr, reply))
        return
    if reply[:2] != b"\x05\0" or reply[3] not in (1, 4):
        raise AssertionError((addr, reply))
    await reader.readexactly(6 if reply[3] == 1 else 18)


async def stream(addr, *, reject=False, burst=False):
    reader, writer = await asyncio.open_connection("127.0.0.1", 1080)
    try:
        await connect(reader, writer, addr, reject=reject)
        if reject:
            return
        # A single large write crosses the largest negotiated receive window.
        # Read concurrently so both directions can make progress under backpressure.
        for size in ((512 * 1024,) if burst else (16384,) * 16):
            data = os.urandom(size)
            writer.write(data)
            _, echoed = await asyncio.gather(writer.drain(), reader.readexactly(size))
            if echoed != data:
                raise AssertionError(f"echo mismatch for {addr}")
    finally:
        writer.close()
        await writer.wait_closed()


async def exercise(binary, config, family):
    addresses = ["10.40.0.2", "fd40::3", "10.40.0.3", "fd40::2"]
    servers = [await asyncio.start_server(echo, addr, 17777) for addr in addresses]
    try:
        async with run_core(binary, config):
            await asyncio.wait_for(wait_tcp(1080), 5)
            if family:
                # Both outer transports must work even for a single inner family.
                allowed = [a for a in addresses if ipaddress.ip_address(a).version == family]
                disabled = next(a for a in addresses if a not in allowed)
                await asyncio.wait_for(asyncio.gather(*(stream(a, burst=True) for a in allowed)), 18)
                await asyncio.wait_for(stream(disabled, reject=True), 5)
                print(f"IPv{family}-only tunnel passed on IPv4 and IPv6 peers", flush=True)
                return
            for repeat in (1, 4, 1):
                start = time.monotonic()
                await asyncio.wait_for(asyncio.gather(*(stream(addr) for addr in addresses * repeat)), 18)
                print(f"{repeat * 4} streams x 256 KiB echoed in {time.monotonic() - start:.4f} s", flush=True)
                if repeat == 4:
                    await asyncio.sleep(11)  # let both peers cross the configured idle deadline
    finally:
        for server in servers:
            server.close()


if __name__ == "__main__":
    child = "NEXUS_TEST_PARENT_NETNS" in os.environ
    if len(sys.argv) != (3 if child else 2):
        raise SystemExit(__doc__)
    binary = Path(sys.argv[1]).resolve(strict=True)
    if not child:
        for family in (4, 6, 0):
            isolated_network(__file__, str(binary), str(family), timeout=90)
        raise SystemExit(0)
    enter_test_network()
    family = int(sys.argv[2])
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(exercise(binary, setup(Path(tmp), family), family))
