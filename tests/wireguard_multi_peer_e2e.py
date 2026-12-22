"""Linux WireGuard interoperability in a private network namespace.

Run with python3 tests/wireguard_multi_peer_e2e.py /path/to/nexus.
Requires iproute2, wireguard-tools, unshare and Linux WireGuard support.
"""
import asyncio
import ipaddress
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

from quic_loopback import run_core, wait_tcp


def command(*args, data=None):
    return subprocess.check_output(args, input=data)


def setup(root):
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected an isolated loopback network")
    command("ip", "link", "set", "lo", "up")

    def identity(name):
        key = command("wg", "genkey")
        public = command("wg", "pubkey", data=key).strip().decode()
        private = root / name
        private.write_bytes(key)
        private.chmod(0o600)
        (root / (name + ".pub")).write_text(public)
        return public

    local = identity("client")
    peers = []
    for i, host in [(2, "127.0.0.1"), (3, "::1")]:
        dev, port = f"wg{i}", 51820 + i
        identity(dev)
        command("ip", "link", "add", dev, "type", "wireguard")
        command("wg", "set", dev, "listen-port", str(port), "private-key", root / dev,
                "peer", local, "allowed-ips", "10.40.0.1/32,fd40::1/128")
        command("ip", "addr", "add", f"10.40.0.{i}/32", "dev", dev)
        command("ip", "-6", "addr", "add", f"fd40::{i}/128", "dev", dev, "nodad")
        command("ip", "link", "set", dev, "up")
        for family, src, dst in [("-4", f"10.40.0.{i}", "10.40.0.1"), ("-6", f"fd40::{i}", "fd40::1")]:
            command("ip", family, "rule", "add", "from", src, "lookup", str(i))
            command("ip", family, "route", "add", dst, "dev", dev, "table", str(i))
        peers.append(f'''    peer {{
      server host="{host}" port={port}
      public-key-file "{root}/{dev}.pub"
      allowed-ips "10.40.0.{i}/32" "fd40::{i}/128"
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
    local-address "10.40.0.1/32" "fd40::1/128"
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


async def stream(addr):
    reader, writer = await asyncio.open_connection("127.0.0.1", 1080)
    try:
        writer.write(b"\x05\x01\x00")
        if await reader.readexactly(2) != b"\x05\0":
            raise AssertionError("SOCKS5 greeting failed")
        ip = ipaddress.ip_address(addr)
        writer.write(bytes([5, 1, 0, 1 if ip.version == 4 else 4]) + ip.packed + struct.pack("!H", 17777))
        reply = await reader.readexactly(4)
        if reply[:2] != b"\x05\0" or reply[3] not in (1, 4):
            raise AssertionError((addr, reply))
        await reader.readexactly(6 if reply[3] == 1 else 18)
        for _ in range(16):
            data = os.urandom(16384)
            writer.write(data)
            await writer.drain()
            if await reader.readexactly(len(data)) != data:
                raise AssertionError(f"echo mismatch for {addr}")
    finally:
        writer.close()
        await writer.wait_closed()


async def exercise(binary, config):
    addresses = ["10.40.0.2", "fd40::3", "10.40.0.3", "fd40::2"]
    servers = [await asyncio.start_server(echo, addr, 17777) for addr in addresses]
    try:
        async with run_core(binary, config):
            await asyncio.wait_for(wait_tcp(1080), 5)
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
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    binary = Path(sys.argv[1]).resolve(strict=True)
    if not os.environ.get("NEXUS_WG_TEST_PARENT_NS"):
        env = dict(os.environ, NEXUS_WG_TEST_PARENT_NS=os.readlink("/proc/self/ns/net"))
        os.execvpe("unshare", ["unshare", "-Urn", sys.executable, __file__, str(binary)], env)
    if os.environ.pop("NEXUS_WG_TEST_PARENT_NS") == os.readlink("/proc/self/ns/net"):
        raise RuntimeError("network namespace was not isolated")
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(exercise(binary, setup(Path(tmp))))
