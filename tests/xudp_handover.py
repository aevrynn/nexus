"""Verify XUDP source continuity across independent VLESS/TLS connections."""
import asyncio
from contextlib import suppress
from pathlib import Path
import socket
import struct
import sys
import tempfile

from bench_xudp import server_config
from quic_loopback import run_core, wait_tcp


async def exchange(port, ctx, user, udp, sid):
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname="localhost")
    try:
        # Rotate the stream-local session number but keep the 8-byte GlobalId.
        target = struct.pack("!BHB", 2, udp.getsockname()[1], 1) + socket.inet_aton("127.0.0.1")
        meta = struct.pack("!HBB", sid, 1, 1) + target + b"handover"
        payload = struct.pack("!I", sid)
        framed = struct.pack("!H", len(payload)) + payload
        writer.write(b"\0" + user.bytes + b"\0\3" + struct.pack("!H", len(meta)) + meta + framed)
        await writer.drain()
        if await reader.readexactly(2) != b"\0\0":
            raise ValueError("unexpected VLESS response")
        loop = asyncio.get_running_loop()
        packet, source = await loop.sock_recvfrom(udp, 65535)
        if packet != payload:
            raise ValueError("unexpected upstream datagram")
        await loop.sock_sendto(udp, packet, source)
        size = int.from_bytes(await reader.readexactly(2), "big")
        if struct.unpack_from("!HBB", await reader.readexactly(size)) != (sid, 2, 1):
            raise ValueError("unexpected mux reply")
        if await reader.readexactly(len(framed)) != framed:
            raise ValueError("unexpected downstream datagram")
        return source
    finally:
        # Carrier EOF, deliberately no XUDP End frame.
        writer.close()
        with suppress(ConnectionError):
            await writer.wait_closed()


async def verify(binary, root):
    cfg, port, ctx, user = server_config(root)
    async with run_core(binary, cfg), asyncio.timeout(15):
        await asyncio.wait_for(wait_tcp(port), 5)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.setblocking(False)
            udp.bind(("127.0.0.1", 0))
            sources = [await exchange(port, ctx, user, udp, sid) for sid in range(1, 13)]
            if len(set(sources)) != 1:
                raise ValueError(f"UDP source changed across carriers: {sources}")
            print(f"PASS: XUDP preserved the UDP source through {len(sources)} TLS connections")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        asyncio.run(verify(Path(sys.argv[1]).resolve(strict=True), Path(directory)))
