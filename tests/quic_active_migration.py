#!/usr/bin/env python3
"""Live end-to-end QUIC active connection migration verification (Hysteria 2 + TUIC v5).

Verifies that triggering `POST /v1/network-change` mid-stream on an active Hysteria 2 or
TUIC v5 client migrates the live QUIC connection onto a newly bound local UDP port via
ngtcp2_conn_initiate_immediate_migration (PATH_CHALLENGE/PATH_RESPONSE) WITHOUT dropping
the open TCP stream, across multiple consecutive handoffs.
"""
from __future__ import annotations

import asyncio
import http.client
import pathlib
import random
import sys
import tempfile

from quic_loopback import echo, generate_self_signed, quic_pair, socks5_connect, wait_udp


def trigger_network_change(ctrl_port: int, token: str) -> None:
    conn = http.client.HTTPConnection("127.0.0.1", ctrl_port, timeout=5.0)
    try:
        conn.request("POST", "/v1/network-change", body="{}", headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        })
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        if resp.status not in (200, 202):
            raise AssertionError(f"POST /v1/network-change failed: {resp.status} {body}")
    finally:
        conn.close()


async def verify_protocol(binary: pathlib.Path, root: pathlib.Path, cert: pathlib.Path, key: pathlib.Path,
                          echo_port: int, proto: str) -> None:
    async with quic_pair(binary, root, cert, key, proto) as (client, _, socks_port, ctrl_port, token):
        reader, writer = await asyncio.open_connection("127.0.0.1", socks_port)
        try:
            await asyncio.wait_for(socks5_connect(reader, writer, echo_port), 5)
            payload = random.Random(proto)
            ports: list[set[int]] = []
            # Cross ring boundaries with distinct bytes to catch dropped or reordered fragments.
            for step, size in enumerate((2048, 128 * 1024 + 13, 512 * 1024 + 37)):
                if step:
                    await asyncio.to_thread(trigger_network_change, ctrl_port, token)
                    ports.append(await asyncio.wait_for(wait_udp(client, ports[-1]), 5))
                data = payload.randbytes(size)
                writer.write(data)
                await asyncio.wait_for(writer.drain(), 5)
                if await asyncio.wait_for(reader.readexactly(size), 5) != data:
                    raise AssertionError(f"{proto}: echo mismatch after {step} handoffs")
                if not step:
                    ports.append(await asyncio.wait_for(wait_udp(client, set()), 5))
        finally:
            writer.close()
            await writer.wait_closed()
        path = " -> ".join(str(sorted(value)) for value in ports)
        print(f"PASS: {proto} preserved the live stream across 2 handoffs (UDP ports: {path})")


class BurstLoss(asyncio.DatagramProtocol):
    """Drop a single burst after the test stream is established."""
    server = client = None
    armed = False
    dropped = 0

    def connection_made(self, transport):
        self.transport = transport
        self.port = transport.get_extra_info("sockname")[1]

    def datagram_received(self, data, addr):
        if addr == self.server:
            if self.client:
                self.transport.sendto(data, self.client)
            return
        if self.client is None:
            self.client = addr
        if addr != self.client:
            return
        if self.armed and len(data) >= 900 and self.dropped < 3:
            self.dropped += 1
            return
        self.transport.sendto(data, self.server)


async def verify_burst_loss(binary, root, cert, key, echo_port, proto):
    transport, link = await asyncio.get_running_loop().create_datagram_endpoint(
        BurstLoss, local_addr=("127.0.0.1", 0))
    try:
        async with quic_pair(binary, root, cert, key, proto, link=link) as (_, _, port, _, _):
            async with asyncio.timeout(20):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    await socks5_connect(reader, writer, echo_port)
                    rng = random.Random(proto)
                    for size in (1, 128 * 1024 + 17, 4 * 1024 + 3):
                        payload = rng.randbytes(size)
                        writer.write(payload)
                        await writer.drain()
                        if await reader.readexactly(size) != payload:
                            raise AssertionError(f"{proto} payload mismatch after burst loss")
                        link.armed = True
                    if link.dropped != 3:
                        raise AssertionError(f"{proto} dropped {link.dropped} packets, expected 3")
                finally:
                    writer.close()
                    await writer.wait_closed()
        print(f"PASS: {proto} recovered from three consecutive lost data packets")
    finally:
        transport.close()


async def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <path-to-nexus-binary>", file=sys.stderr)
        return 2
    binary = pathlib.Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="nexus-quic-mig-") as td:
        root = pathlib.Path(td)
        cert, key = await asyncio.to_thread(generate_self_signed, root)
        async with await asyncio.start_server(echo, "127.0.0.1", 0) as server:
            echo_port = server.sockets[0].getsockname()[1]
            for proto in ("hysteria2", "tuic"):
                await verify_protocol(binary, root, cert, key, echo_port, proto)
                await verify_burst_loss(binary, root, cert, key, echo_port, proto)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
