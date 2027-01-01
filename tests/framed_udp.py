#!/usr/bin/env python3
"""Exercise full and split UDP frames through loopback SOCKS5 and a real proxy pair."""
import argparse
import asyncio
from pathlib import Path
import socket
import tempfile

from bench_ss2022_udp import association, configs, exchange, udp_socket
from bench_xudp import server_config
from quic_loopback import free_port, run_core, wait_tcp, wait_udp


async def check_udp(proxy, *, large=False):
    async with asyncio.timeout(10), association(proxy) as (client, relay):
        with udp_socket() as echo:
            sizes = (48, 1200, 4096)
            if large:
                # IPv4 plus a two-byte length occupies 9 bytes of the 16 KiB read.
                sizes += (16375, 16376, 20000)
            for epoch, size in enumerate(sizes):
                await exchange(client, echo, relay, epoch, 8, 4 if size <= 4096 else 1, size)


def vless_pair(root, encoding, *, transport=""):
    server, port, _, _ = server_config(root, transport=transport)
    proxy = free_port(socket.SOCK_STREAM)
    while proxy == port:
        proxy = free_port(socket.SOCK_STREAM)
    client = root / "client.kdl"
    client.write_text(f'''
workers 1
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={proxy}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "vl" type="vless" {{
        server host="127.0.0.1" port={port}
        authentication {{ uuid-file "{root / 'uuid'}"; }}
        packet-encoding "{encoding}"
        tls {{ server-name "localhost"; ca-file "{root / 'server.crt'}"; verify #true; }}
        {transport}
    }}
}}
routing {{ final "vl"; }}
''')
    return server, port, client, proxy


async def run(binary):
    for encoding in ("native", "uot", "fixed", "packetaddr", "xudp"):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            server, port, client, proxy = (configs(root, "aes-128-gcm", uot=encoding == "uot")
                                            if encoding in ("native", "uot") else vless_pair(root, encoding))
            async with run_core(binary, server) as sid, run_core(binary, client):
                async with asyncio.timeout(10):
                    if encoding == "native":
                        await wait_udp(sid, set(), port)
                    else:
                        await wait_tcp(port)
                    await wait_tcp(proxy)
                await check_udp(proxy, large=True)
                print(f"UDP framing {encoding} passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", metavar="nxd", type=Path)
    asyncio.run(run(parser.parse_args().nexus.resolve(strict=True)))
