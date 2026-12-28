#!/usr/bin/env python3
"""Check native SS2022 UDP against sing-box testing and Xray on loopback, in both directions."""
import argparse
import asyncio
import json
from pathlib import Path
import tempfile

from bench_ss2022_udp import LOCAL, METHODS, association, configs, exchange, udp_socket
from quic_loopback import run_core, run_process, wait_tcp, wait_udp

CASES = ((48, 1, 1), (128, 1, 16), (1200, 8, 64), (4096, 4, 16))


def peer_config(root, peer, method, port, proxy, role):
    ss = dict(method="2022-blake3-" + method, password=(root / "key").read_text().strip())
    if peer == "xray":
        # Xray's default egress policy needs an explicit exception for the local echo socket.
        direct = dict(finalRules=[dict(action="allow", ip=["127.0.0.1/32"])])
        server = dict(log=dict(loglevel="warning"),
                      inbounds=[dict(protocol="shadowsocks", listen=LOCAL, port=port,
                                     settings=dict(network="tcp,udp", **ss))],
                      outbounds=[dict(protocol="freedom", settings=direct)])
        client = dict(log=dict(loglevel="warning"),
                      inbounds=[dict(protocol="socks", listen=LOCAL, port=proxy, settings=dict(udp=True, ip=LOCAL))],
                      outbounds=[dict(protocol="shadowsocks", settings=dict(address=LOCAL, port=port, **ss))])
    else:
        server = dict(log=dict(level="warn"),
                      inbounds=[dict(type="shadowsocks", listen=LOCAL, listen_port=port, **ss)],
                      outbounds=[dict(type="direct")])
        client = dict(log=dict(level="warn"),
                      inbounds=[dict(type="socks", listen=LOCAL, listen_port=proxy)],
                      outbounds=[dict(type="shadowsocks", server=LOCAL, server_port=port, **ss)])
    path = root / "peer.json"
    path.write_text(json.dumps(client if role == "client" else server))
    path.chmod(0o600)
    return path


async def check(binary, peer, role, method):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        server, port, client, proxy = configs(root, method)
        config = peer_config(root, peer, method, port, proxy, role)
        reference = run_process([peer, "run", "-c", config], peer)
        upstream = reference if role == "server" else run_core(binary, server)
        downstream = reference if role == "client" else run_core(binary, client)
        async with upstream as sid:
            async with asyncio.timeout(10):
                await wait_udp(sid, set(), port)
            async with downstream:
                async with asyncio.timeout(10):
                    await wait_tcp(proxy)
                    async with association(proxy) as (user, relay):
                        with udp_socket() as echo:
                            for epoch, (size, window, packets) in enumerate(CASES):
                                await exchange(user, echo, relay, epoch, packets, window, size)


async def run(binary):
    for peer in ("sing-box", "xray"):
        for method in METHODS:
            for role in ("server", "client"):
                print(f"{peer} {role} {method}", flush=True)
                await check(binary, peer, role, method)
    print("SS2022 UDP bidirectional loopback passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", metavar="nxd", type=Path)
    asyncio.run(run(parser.parse_args().nexus.resolve(strict=True)))
