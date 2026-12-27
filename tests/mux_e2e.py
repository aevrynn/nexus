"""Exercise concurrent VLESS+TLS streams on a single, initially cold carrier."""
import argparse
import asyncio
import json
from pathlib import Path
import random
import tempfile
import uuid

from e2e_harness import listener_ports
from quic_loopback import echo, generate_self_signed, run_core, run_process, socks5_connect, wait_tcp


async def exchange(proxy, origin, seed, barrier=None):
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy)
    try:
        if barrier:
            await barrier.wait()
        await socks5_connect(reader, writer, origin)
        rng = random.Random(seed)
        for size in (161, 16384 + 9, 133137, 128):
            payload = rng.randbytes(size)
            writer.write(payload)
            await writer.drain()
            if await reader.readexactly(size) != payload:
                raise AssertionError(f"stream {seed} received another stream's data")
    finally:
        writer.close()
        await writer.wait_closed()


def pair(root, binary, sing, port, proxy, protocol, padding):
    cert, key = root / "server.crt", root / "server.key"
    user = root / "uuid"
    pad = "#true" if padding else "#false"
    server, client = root / "server.kdl", root / "client.kdl"
    server.write_text(f'''schema-version 1
role "server"
workers 1
inbounds {{ inbound "vl" type="vless" {{
    listen host="127.0.0.1" port={port}
    authentication {{ user "test" uuid-file="{user}"; }}
    multiplex {{ enabled #true; padding {pad}; }}
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
}} }}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
''')
    client.write_text(f'''schema-version 1
role "client"
workers 1
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={proxy}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "vl" type="vless" {{
        server host="127.0.0.1" port={port}
        authentication {{ uuid-file "{user}"; }}
        multiplex {{ enabled #true; protocol "{protocol}"; padding {pad}; max-connections 1; }}
        tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
    }}
}}
routing {{ final "vl"; }}
''')
    if not sing:
        return run_core(binary, server), run_core(binary, client)

    tls = {"enabled": True, "server_name": "localhost", "certificate_path": str(cert)}
    mux = {"enabled": True, "padding": padding}
    if sing == "client":
        inbound = {"type": "socks", "listen": "127.0.0.1", "listen_port": proxy}
        outbound = {"type": "vless", "server": "127.0.0.1", "server_port": port,
                    "uuid": user.read_text(), "tls": tls,
                    "multiplex": dict(mux, protocol=protocol, max_connections=1)}
    else:
        inbound = {"type": "vless", "listen": "127.0.0.1", "listen_port": port,
                   "users": [{"uuid": user.read_text()}],
                   "tls": dict(tls, key_path=str(key)), "multiplex": mux}
        outbound = {"type": "direct"}
    config = root / "sing.json"
    config.write_text(json.dumps({"log": {"level": "error"}, "inbounds": [inbound], "outbounds": [outbound]}))
    peer = run_process(["sing-box", "run", "-c", config], "sing-box")
    if sing == "client":
        return run_core(binary, server), peer
    return peer, run_core(binary, client)


async def run(root, binary, interop):
    generate_self_signed(root)
    user = root / "uuid"
    user.write_text(str(uuid.uuid4()))
    user.chmod(0o600)
    cases = [("smux-v2", None), ("h2mux", None)]
    if interop:
        cases.extend([("h2mux", "client"), ("h2mux", "server")])
    async with await asyncio.start_server(echo, "127.0.0.1", 0) as srv:
        origin = srv.sockets[0].getsockname()[1]
        for protocol, sing in cases:
            for padding in (False, True):
                print(protocol, f"padding={padding}", f"sing-box {sing}" if sing else "Nexus pair", flush=True)
                port, proxy = listener_ports(1, tcp_udp=True)
                server, client = pair(root, binary, sing, port, proxy, protocol, padding)
                async with server, client, asyncio.timeout(20):
                    await asyncio.gather(wait_tcp(port), wait_tcp(proxy))
                    barrier = asyncio.Barrier(6)
                    async with asyncio.TaskGroup() as tasks:
                        for stream in range(barrier.parties):
                            tasks.create_task(exchange(proxy, origin, stream, barrier))
                    await exchange(proxy, origin, 7)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", type=Path)
    parser.add_argument("--interop", action="store_true", help="also test both directions with sing-box")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(run(Path(folder), args.nexus.resolve(strict=True), args.interop))
