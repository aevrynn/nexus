"""Exercise Linux stream and service modules."""
import asyncio
import socket
import subprocess

from bench_ss2022_udp import configs
from framed_udp import check_udp, vless_pair
from quic_loopback import echo, free_port, socks5_connect, wait_udp


def snell_pair(folder):
    secret = folder / "snell.psk"
    secret.write_text("0123456789abcdef0123456789abcdef")
    secret.chmod(0o600)
    server, client = folder / "server.kdl", folder / "client.kdl"
    port = free_port(socket.SOCK_STREAM)
    proxy = free_port(socket.SOCK_STREAM)
    while proxy == port:
        proxy = free_port(socket.SOCK_STREAM)
    settings = f'version 6; psk-file "{secret}";'
    server.write_text(f'''
workers 1
inbounds {{ snell "entry" {{ listen host="127.0.0.1" port={port}; {settings} replay-window-seconds 60; }} }}
outbounds {{ direct; }}
routing {{ final "direct"; }}
''')
    client.write_text(f'''
workers 1
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port={proxy}; authentication "none"; }} }}
outbounds {{
    direct
    snell "edge" {{ server host="127.0.0.1" port={port}; {settings} }}
}}
routing {{ final "edge"; }}
''')
    return server, port, client, proxy


async def check_tcp(proxy):
    async with asyncio.timeout(10), await asyncio.start_server(echo, "127.0.0.1", 0) as listener:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy)
        try:
            await socks5_connect(reader, writer, listener.sockets[0].getsockname()[1])
            payload = bytes(range(256)) * 271 + b"final"
            writer.write(payload)
            await writer.drain()
            assert await reader.readexactly(len(payload)) == payload
        finally:
            writer.close()
            await writer.wait_closed()


async def verify_leaf_modules(binary, root, reject, running, loaded):
    pairs = {
        "shadowsocks": lambda folder: configs(folder, "aes-128-gcm"),
        "vless": lambda folder: vless_pair(folder, "xudp"),
        "snell": snell_pair,
    }
    for kind, make_pair in pairs.items():
        folder = root / kind
        folder.mkdir()
        server, port, outbound, proxy = make_pair(folder)
        name = f"nxd-{kind}.so"
        for cfg in (server, outbound):
            cfg.write_text('log { privacy "verbose"; }\n' + cfg.read_text())
            await reject(root / "nxd", cfg, cfg.read_text(), name, "check")
            subprocess.run([binary, "check", "--config", cfg], check=True, timeout=5)
        await reject(root / "nxd", server, server.read_text(), name)
        async with running(binary, server, port) as sid:
            if kind == "shadowsocks":
                async with asyncio.timeout(8):
                    await wait_udp(sid, set(), port)
            await reject(root / "nxd", outbound, outbound.read_text(), name)
            async with running(binary, outbound, proxy) as pid:
                await check_tcp(proxy)
                await check_udp(proxy)
                for owner in (sid, pid):
                    loaded(owner, name)
    await verify_transport(binary, root, reject, running, loaded, "xhttp",
                           'path "/split"; mode "stream-one";')
    await verify_transport(binary, root, reject, running, loaded, "grpc",
                           'service-name "Nexus"; authority "localhost";')
    await verify_transport(binary, root, reject, running, loaded, "httpupgrade",
                           'path "/upgrade"; host "localhost";')

    await verify_transport(binary, root, reject, running, loaded, "websocket",
                           'path "/ws"; host "localhost"; max-early-data 256;')

    for kind in ("smux", "h2mux"):
        await verify_transport(binary, root, reject, running, loaded, kind, 'padding #true;', multiplex=True)


async def verify_transport(binary, root, reject, running, loaded, kind, options, *, multiplex=False):
    folder = root / kind
    folder.mkdir()
    carrier_block = f'multiplex library="module:{kind}"' if multiplex else f'transport "{kind}"'
    server, port, client, proxy = vless_pair(folder, "xudp", transport=f'{carrier_block} {{ {options} }}')
    isolated = root / "nxd"
    carrier = f"nxd-{kind}.so"
    inner = root / "nxd-vless.so"
    inner.symlink_to(binary.with_name(inner.name).resolve())
    try:
        for cfg in (server, client):
            await reject(isolated, cfg, cfg.read_text(), carrier, "check")
    finally:
        inner.unlink()
    async with running(binary, server, port) as sid, running(binary, client, proxy) as pid:
        for owner in (sid, pid):
            loaded(owner, carrier, "nxd-vless.so")
        await check_tcp(proxy)
        await check_udp(proxy)


async def verify_active_services(binary, verify, local, port, host):
    await verify(binary, "reversetunnel", local + f"""
outbounds {{ direct; }}
routing {{ final "direct"; }}
libraries {{ - "reverse" module="reversetunnel"; }}
services {{ reverse "edge" {{
    options {{ mode "server"; token "test-only"; control-host "{host}"; control-port 0;
                expose-host "{host}"; expose-port 0; }}
}} }}
""", port)
    await verify(binary, "sntp", local + f"""
outbounds {{ direct; }}
routing {{ final "direct"; }}
libraries {{ - "time-sync" module="sntp"; }}
services {{ time-sync "clock" {{
    clock-source
    options {{ server "{host}"; port 9; timeout-ms 200; }}
}} }}
""", port)
