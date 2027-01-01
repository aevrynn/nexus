#!/usr/bin/env python3
"""Exercise the native protocol plugin ABI with two loopback nxd processes."""
import argparse
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile

from core_control_e2e import http_req
from plugin_actions import verify_actions
from plugin_credentials import verify_auth, verify_options
from plugin_runtime import verify_runtime
from plugin_transport import verify_plugin_transport
from plugin_fixtures import FixtureBuilder
from plugin_services import verify_services
from plugin_setup import verify_setup
from linux_protocol_modules import verify_protocol_modules
from framed_udp import check_udp
from bench_ss2022_udp import association
from quic_loopback import echo, free_port, socks5_connect

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"


def server_config(port, library, options="server"):
    return f'''
workers 2
shutdown-grace-ms 200
libraries {{ - "example" path={json.dumps(str(library))}; }}
log {{ privacy "verbose"; }}
inbounds {{
    example "entry" {{
        listen host="{HOST}" port={port}
        options "{options}"
        user-limits {{ user "tester" connections=8; }}
    }}
}}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
'''


def client_config(proxy, server, library):
    return f'''
workers 1
shutdown-grace-ms 200
libraries {{ - "example" path={json.dumps(str(library))}; }}
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={proxy}; authentication "none"; }} }}
outbounds {{
    direct "direct"
    example "upstream" {{
        server host="{HOST}" port={server}
        options "client"
        udp #true
    }}
}}
routing {{ final "upstream"; }}
'''


async def reject(binary, cfg, text, reason, command="run", *, hidden=()):
    cfg.write_text(text)
    proc = await asyncio.create_subprocess_exec(binary, command, "--config", cfg,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        log, _ = await asyncio.wait_for(proc.communicate(), 5)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    assert proc.returncode == 1 and reason in log.decode(), (reason, proc.returncode, log)
    assert not any(token in log for token in hidden), "rejected plugin configuration exposed a secret"


@asynccontextmanager
async def running(binary, cfg, port):
    proc = await asyncio.create_subprocess_exec(binary, "run", "--config", cfg,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    log = bytearray()
    try:
        async with asyncio.timeout(8):
            while line := await proc.stdout.readline():
                log.extend(line)
                if f" listening on {HOST}:{port}".encode() in line:
                    break
            else:
                raise AssertionError((cfg, log))
        yield proc.pid
    finally:
        if proc.returncode is None:
            proc.terminate()
        try:
            rest, _ = await asyncio.wait_for(proc.communicate(), 5)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise
        assert proc.returncode == 0, (cfg, proc.returncode, log + rest)


async def verify_prefix(port):
    # The factory reads one byte first, then accumulates at least three
    # without waiting for all seven. Check both sides of the buffer boundary.
    async with asyncio.timeout(10), await asyncio.start_server(echo, HOST, 0) as listener:
        dest = listener.sockets[0].getsockname()[1]
        for size in (3, 7, 8):
            reader, writer = await asyncio.open_connection(HOST, port)
            try:
                writer.write(bytes([1, 127, 0, 0, 1]) + dest.to_bytes(2, "big"))
                assert await reader.readexactly(1) == b"~"
                data = bytes(range(size))
                writer.write(data)
                await writer.drain()
                assert await reader.readexactly(size) == data
                writer.write_eof()
                assert await reader.read(1) == b""
            finally:
                writer.close()
                await writer.wait_closed()


async def verify_tcp(proxy, port):
    reader, writer = await asyncio.open_connection(HOST, proxy)
    try:
        await socks5_connect(reader, writer, port)
        data = bytes(range(256)) * 320 + b"tail"
        writer.write(data)
        await writer.drain()
        writer.write_eof()
        assert await reader.readexactly(len(data)) == data
        assert await reader.read(1) == b""
    finally:
        writer.close()
        await writer.wait_closed()


async def verify_direct_encoder(binary, client, library):
    data = b"frame-boundary" * 5101
    expected = bytes(b ^ (i & 255) for i, b in enumerate(data)) + bytes([len(data) & 255])
    received = asyncio.get_running_loop().create_future()

    async def peer(reader, writer):
        try:
            await reader.readexactly(7)
            writer.write(b"\x7e")
            received.set_result(await reader.read())
            writer.write(b"after-fin")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with asyncio.timeout(10), await asyncio.start_server(peer, HOST, 0) as listener:
        port = listener.sockets[0].getsockname()[1]
        proxy = free_port(socket.SOCK_STREAM)
        client.write_text(client_config(proxy, port, library).replace(
            'example "upstream"', 'example.framed "upstream"').replace('options "client"', 'options { mode "client"; }'))
        async with running(binary, client, proxy):
            reader, writer = await asyncio.open_connection(HOST, proxy)
            try:
                await socks5_connect(reader, writer, 443)
                writer.write(data)
                await writer.drain()
                writer.write_eof()
                assert await received == expected
                assert await reader.read() == b"after-fin"
            finally:
                writer.close()
                await writer.wait_closed()


async def verify_record_decoder(binary, client, library):
    def frame(seq, payload):
        return len(payload).to_bytes(3, "big") + bytes([seq]) + payload

    large = bytes(range(256)) * 1024
    prefix = frame(0, b"first") + frame(1, b"") + frame(2, large)
    cases = [
        (prefix + frame(3, b"last"), b"first" + large + b"last"),
        (frame(0, b"ok") + frame(9, b"rejected"), b"ok"),
        (frame(0, b"ok") + frame(1, b"short")[:-1], b"ok"),
        (frame(0, b"ok") + b"\x00", b"ok"),
        (frame(0, b"ok") + frame(1, large + b"x"), b"ok"),
    ]
    requests = iter(cases)

    async def peer(reader, writer):
        try:
            await reader.readexactly(7)
            wire, _ = next(requests)
            writer.write(b"~" + wire)
            await writer.drain()
        except ConnectionResetError:
            pass
        finally:
            writer.close()

    async with asyncio.timeout(15), await asyncio.start_server(peer, HOST, 0) as listener:
        port = listener.sockets[0].getsockname()[1]
        proxy = free_port(socket.SOCK_STREAM)
        client.write_text(client_config(proxy, port, library).replace(
            'example "upstream"', 'example.records "upstream"').replace('options "client"', 'options { mode "client"; }').replace('udp #true', 'udp #false'))
        async with running(binary, client, proxy):
            for _, expected in cases:
                reader, writer = await asyncio.open_connection(HOST, proxy)
                try:
                    await socks5_connect(reader, writer, 443)
                    writer.write_eof()
                    assert await reader.readexactly(len(expected)) == expected
                    assert await reader.read(1) == b""
                finally:
                    writer.close()
                    await writer.wait_closed()


async def verify_wire(port, *, delayed=False):
    # The independent peer verifies plaintext upstream and encoded downstream.
    # An echo alone could not detect both codecs being bypassed.
    payload = b"GET / HTTP/1.1\r\nHost: local.test\r\n\r\n" + b"x" * 800
    response = b"reply" * 213
    received = asyncio.get_running_loop().create_future()

    async def destination(reader, writer):
        try:
            if delayed:
                writer.write(b"ready")
                await writer.drain()
            received.set_result(await reader.readexactly(len(payload)))
            writer.write(response)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    def transform(data):
        return bytes(c ^ 0xa5 for c in data)

    async with await asyncio.start_server(destination, HOST, 0) as listener:
        target = listener.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection(HOST, port)
        try:
            header = b"\x01" + socket.inet_aton(HOST) + struct.pack("!H", target)
            writer.write(header if delayed else header + transform(payload))
            assert await reader.readexactly(1) == b"~"
            if delayed:
                # The ordered sniffer must time out without closing the data stream.
                assert await reader.readexactly(5) == transform(b"ready")
                writer.write(transform(payload))
            assert await received == payload
            assert await reader.readexactly(len(response)) == transform(response)
        finally:
            writer.close()
            await writer.wait_closed()


async def verify_plugin_tls(binary, root, library):
    # The local TLS peer understands only the fixture handshake. An HTTP
    # CONNECT request or cleartext fallback cannot satisfy this exchange.
    cert, key = root / "tls.crt", root / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-days", "1", "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["nx-fixture"])
    async def peer(reader, writer):
        try:
            assert writer.get_extra_info("ssl_object").selected_alpn_protocol() == "nx-fixture"
            assert (await reader.readexactly(7))[0] == 1
            writer.write(b"~")
            await writer.drain()
            writer.write(await reader.readexactly(4))
            await writer.drain()
        finally:
            writer.close()

    async with await asyncio.start_server(peer, HOST, 0, ssl=context) as listener:
        port = free_port(socket.SOCK_STREAM)
        cfg = root / "tls.kdl"
        tls = f'tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; alpn "nx-fixture"; }}'
        cfg.write_text(client_config(port, listener.sockets[0].getsockname()[1], library).replace('udp #true', tls))
        async with running(binary, cfg, port), asyncio.timeout(10):
            reader, writer = await asyncio.open_connection(HOST, port)
            try:
                await socks5_connect(reader, writer, 8080)
                writer.write(b"test")
                await writer.drain()
                assert await reader.readexactly(4) == b"test"
            finally:
                writer.close()
                await writer.wait_closed()


async def verify_external(binary, root, build_fixture):
    library, invalid = root / "plugin.so", root / "invalid.so"
    build_fixture(library)
    build_fixture(invalid, "-DBAD_ABI")
    await verify_plugin_tls(binary, root, library)
    port = free_port(socket.SOCK_STREAM)
    server, client = root / "server.kdl", root / "client.kdl"
    for selector in ("wait", "late"):
        server.write_text(server_config(port, library).replace('example "entry"', f'example.{selector} "entry"'))
        # Quit during a pending wait, or reject an excessive wait immediately.
        async with running(binary, server, port):
            reader, writer = await asyncio.open_connection(HOST, port)
            assert await asyncio.wait_for(reader.readexactly(1), 2) == b"W"
            if selector == "late":
                assert await asyncio.wait_for(reader.read(1), 2) == b""
        writer.close()
        await writer.wait_closed()
    await reject(binary, server, server_config(port, "relative.so"), "expected a libraries entry", "check")
    await reject(binary, server, server_config(port, invalid), "invalid protocol plugin ABI", "check")
    await reject(binary, server, server_config(port, invalid), "invalid protocol plugin ABI")
    await reject(binary, server, server_config(port, library, "wrong"), "plugin rejected configuration")
    mesh = 'endpoints { example "mesh" { options { mode "mesh"; }; mtu 1420; }; }'
    await reject(binary, server, server_config(port, library) + mesh.replace("mtu 1420", "mtu 900"),
                 "plugin endpoint MTU must be 1280..1500", "check")
    # Read independent endpoint instances in a single generation.
    # A short endpoint table reports addresses without exposing its optional tail.
    token = root / "token"
    token.write_text("plugin-control-test-local-only-12345")
    token.chmod(0o600)
    auth = {"Authorization": "Bearer " + token.read_text()}
    control = free_port(socket.SOCK_STREAM)
    proxy = free_port(socket.SOCK_STREAM)
    while proxy == control:
        proxy = free_port(socket.SOCK_STREAM)
    client.write_text(f"""
workers 1
log {{ privacy "verbose"; }}
control http-listen="{HOST}:{control}" bearer-token-file="{token}"
libraries {{ - "example" path="{library}"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={proxy}; authentication "none"; }} }}
outbounds {{
    direct "direct"
    reference "west-view" endpoint="mesh" exit-node="west"
    reference "east-view" endpoint="mesh" exit-node="east"
}}
endpoints {{
    example "mesh" {{ options {{ mode "mesh"; }}; mtu 1420; }}
    example "pending" {{ options {{ mode "login"; }}; mtu 1420; }}
    example.basic "basic" {{ options {{ mode "mesh"; }}; mtu 1420; }}
}}
routing {{ final "direct"; }}
""")
    async with running(binary, client, proxy):
        path = "/v1/endpoints"
        assert (await asyncio.to_thread(http_req, control, "GET", path))[0] == 401
        code, _, body = await asyncio.to_thread(http_req, control, "GET", path, auth)
        assert code == 200 and b"plugin-control-test" not in body, body
        rows = {row["name"]: row for row in json.loads(body)["endpoints"]}
        for name in ("mesh", "basic"):
            row = rows[name]
            assert row["state"] == "running" and row["addresses"] == ["10.99.2.1"], row
            assert row["network_revision"] == 1, row
        assert rows["mesh"]["peers"] == 0 and rows["mesh"]["latency_ms"] == 17, rows
        assert "peers" not in rows["basic"] and "latency_ms" not in rows["basic"]
        row = rows["pending"]
        assert row["state"] == "needs_login" and row["needs_login"], row
        assert "network_revision" not in row and "addresses" not in row and "auth_url" not in row
        await verify_actions(control, auth)
    # Exercise the actual L3 mux. The endpoint echoes two IP datagrams
    # in a single emit_ip callback and never opens an upstream socket.
    proxy = free_port(socket.SOCK_STREAM)
    client.write_text(f"""
workers 1
log {{ privacy "verbose"; }}
libraries {{ - "example" path={json.dumps(str(library))}; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={proxy}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
{mesh}
routing {{ final "mesh"; }}
""")
    async with running(binary, client, proxy), asyncio.timeout(10), association(proxy) as (sock, relay):
        loop = asyncio.get_running_loop()
        message = bytes.fromhex("00000001c00002011f90") + b"endpoint-batch"
        await loop.sock_sendto(sock, message, relay)
        for _ in range(2):
            reply, _ = await loop.sock_recvfrom(sock, 2048)
            assert reply == message, reply
    port = free_port(socket.SOCK_STREAM)
    spec = server_config(port, library)
    await reject(binary, server, spec.replace('example "entry"', 'example.short "entry"'),
                 "invalid inbound plugin ABI", "check")
    server.write_text(spec.replace('example "entry"', 'example.prefix "entry"'))
    async with running(binary, server, port):
        await verify_prefix(port)
    server.write_text(spec.replace('example "entry"', 'example.transport "entry"'))
    async with running(binary, server, port):
        proxy = free_port(socket.SOCK_STREAM)
        client.write_text(client_config(proxy, port, library).replace(
            'example "upstream"', 'example.transport "upstream"'))
        async with running(binary, client, proxy), asyncio.timeout(15):
            async with await asyncio.start_server(echo, HOST, 0) as listener:
                await verify_tcp(proxy, listener.sockets[0].getsockname()[1])
            await check_udp(proxy)
    await verify_direct_encoder(binary, client, library)
    await verify_record_decoder(binary, client, library)
    valid = server_config(port, library)
    await reject(binary, server, valid.replace('example "entry"', 'example.missing "entry"'),
                 "unknown plugin protocol", "check")
    await reject(binary, server, valid.replace('options "server"', 'options { mode "x"; }'),
                 "invalid plugin option: mode", "check")
    await reject(binary, server, valid + "libraries {}\n", "duplicate libraries", "check")
    await reject(binary, server, valid.replace('- "example" path=', '- "example" path="/unused"; - "example" path='),
                 "duplicate library", "check")
    for declaration in ('library "example" path=', '- "example" builtin=', '- "example" module="ssh" path='):
        await reject(binary, server, valid.replace('- "example" path=', declaration),
                     "expected a libraries entry", "check")
    for ref in ("missing", "plugin"):
        await reject(binary, server, valid.replace('example "entry"', f'{ref} "entry"'),
                     "unsupported type in inbounds", "check")
    server.write_text(valid.replace("libraries {", 'libraries { - "unused" path="/not-installed.so";') + mesh)
    async with running(binary, server, port):
        proxy = free_port(socket.SOCK_STREAM)
        client.write_text(client_config(proxy, port, library).replace(
            'example "upstream"', 'example.block "upstream"').replace('options "client"', 'options { mode "client"; }'))
        async with running(binary, client, proxy), asyncio.timeout(20):
            async with await asyncio.start_server(echo, HOST, 0) as listener:
                dest = listener.sockets[0].getsockname()[1]
                await verify_wire(port)
                await verify_tcp(proxy, dest)
            await check_udp(proxy, large=True)
    port = free_port(socket.SOCK_STREAM)
    ordered = server_config(port, library).replace('final "direct";', '''rules sniff-timeout-ms=60 unknown="skip" udp=#true {
    - action="sniff"
    - final "direct"
};''')
    server.write_text(ordered)
    async with running(binary, server, port), asyncio.timeout(10):
        await verify_wire(port)
        await verify_wire(port, delayed=True)
        proxy = free_port(socket.SOCK_STREAM)
        client.write_text(client_config(proxy, port, library).replace(
            'example "upstream"', 'example.inplace "upstream"'))
        async with running(binary, client, proxy):
            await check_udp(proxy)
    await verify_auth(binary, root, library, server_config, running, reject)
    await verify_options(binary, root, build_fixture, running, reject)
    return library


async def run(binary, include, *, clang=None, std_module=None):
    with tempfile.TemporaryDirectory(prefix="nx-plugin-") as tmp:
        root = Path(tmp)
        build_fixture = FixtureBuilder(root, include, clang=clang, std_module=std_module)
        library = await verify_external(binary, root, build_fixture)
        await verify_protocol_modules(binary, root, reject, running, client_config, build_fixture)
        await verify_setup(binary, root, running, reject, build_fixture)
        await verify_services(binary, root, build_fixture, reject, running)
        await verify_plugin_transport(binary, root, library, client_config, running, reject)
        await verify_runtime(binary, root, build_fixture, server_config, client_config, running, reject)
    print("Protocol plugin ABI, configuration rejection, TCP, ordered sniff replay and UDP over stream and L3 receive batches passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nxd", type=Path)
    parser.add_argument("--include", type=Path, default=ROOT / "include")
    parser.add_argument("--clang", type=Path, help="Clang++ installation to build independent C++26 fixtures")
    parser.add_argument("--std-module", type=Path, help="override the toolchain's std.cppm")
    args = parser.parse_args()
    asyncio.run(run(args.nxd.resolve(strict=True), args.include.resolve(strict=True),
                    clang=args.clang, std_module=args.std_module))
