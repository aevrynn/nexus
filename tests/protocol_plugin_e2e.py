#!/usr/bin/env python3
"""Exercise the native protocol plugin ABI with two loopback nxd processes."""
import argparse
import asyncio
from contextlib import asynccontextmanager
import errno
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile

from core_control_e2e import http_req
from plugin_actions import verify_actions
from plugin_runtime import verify_runtime
from plugin_transport import verify_plugin_transport
from linux_leaf_modules import verify_leaf_modules
from plugin_services import verify_services
from linux_protocol_modules import verify_protocol_modules
from framed_udp import check_udp
from bench_ss2022_udp import association
from quic_loopback import echo, free_port, socks5_connect

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"


def build_fixture(path, *flags):
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-fPIC", "-shared", *flags, "-I", ROOT / "include",
                    ROOT / "tests/fixtures/protocol_plugin.c", "-o", path], check=True)


def server_config(port, library, options="server"):
    return f'''
workers 2
shutdown-grace-ms 200
libraries {{ library "example" path={json.dumps(str(library))}; }}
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
libraries {{ library "example" path={json.dumps(str(library))}; }}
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


async def reject(binary, cfg, text, reason, command="run"):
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


async def verify_vpn_modules(binary, root):
    # Never copy or modify the installed modules. Each run has a fresh loader.
    host = root / "nxd"
    shutil.copy2(binary, host)
    cookie = root / "test.cookie"
    cookie.write_text("loopback-test")
    cookie.chmod(0o600)
    cfg = root / "vpn.kdl"
    for module, kind in (("openconnect", "openconnect"), ("openvpn", "openvpn-client")):
        port = free_port(socket.SOCK_STREAM)
        auth = f'authentication cookie-file="{cookie}"' if module == "openconnect" else ""
        text = f"""
workers 1
shutdown-grace-ms 200
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
endpoints {{ {kind} "vpn" {{
    server host="{HOST}" port=9
    {auth}
    tls {{ server-name "localhost"; ca-file "/etc/ssl/certs/ca-certificates.crt"; }}
}} }}
routing {{ final "vpn"; }}
"""
        name = f"nxd-{module}.so"
        await reject(host, cfg, text, name)
        link = root / name
        link.symlink_to(binary.with_name("nxd-snell.so"))
        await reject(host, cfg, text, "incompatible protocol module")
        link.unlink()
        link.symlink_to(binary.with_name(name))
        async with running(host, cfg, port):
            pass
        link.unlink()


async def verify_stream_modules(binary, root):
    host, cfg = root / "nxd", root / "streams.kdl"
    secret = root / "local-test.password"
    secret.write_text("local-fixture-password")
    secret.chmod(0o600)
    ssh = f"""
outbounds {{
    direct "direct"
    ssh "upstream" {{
        server host="{HOST}" port=9
        user "test"
        password-file "{secret}"
        host-key-sha256 "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    }}
}}
"""
    shadow = f"""
outbounds {{
    direct "direct"
    shadowtls "upstream" {{
        server host="{HOST}" port=9
        authentication {{ password-file "{secret}"; }}
        tls {{ server-name "localhost"; ca-file "/etc/ssl/certs/ca-certificates.crt"; verify #true; }}
    }}
}}
"""
    def secure(kind, settings):
        return f"""
outbounds {{
    direct "direct"
    outbound "upstream" type="{kind}" {{
        server host="{HOST}" port=9
        {settings}
        tls {{ server-name "localhost"; ca-file "/etc/ssl/certs/ca-certificates.crt"; verify #true; }}
    }}
}}
"""
    anytls = secure("anytls", f'authentication {{ password-file "{secret}"; }}')
    naive = secure("naive", f'protocol "h2"; authentication username="test" password-file="{secret}"')
    masque = secure("masque", f'authority "localhost"; authentication {{ bearer-file "{secret}"; }}')
    tor = """
services { tor socks-host="127.0.0.1" socks-port=9050 control-host="127.0.0.1" control-port=9051 isolate-streams=#true; }
outbounds { direct "upstream"; }
"""
    def mapped_modules(pid):
        maps = Path(f"/proc/{pid}/maps").read_text().splitlines()
        return {Path(line.split()[-1]).name for line in maps
                if "/nxd-" in line and line.endswith(".so")}

    for module, outbound in (("ssh", ssh), ("shadowtls", shadow), ("anytls", anytls),
                             ("naive", naive), ("masque", masque), ("tor", tor)):
        port = free_port(socket.SOCK_STREAM)
        text = f"""
workers 1
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
{outbound}
routing {{ final "upstream"; }}
"""
        name = f"nxd-{module}.so"
        await reject(host, cfg, text, name)
        # All packaged modules are available beside the real binary.
        async with running(binary, cfg, port) as pid:
            assert mapped_modules(pid) == {name}
    cfg.write_text(text.replace(tor, 'outbounds { direct "upstream"; }'))
    async with running(binary, cfg, port) as pid:
        assert not mapped_modules(pid)


async def verify_openvpn_server(binary, root):
    host, cfg = root / "nxd", root / "openvpn-server.kdl"
    key, cert = root / "server.key", root / "server.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "1", "-keyout", key, "-out", cert],
                   check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    name = "nxd-openvpn.so"
    link = root / name
    for transport, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
        port = free_port(kind)
        listener = free_port(socket.SOCK_STREAM)
        while listener == port:
            listener = free_port(socket.SOCK_STREAM)
        text = f"""
workers 1
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={listener}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
endpoints {{ openvpn-server "server" {{
    listen host="{HOST}" port={port}
    transport "{transport}"
    address "10.55.0.1/24"
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; client-ca-file "{cert}"; verify-client-certificate "require"; }}
}} }}
routing {{ final "direct"; }}
"""
        await reject(host, cfg, text, name)
        link.symlink_to(binary.with_name(name))
        async with running(host, cfg, listener):
            with socket.socket(socket.AF_INET, kind) as probe:
                try:
                    probe.bind((HOST, port))
                except OSError as exc:
                    assert exc.errno == errno.EADDRINUSE, exc
                else:
                    raise AssertionError(f"OpenVPN {transport} did not bind its listener")
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind((HOST, port))
        link.unlink()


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


async def run(binary):
    with tempfile.TemporaryDirectory(prefix="nx-plugin-") as tmp:
        root = Path(tmp)
        await verify_vpn_modules(binary, root)
        await verify_openvpn_server(binary, root)
        await verify_stream_modules(binary, root)
        await verify_protocol_modules(binary, root, reject, running)
        await verify_leaf_modules(binary, root, reject, running)
        await verify_services(binary, root, reject, running)
        library, invalid = root / "plugin.so", root / "invalid.so"
        build_fixture(library)
        inplace = root / "inplace.so"
        build_fixture(inplace, "-DIN_PLACE")
        build_fixture(invalid, "-DBAD_ABI")
        await verify_plugin_tls(binary, root, library)
        await verify_plugin_transport(binary, root, library, client_config, running, reject)
        await verify_runtime(binary, root, build_fixture, server_config, client_config, running, reject)
        port = free_port(socket.SOCK_STREAM)
        server, client = root / "server.kdl", root / "client.kdl"
        for delay in (8000, 60000):
            timer = root / f"timer-{delay}.so"
            build_fixture(timer, f"-DFIXTURE_WAIT_MS={delay}")
            server.write_text(server_config(port, timer).replace('example "entry"', 'example.transport "entry"'))
            # Quit during a pending wait, or reject an excessive wait immediately.
            async with running(binary, server, port):
                reader, writer = await asyncio.open_connection(HOST, port)
                assert await asyncio.wait_for(reader.readexactly(1), 2) == b"W"
                if delay == 60000:
                    assert await asyncio.wait_for(reader.read(1), 2) == b""
            writer.close()
            await writer.wait_closed()
        await reject(binary, server, server_config(port, "relative.so"), "absolute library path", "check")
        await reject(binary, server, server_config(port, invalid), "invalid protocol plugin ABI", "check")
        await reject(binary, server, server_config(port, invalid), "invalid protocol plugin ABI")
        await reject(binary, server, server_config(port, library, "wrong"), "plugin rejected configuration")
        mesh = f'endpoints {{ example "mesh" {{ options "mesh"; mtu 1420; }}; }}'
        await reject(binary, server, server_config(port, library) + mesh.replace("mtu 1420", "mtu 900"),
                     "endpoint mtu", "check")
        # Read independent endpoint instances in a single generation.
        # An older ABI reports addresses without exposing its optional tail.
        short = root / "short.so"
        build_fixture(short, "-DSHORT_ENDPOINT")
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
libraries {{ library "example" path="{library}"; library "short" path="{short}"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={proxy}; authentication "none"; }} }}
outbounds {{
    direct "direct"
    reference "west-view" endpoint="mesh" exit-node="west"
    reference "east-view" endpoint="mesh" exit-node="east"
}}
endpoints {{
    example "mesh" {{ options "mesh"; mtu 1420; }}
    example "pending" {{ options "login"; mtu 1420; }}
    short "basic" {{ options "mesh"; mtu 1420; }}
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
        # in a single receive callback and never opens an upstream socket.
        proxy = free_port(socket.SOCK_STREAM)
        client.write_text(f"""
workers 1
log {{ privacy "verbose"; }}
libraries {{ library "example" path={json.dumps(str(library))}; }}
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
                     "invalid transport factory ABI", "check")
        server.write_text(spec.replace('example "entry"', 'example.transport "entry"'))
        async with running(binary, server, port):
            await verify_prefix(port)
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
                     "options format mismatch", "check")
        await reject(binary, server, valid + "libraries {}\n", "duplicate libraries", "check")
        await reject(binary, server, valid.replace('library "example" path=', 'library "example" path="/unused"; library "example" path='),
                     "duplicate library", "check")
        for ref in ("missing", "plugin"):
            await reject(binary, server, valid.replace('example "entry"', f'{ref} "entry"'),
                         "unsupported type in inbounds", "check")
        server.write_text(valid.replace("libraries {", 'libraries { library "unused" path="/not-installed.so";') + mesh)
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
            client.write_text(client_config(proxy, port, inplace))
            async with running(binary, client, proxy):
                await check_udp(proxy)
    print("Protocol plugin ABI, configuration rejection, TCP, ordered sniff replay and UDP over stream and L3 receive batches passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nxd", type=Path)
    asyncio.run(run(parser.parse_args().nxd.resolve(strict=True)))
