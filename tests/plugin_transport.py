"""Independent TLS upgrade peer and pooled CONNECT detours for the C codec."""
import asyncio
import base64
from contextlib import AsyncExitStack
import hashlib
import socket
import ssl

from quic_loopback import free_port, socks5_connect

HOST = "127.0.0.1"
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


async def read_frame(reader):
    op, size = await reader.readexactly(2)
    assert op == 0x82 and size & 128 and size & 127 < 126
    key = await reader.readexactly(4)
    data = await reader.readexactly(size & 127)
    return bytes(x ^ key[i & 3] for i, x in enumerate(data))


async def upgraded(reader, writer, websocket, early):
    assert writer.get_extra_info("ssl_object").selected_alpn_protocol() == "http/1.1"
    header = await reader.readuntil(b"\r\n\r\n")
    request, *fields = header[:-4].split(b"\r\n")
    assert request == b"GET /plugin HTTP/1.1"
    h = {k.lower(): v.strip() for k, v in (line.split(b":", 1) for line in fields)}
    assert h[b"host"] == b"localhost" and h[b"x-test"] == b"fixture"
    assert h[b"upgrade"].lower() == b"websocket"
    response = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    if websocket:
        assert h[b"sec-websocket-version"] == b"13"
        proof = base64.b64encode(hashlib.sha1(h[b"sec-websocket-key"] + GUID).digest())
        response += b"Sec-WebSocket-Accept: " + proof + b"\r\n"
    else:
        assert b"sec-websocket-key" not in h
    # Coalesce the fixture's acknowledgement with the HTTP response. Losing
    # prefetched bytes in either transport would stall the plugin handshake.
    writer.write(response + b"\r\n" + (b"\x82\x01~" if websocket else b"~"))
    await writer.drain()
    if early:
        hello = base64.urlsafe_b64decode(h[b"x-early"] + b"==")
    else:
        hello = await read_frame(reader) if websocket else await reader.readexactly(7)
    assert hello == b"\x01\x7f\x00\x00\x01\x1f\x90", hello
    payload = await read_frame(reader) if websocket else await reader.readexactly(4)
    assert payload == bytes(x ^ 0xa5 for x in b"test")
    writer.write((b"\x82\x04" if websocket else b"") + payload)
    await writer.drain()


async def verify_plugin_transport(binary, root, library, config, running, reject):
    # verify_plugin_tls has just generated this temporary certificate pair.
    cert, key = root / "tls.crt", root / "tls.key"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["http/1.1"])
    cfg = root / "transport.kdl"
    tls = f'tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}'
    base = config(12345, 12346, library)
    ws = 'transport "websocket" { path "/plugin"; }'
    for body, error in (
        (ws, "plugin transport requires authenticated TLS"),
        (f"{tls}; {ws}; {ws}", "duplicate plugin transport"),
        (tls.replace("verify #true", 'verify #true; alpn "h2"') + "; " + ws, "requires HTTP/1.1 ALPN"),
        (tls + '; transport "httpupgrade" { max-early-data 3; }', "invalid or duplicate WebSocket"),
        (tls + '; transport "websocket" { header "Connection" "close"; }', "invalid HTTPUpgrade/WebSocket"),
    ):
        await reject(binary, cfg, base.replace("udp #true", body), error, "check")

    async def scenario(kind, detour=None, early=False, factory=False):
        outcomes = asyncio.Queue()
        finish = asyncio.Event()

        async def peer(reader, writer):
            try:
                await upgraded(reader, writer, kind == "websocket", early)
            except Exception as error:
                outcomes.put_nowait(error)
            else:
                outcomes.put_nowait(None)
                await finish.wait()
            finally:
                writer.close()

        async with AsyncExitStack() as stack:
            listener = await stack.enter_async_context(await asyncio.start_server(peer, HOST, 0, ssl=context))
            dest = listener.sockets[0].getsockname()[1]
            transport = f'transport "{kind}" {{ path "/plugin"; header "X-Test" "fixture";'
            if early:
                transport += ' max-early-data 7; early-data-header-name "X-Early";'
            transport += ' }'
            lower = ""
            if detour:
                lower = await proxy_carrier(stack, binary, root, running, detour)
                transport += '; detour "carrier"'
            local = free_port(socket.SOCK_STREAM)
            text = config(local, dest, library).replace("udp #true", tls + "; " + transport)
            name = "example.transport" if factory else "example"
            cfg.write_text(text.replace('    example "upstream"', lower + f'    {name} "upstream"'))
            await stack.enter_async_context(running(binary, cfg, local))
            # Hold the first stream open while the second uses the same pool.
            writers = []
            try:
                async with asyncio.timeout(12):
                    for _ in range(2 if detour else 1):
                        reader, writer = await asyncio.open_connection(HOST, local)
                        writers.append(writer)
                        await socks5_connect(reader, writer, 8080)
                        writer.write(b"test")
                        await writer.drain()
                        error = await outcomes.get()
                        if error:
                            raise error
                        assert await reader.readexactly(4) == b"test"
            finally:
                finish.set()
                for writer in writers:
                    writer.close()
                    await writer.wait_closed()

    await scenario("httpupgrade")
    await scenario("websocket")
    await scenario("httpupgrade", "h2")
    await scenario("websocket", "h3", early=True)
    await scenario("httpupgrade", "h2", factory=True)
    await scenario("websocket", "h3", early=True, factory=True)


async def proxy_carrier(stack, binary, root, running, detour):
    cert, key = root / "tls.crt", root / "tls.key"
    tls = f'tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}'
    port = free_port(socket.SOCK_DGRAM if detour == "h3" else socket.SOCK_STREAM)
    secret = root / "proxy.password"
    secret.write_text("proxy-password")
    secret.chmod(0o600)
    options = "http2 #false; http3 #true" if detour == "h3" else "http2 #true"
    proxy = root / "detour.kdl"
    proxy.write_text(f'''
workers 1
inbounds {{
    http "proxy" {{
        listen host="{HOST}" port={port}
        authentication "password" username="u" password-file="{secret}"
        tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
        {options}
    }}
}}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
''')
    await stack.enter_async_context(running(binary, proxy, port))
    return f'''
    http-connect "carrier" {{
        server host="{HOST}" port={port}
        http-version "{detour}"
        max-sessions 1
        authentication username="u" password-file="{secret}"
        {tls}
    }}
'''
