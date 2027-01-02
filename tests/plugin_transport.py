"""Independent upgrade peer and pooled CONNECT detours for a C++26 module."""
import asyncio
import base64
from contextlib import AsyncExitStack
import hashlib
import socket
import ssl

from quic_loopback import free_port, socks5_connect
from bench_ss2022_udp import associate, association, udp_socket

HOST = "127.0.0.1"
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


async def read_frame(reader, expected=0x82):
    op, size = await reader.readexactly(2)
    assert op == expected and size & 128 and size & 127 < 126
    key = await reader.readexactly(4)
    data = await reader.readexactly(size & 127)
    return bytes(x ^ key[i & 3] for i, x in enumerate(data))


async def upgraded(reader, writer, websocket, early, secure):
    session = writer.get_extra_info("ssl_object")
    if secure:
        assert session and session.selected_alpn_protocol() == "http/1.1"
    else:
        assert session is None
    header = await reader.readuntil(b"\r\n\r\n")
    request, *fields = header[:-4].split(b"\r\n")
    assert request == b"GET /plugin HTTP/1.1"
    h = {k.lower(): v.strip() for k, v in (line.split(b":", 1) for line in fields)}
    assert h[b"host"] == (b"localhost" if secure else HOST.encode()) and h[b"x-test"] == b"fixture"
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
        assert b"x-early" not in h
        hello = await read_frame(reader) if websocket else await reader.readexactly(7)
    assert hello == b"\x01\x7f\x00\x00\x01\x1f\x90", hello
    payload = await read_frame(reader) if websocket else await reader.readexactly(4)
    assert payload == bytes(x ^ 0xa5 for x in b"test")
    writer.write(b"\x02\x02" + payload[:2] + b"\x89\x01?\x80\x02" + payload[2:] if websocket else payload)
    await writer.drain()
    if websocket:
        assert await read_frame(reader, 0x8a) == b"?"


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
        (ws, "framed HTTP upgrades require TLS"),
        (f"{tls}; {ws}; {ws}", "duplicate plugin transport"),
        (tls.replace("verify #true", 'verify #true; alpn "h2"') + "; " + ws, "requires HTTP/1.1 ALPN"),
        (tls + '; transport "http-upgrade" library="module:grpc";', "exactly one HTTP upgrade role"),
    ):
        await reject(binary, cfg, base.replace("udp #true", body), error, "check")
    for kind, body, error in (
        ("httpupgrade", "max-early-data 3;", "max-early-data"),
        ("httpupgrade", 'early-data-header-name "X-Early";', "early-data-header-name"),
        ("httpupgrade", 'host "a"; host "b";', "host"),
        ("httpupgrade", 'path "relative";', "path"),
        ("httpupgrade", 'path "/a"; path "/b";', "path"),
        ("httpupgrade", 'host "bad\\r\\nInjected: x";', "host"),
        ("httpupgrade", 'header "" "x";', "header"),
        ("httpupgrade", 'header "Name";', "header"),
        ("httpupgrade", 'header "Name" "bad\\nvalue";', "header"),
        ("httpupgrade", 'header "X-Test" "value";' * 65, "header"),
        ("httpupgrade", 'unknown "x";', "unknown"),
        ("websocket", 'header "Connection" "close";', "rejected its options"),
        ("websocket", 'max-early-data 8193;', "max-early-data"),
        ("websocket", 'max-early-data -1;', "max-early-data"),
        ("websocket", 'max-early-data 1024; max-early-data 2048;', "max-early-data"),
        ("websocket", 'early-data-header-name "Host";', "rejected its options"),
        ("websocket", 'early-data-header-name "Sec-WebSocket-Key";', "rejected its options"),
        ("websocket", 'path "/ws?ed=9000";', "path"),
        ("websocket", 'path "/ws?ed=abc";', "path"),
        ("websocket", 'path "/ws?ed=1&ed=2";', "path"),
    ):
        expected = error if " " in error else "invalid HTTP upgrade option: " + error
        config_body = f'{tls}; transport "{kind}" {{ {body} }}'
        await reject(binary, cfg, base.replace("udp #true", config_body), expected, "check")

    async def scenario(kind, detour=None, early=False, factory=False, secure=True, absolute=False, query=False):
        outcomes = asyncio.Queue()
        finish = asyncio.Event()

        async def peer(reader, writer):
            try:
                await upgraded(reader, writer, kind == "websocket", early, secure)
            except Exception as error:
                outcomes.put_nowait(error)
            else:
                outcomes.put_nowait(None)
                await finish.wait()
            finally:
                writer.close()

        async with AsyncExitStack() as stack:
            listener = await stack.enter_async_context(await asyncio.start_server(
                peer, HOST, 0, ssl=context if secure else None))
            dest = listener.sockets[0].getsockname()[1]
            path = "/plugin?ed=7" if query else "/plugin"
            binding = f'"http-upgrade" library="{binary.with_name(f"nxd-{kind}.so")}"' if absolute else f'"{kind}"'
            transport = f'transport {binding} {{ path "{path}"; header "X-Test" "fixture";'
            if query:
                transport += ' early-data-header-name "X-Early";'
                if not early:
                    transport += ' max-early-data 0;'
            elif early:
                transport += ' max-early-data 7; early-data-header-name "X-Early";'
            transport += ' }'
            lower = ""
            if detour:
                lower = await proxy_carrier(stack, binary, root, running, detour)
                transport += '; detour "carrier"'
            local = free_port(socket.SOCK_STREAM)
            settings = (tls + "; " if secure else "") + transport
            text = config(local, dest, library).replace("udp #true", settings)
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

    # Plain HTTPUpgrade takes its host header from the dial target. Its
    # prefetched acknowledgement has to survive handoff to either factory.
    await scenario("httpupgrade", secure=False, absolute=True)
    await scenario("httpupgrade", factory=True, secure=False)
    await scenario("httpupgrade")
    await scenario("websocket", absolute=True, query=True)
    await scenario("httpupgrade", "h2")
    await scenario("websocket", "h3", early=True, query=True)
    await scenario("httpupgrade", "h2", factory=True)
    await scenario("websocket", "h3", early=True, factory=True)


async def verify_packet_filter(binary, root, build, config, running, reject):
    """Direct and nested datagrams use the same independent packet module."""
    lib = root / "packet-filter.so"
    build(lib, source="protocol_packet_filter.cppm")
    key = root / "packet-filter.key"
    key.write_bytes(base64.b64encode(b"fixture-key") + b"\r\n")
    key.chmod(0o600)
    cfg = root / "packet-filter.kdl"
    listener = free_port(socket.SOCK_STREAM)
    loop = asyncio.get_running_loop()
    with udp_socket() as upstream, udp_socket() as foreign:
        base = config(listener, upstream.getsockname()[1], lib).replace(
            "udp #true", f'udp-mode "native"; host-key-file "{key}"')
        await reject(binary, cfg, base.replace('udp-mode "native"', "udp #true"),
                     "unsupported keyed stream packet mode", "check")
        await reject(binary, cfg, base.replace(f'host-key-file "{key}"', ""),
                     "requires host-key-file", "check")
        for layered in (False, True):
            async with AsyncExitStack() as stack:
                text = base
                if layered:
                    port = free_port(socket.SOCK_STREAM)
                    while port == listener:
                        port = free_port(socket.SOCK_STREAM)
                    peer = root / "packet-hop.kdl"
                    peer.write_text(f'''workers 1
inbounds {{ socks5 "lower" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
''')
                    await stack.enter_async_context(running(binary, peer, port))
                    hop = f'socks5 "hop" {{ server host="{HOST}" port={port}; udp #true; }}'
                    text = text.replace('direct "direct"', 'direct "direct"\n    ' + hop)
                    text = text.replace('options "client"', 'options "client"; detour "hop"')
                cfg.write_text(text)
                await stack.enter_async_context(running(binary, cfg, listener))
                async with asyncio.timeout(8), association(listener) as (client, relay):
                    target = socket.inet_aton(HOST) + b"\x1f\x90"
                    header = b"\0\0\0\1" + target
                    # The 11-byte UoT+CRLF envelope straddles the 16 KiB
                    # reader boundary in the middle two cases.
                    for sequence, size in enumerate((0, 16373, 16374, 32000, 1), 1):
                        payload = bytes([sequence]) * size
                        frame = b"\0" + target + size.to_bytes(2, "big") + b"\r\n" + payload
                        await loop.sock_sendto(client, header + payload, relay)
                        packet, remote = await loop.sock_recvfrom(upstream, 65535)
                        assert packet == b"Q" + bytes([sequence]) + frame
                        await loop.sock_sendto(foreign, b"!" + packet[1:], remote)
                        await loop.sock_sendto(upstream, b"drop", remote)
                        await loop.sock_sendto(upstream, b"R" + packet[1:], remote)
                        response, source = await loop.sock_recvfrom(client, 65535)
                        assert source == relay and response == header + payload
                if not layered:
                    # Encoding failure and invalid output in either direction
                    # terminate one association. Only probes may reach the peer.
                    for send, response in ((b"!", None), (b"X", None), (b"probe", b"X"),
                                           (b"probe", b"R\x01truncated")):
                        async with asyncio.timeout(4):
                            reader, writer = await asyncio.open_connection(HOST, listener)
                            try:
                                relay = await associate(reader, writer)
                                with udp_socket() as client:
                                    await loop.sock_sendto(client, header + send, relay)
                                    if response is not None:
                                        packet, remote = await loop.sock_recvfrom(upstream, 65535)
                                        assert packet.startswith(b"Q\x01") and packet.endswith(send)
                                        await loop.sock_sendto(upstream, response, remote)
                                    assert await reader.read(1) == b""
                            finally:
                                writer.close()
                                await writer.wait_closed()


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
