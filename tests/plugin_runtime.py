"""Host-managed plugin DNS, cancellation, network generations and shutdown."""
import asyncio
from contextlib import AsyncExitStack, ExitStack, nullcontext
import os
import sys
from pathlib import Path
import socket
import ssl

from core_control_e2e import http_req
from quic_loopback import free_port
from plugin_transport import proxy_carrier, verify_packet_filter
from plugin_services import check


async def verify_runtime(binary, root: Path, build, config, client_config, running, reject):
    def compile_worker(path, name, *flags):
        build(path, *flags, source=f"protocol_{name}.cppm", imports=("protocol_worker.cppm",))

    library = root / "runtime.so"
    compile_worker(library, "runtime")
    outbound = client_config(free_port(socket.SOCK_STREAM), 443, library)
    for settings, error in (
        ('host-stream "upstream"', "outbound or DNS dependency cycle"),
        ('host-stream "direct"', "plugin cannot use host-stream"),
        ('host-password-file "/unused"', "plugin cannot use host-password-file"),
        ('host-password-file "relative"', "expected absolute path"),
        ('host-stream "direct"; host-stream "direct"', "duplicate setting"),
    ):
        await reject(binary, root / "host.kdl", outbound.replace('options "client"', settings + '; options "client"'),
                     error, "check")
    listener = free_port(socket.SOCK_STREAM)
    control = free_port(socket.SOCK_STREAM)
    while control == listener:
        control = free_port(socket.SOCK_STREAM)
    token = root / "runtime-token"
    token.write_text("runtime-loopback-test-token-00001")
    token.chmod(0o600)
    cfg = root / "runtime.kdl"
    text = config(listener, library).replace("workers 2", "workers 1")
    text += f'control http-listen="127.0.0.1:{control}" bearer-token-file="{token}"\n'
    invalid = root / "invalid-runtime.so"
    compile_worker(invalid, "runtime", "-DBAD_RUNTIME")
    await reject(binary, cfg, text.replace(str(library), str(invalid)), "invalid plugin lifecycle ABI", "check")
    cfg.write_text(text)
    # start() aborts in the check subprocess if configuration validation
    # accidentally activates the runtime before a real listener is present.
    await check(binary, cfg)

    async def wait_flags(mask):
        flags = 0
        try:
            async with asyncio.timeout(8):
                while True:
                    reader, writer = await asyncio.open_connection("127.0.0.1", listener)
                    try:
                        flags = (await reader.readexactly(1))[0]
                        if flags & mask == mask:
                            return
                    finally:
                        writer.close()
                        await writer.wait_closed()
                    await asyncio.sleep(0.01)
        except TimeoutError as error:
            raise AssertionError(f"runtime flags {flags:#04x} missing {mask & ~flags:#04x}") from error

    async def notify_network_change():
        auth = {"Authorization": "Bearer " + token.read_text(), "Content-Type": "application/json"}
        code, _, response = await asyncio.to_thread(http_req, control, "POST", "/v1/network-change", auth, b"{}")
        assert code == 200, response

    async with running(binary, cfg, listener):
        await wait_flags(7)  # localhost, explicitly cancelled DNS, posted work
        await notify_network_change()
        await wait_flags(31)  # stale task completed and current generation accepted
        # A long task is pending at shutdown. The fixture verifies stop ->
        # final cancellation -> drained -> release, including rejected resubmission.

    await verify_packet_filter(binary, root, build, client_config, running, reject)

    mesh = root / "mesh-runtime.so"
    compile_worker(mesh, "mesh_runtime")
    cert, key = root / "tls.crt", root / "tls.key"
    endpoint = f'''workers 1
libraries {{ library "fixture" path="{mesh}"; }}
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port={listener}; authentication "none"; }} }}
outbounds {{ direct "direct"; reference "west" endpoint="mesh" exit-node="west"; }}
endpoints {{
    fixture "mesh" {{
        options "mesh"
        mtu 1420
        host-stream "direct"
        host-quic {{ server-name "localhost"; ca-file "{cert}"; verify #true; alpn "h3"; }}
        host-quic-server {{ certificate-file "{cert}"; private-key-file "{key}"; alpn "h3"; }}
    }}
}}
routing {{ final "mesh"; }}
control http-listen="127.0.0.1:{control}" bearer-token-file="{token}"
'''
    await reject(binary, cfg, endpoint.replace('host-stream "direct"', 'host-stream "west"'),
                 "outbound or DNS dependency cycle", "check")
    cfg.write_text(endpoint)
    async with running(binary, cfg, listener):
        await notify_network_change()

    # UDP loopback exercises batch I/O, segmentation, lease ownership,
    # explicit cancellation, a real timeout and outstanding reads at reset/stop.
    tcp_modes = ["stream", "exact", "short", "route", "block"]
    if sys.platform == "linux":
        tcp_modes.extend(("protect", "deny", "timeout"))
    for protocol, modes in (("local", []), ("tcp", tcp_modes), ("udp", ["batch", "gro", "dial", "dial-gro"]), ("quic", [])):
        lib = root / f"{protocol}-runtime.so"
        compile_worker(lib, protocol)
        base = text.replace(str(library), str(lib)).replace('user-limits { user "tester" connections=8; }', '')
        if protocol == "local":
            await reject(binary, cfg, text.replace(str(library), str(lib)),
                         "local stream factory does not support user limits")
            cfg.write_text(base)
            async with running(binary, cfg, listener):
                async def exchange(generation):
                    reader, writer = await asyncio.open_connection("127.0.0.1", listener)
                    try:
                        writer.write(b"A")
                        await writer.drain()
                        assert await asyncio.wait_for(reader.readexactly(1), 4) == bytes([65 ^ generation])
                        assert not await asyncio.wait_for(reader.read(1), 4)
                    finally:
                        writer.close()
                        await writer.wait_closed()
                await exchange(1)
                for command in (b"D", b"E"):
                    reader, writer = await asyncio.open_connection("127.0.0.1", listener)
                    try:
                        writer.write(command)
                        await writer.drain()
                        assert not await asyncio.wait_for(reader.read(1), 2)
                    finally:
                        writer.close()
                        await writer.wait_closed()
                reader, writer = await asyncio.open_connection("127.0.0.1", listener)
                try:
                    writer.write(b"N")
                    await writer.drain()
                    await exchange(1)
                    await notify_network_change()
                    assert not await asyncio.wait_for(reader.read(1), 4)
                    await exchange(2)
                finally:
                    writer.close()
                    await writer.wait_closed()
        if protocol == "quic":
            await verify_quic(binary, root, base, cfg, listener, running, reject, wait_flags, notify_network_change)
        if protocol == "tcp":
            await verify_routed_stream(binary, root, base, cfg, listener, running, wait_flags, notify_network_change)
            await verify_secure_stream(binary, root, base, cfg, listener, running, reject, wait_flags, notify_network_change)
            password = root / "host-password"
            password.write_text("fixture")
            password.chmod(0o600)
            host = base.replace('options "server"', f'''options "carrier"
        host-password-file "{password}"
        host-stream "carrier"''')
            await reject(binary, cfg, host, "invalid plugin host-stream outbound", "check")
            for version in ("h2", "h3"):
                async with AsyncExitStack() as stack:
                    lower = await proxy_carrier(stack, binary, root, running, version)
                    via = host.replace('direct "direct";', 'direct "direct";' + lower)
                    via = via.replace('final "direct";', 'rules { - action="reject"; - final "direct"; };')
                    await reject(binary, cfg, via.replace(str(password), str(password) + ".missing"),
                                 "cannot load plugin host-password-file", "check")
                    cfg.write_text(via)
                    async with running(binary, cfg, listener):
                        await wait_flags(3)
                        await notify_network_change()
                        await wait_flags(7)
        for mode in modes:
            source = base.replace('options "server"', f'options "{mode}"')
            if mode == "block":
                source = source.replace('final "direct";', 'rules { - action="reject"; - final "direct"; };')
            protected = mode in ("protect", "deny", "timeout")
            if protected:
                path = root / f"{mode}.sock"
                source = source.replace('direct "direct";', f'direct "direct" {{ protect-path "{path}"; }};')
            cfg.write_text(source)
            with (socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) if protected else nullcontext()) as bridge:
                if protected:
                    bridge.bind(str(path))
                    bridge.listen(4)
                    bridge.setblocking(False)
                async with running(binary, cfg, listener):
                    if protected:
                        await verify_protection(bridge, mode, listener, wait_flags)
                    # Connected UDP also verifies a foreign port is filtered before the reply.
                    ready = 11 if protected else 3
                    if mode.startswith("dial"):
                        ready |= 16 | 32  # peer filtering and cancelled dial
                    await wait_flags(ready)
                    await notify_network_change()
                    await wait_flags(ready | 4)


async def verify_protection(bridge, mode, listener, wait_flags):
    types = set()
    loop = asyncio.get_running_loop()
    async with asyncio.timeout(4):
        with ExitStack() as peers:
            for _ in range(2):
                peer, _ = await loop.sock_accept(bridge)
                peers.enter_context(peer)
                peer.settimeout(2)
                data, fds, flags, _ = await asyncio.to_thread(socket.recv_fds, peer, 1, 1)
                try:
                    assert data == b"\x01" and not flags & socket.MSG_CTRUNC and len(fds) == 1
                    with socket.socket(fileno=os.dup(fds[0])) as target:
                        types.add(target.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE))
                finally:
                    for fd in fds:
                        os.close(fd)
                if mode == "protect":
                    peer.sendall(b"\x00")
            if mode == "timeout":
                # Both protection calls are outstanding on the same worker.
                # A third connection must be serviced before either completes.
                reader, writer = await asyncio.open_connection("127.0.0.1", listener)
                try:
                    assert await reader.readexactly(1) == b"\x00"
                finally:
                    writer.close()
                    await writer.wait_closed()
                await wait_flags(11)
        assert types == {socket.SOCK_STREAM, socket.SOCK_DGRAM}


async def verify_routed_stream(binary, root, base, cfg, listener, running, wait_flags, change):
    port = free_port(socket.SOCK_STREAM)
    peer = root / "route-peer.kdl"
    peer.write_text(f'''workers 1
shutdown-grace-ms 200
inbounds {{ socks5 "local" {{ listen "127.0.0.1:{port}"; authentication "none"; }}; }}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
''')
    text = base.replace('options "server"', 'options "route"').replace(
        'direct "direct";', f'direct "direct"; socks5 "hop" {{ server "127.0.0.1:{port}"; }};').replace(
        'final "direct";', 'rules unknown="skip" { - action="sniff"; - final "hop"; };')
    cfg.write_text(text)
    async with running(binary, peer, port):
        async with running(binary, cfg, listener):
            await wait_flags(3)
            await change()
            await wait_flags(7)


async def verify_secure_stream(binary, root, base, cfg, listener, running, reject, wait_flags, change):
    cert = root / "tls.crt"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, root / "tls.key")
    context.set_alpn_protocols(["nx-fixture"])

    async def echo(reader, writer):
        try:
            writer.write(await reader.readexactly(6))
            await writer.drain()
            await reader.read(1)
        finally:
            writer.close()

    hello = asyncio.Event()

    async def stall(reader, writer):
        try:
            if await reader.read(1) == b"\x16":
                hello.set()
            await reader.read()
        finally:
            writer.close()

    settings = f'host-tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; alpn "nx-fixture"; }}'
    template = base.replace('options "server"', settings + '; options "stream"')
    await reject(binary, cfg, template, "host-tls requires host-stream", "check")
    await reject(binary, cfg, template.replace('verify #true', 'verify #false'), "invalid or duplicate TLS field", "check")
    for version in ("direct", "h2", "h3", "wrong-name", "timeout", "reset"):
        async with AsyncExitStack() as stack:
            hello.clear()
            stalled = version in ("timeout", "reset")
            server = await stack.enter_async_context(await asyncio.start_server(
                stall if stalled else echo, "127.0.0.1", 0, ssl=None if stalled else context))
            port = server.sockets[0].getsockname()[1]
            text = template
            carrier = "direct"
            if version in ("h2", "h3"):
                carrier = "carrier"
                lower = await proxy_carrier(stack, binary, root, running, version)
                text = text.replace('direct "direct";', 'direct "direct";' + lower)
            if version == "wrong-name":
                text = text.replace('"localhost"', '"wrong.invalid"')
            mode = {"wrong-name": "-", "timeout": "!", "reset": "~"}.get(version, "+")
            cfg.write_text(text.replace('options "stream"', f'host-stream "{carrier}"; options "tls:{mode}{port}"'))
            async with running(binary, cfg, listener):
                if stalled:
                    await asyncio.wait_for(hello.wait(), 3)
                if version != "reset":
                    await wait_flags(3)
                await change()
                await wait_flags(7)


async def verify_quic(binary, root, base, cfg, listener, running, reject, wait_flags, change):
    cert = root / "tls.crt"
    settings = f'host-quic {{ server-name "localhost"; ca-file "{cert}"; verify #true; alpn "h3"; }}'
    template = base.replace('options "server"', settings + '; options "PORT"')
    await reject(binary, cfg, template.replace('alpn "h3";', ''), "requires one ALPN", "check")
    async with AsyncExitStack() as stack:
        lower = await proxy_carrier(stack, binary, root, running, "h3")
        port = int(lower.split('port=', 1)[1].split()[0])
        cfg.write_text(template.replace("PORT", str(port)))
        async with running(binary, cfg, listener):
            await wait_flags(3)
            await change()
            await wait_flags(35)
    key = root / "tls.key"
    server = f'host-quic-server {{ alpn "h3"; certificate-file "{cert}"; private-key-file "{key}"; }}'
    pair = template.replace('options "PORT"', server + '; options "+"')
    pair = pair.replace('host-quic {', 'host-quic { congestion-control "bbr";')
    pair = pair.replace('host-quic-server {', 'host-quic-server { congestion-control "reno";')
    await reject(binary, cfg, pair.replace('"bbr"', '"unknown"'), "invalid or duplicate QUIC congestion-control", "check")
    await reject(binary, cfg, pair.replace('"reno"', '"unknown"'), "invalid congestion-control", "check")
    await reject(binary, cfg, pair.replace('private-key-file', 'certificate-file'), "duplicate field", "check")
    for mode in ("+", "#"):
        cfg.write_text(pair.replace('options "+"', f'options "{mode}"'))
        async with running(binary, cfg, listener):
            await wait_flags(223)
            await change()
            await wait_flags(255)
    cfg.write_text(template.replace("PORT", "0"))
    async with running(binary, cfg, listener):
        await wait_flags(1)
        await change()
        await wait_flags(33)
    await verify_native_auth(binary, root, template, cfg, listener, running, wait_flags, change)
    if os.environ.get("NEXUS_QUIC_ECHO") == "1":
        await verify_quic_echo(binary, root, template, cfg, listener, running, wait_flags, change)
        await verify_quic_client(binary, cert, base, server, cfg, listener, running, wait_flags, change)


async def verify_quic_echo(binary, root, template, cfg, listener, running, wait_flags, change):
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import DatagramFrameReceived, StreamDataReceived

    class Echo(QuicConnectionProtocol):
        def quic_event_received(self, event):
            if isinstance(event, DatagramFrameReceived):
                self._quic.send_datagram_frame(event.data)
            elif isinstance(event, StreamDataReceived):
                stream = 3 if event.stream_id == 2 else event.stream_id
                self._quic.send_stream_data(stream, event.data, end_stream=event.end_stream)

    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"], max_datagram_frame_size=65535)
    config.load_cert_chain(root / "tls.crt", root / "tls.key")
    port = free_port(socket.SOCK_DGRAM)
    server = await serve("127.0.0.1", port, configuration=config, create_protocol=Echo)
    try:
        cfg.write_text(template.replace("PORT", f"+{port}"))
        async with running(binary, cfg, listener):
            await wait_flags(95)
            await change()
            await wait_flags(127)
    finally:
        server.close()


async def verify_quic_client(binary, cert, base, server, cfg, listener, running, wait_flags, change):
    from aioquic.asyncio import connect, QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, DatagramFrameReceived, StreamDataReceived

    received = {}
    closed = asyncio.get_running_loop().create_future()

    class Client(QuicConnectionProtocol):
        def quic_event_received(self, event):
            if isinstance(event, DatagramFrameReceived):
                received["datagram"] = event.data
            if isinstance(event, StreamDataReceived):
                received[event.stream_id] = received.get(event.stream_id, b"") + event.data
            if isinstance(event, ConnectionTerminated) and not closed.done():
                closed.set_result(event.error_code)

    port = free_port(socket.SOCK_DGRAM)
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost",
                               cafile=str(cert), max_datagram_frame_size=65535)
    cfg.write_text(base.replace('options "server"', f'{server}; options "@{port}"'))
    async with running(binary, cfg, listener):
        async with asyncio.timeout(6):
            async with connect("127.0.0.1", port, configuration=config, create_protocol=Client) as client:
                client._quic.send_stream_data(0, b"ping", end_stream=True)
                client._quic.send_stream_data(2, b"ping", end_stream=True)
                client._quic.send_datagram_frame(b"ping")
                client.transmit()
                assert await closed == 17
                assert received == {0: b"ping", 3: b"ping", "datagram": b"ping"}
        await change()
        await wait_flags(32)


async def verify_native_auth(binary, root, template, cfg, listener, running, wait_flags, change):
    async def echo(reader, writer):
        try:
            writer.write(await reader.readexactly(4))
            await writer.drain()
        finally:
            writer.close()

    secret, identity = root / "quic.password", root / "quic.uuid"
    secret.write_text("fixture")
    identity.write_text("01000000-0000-0000-0000-000000000000")
    secret.chmod(0o600)
    identity.chmod(0o600)
    cert, key = root / "tls.crt", root / "tls.key"
    async with await asyncio.start_server(echo, "127.0.0.1", 0) as target:
        for kind in ("tuic", "hysteria2"):
            port = free_port(socket.SOCK_DGRAM)
            uuid = f'uuid-file="{identity}"' if kind == "tuic" else ""
            options = f"{port}/{target.sockets[0].getsockname()[1]}" if uuid else f"H{port}"
            peer = root / "quic-native.kdl"
            peer.write_text(f'''workers 1
inbounds {{
    inbound "local" type="{kind}" {{
        listen host="127.0.0.1" port={port}
        authentication {{ user "local" {uuid} password-file="{secret}"; }}
        tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
    }}
}}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
''')
            cfg.write_text(template.replace("PORT", options))
            async with running(binary, peer, port), running(binary, cfg, listener):
                mask = 7 if uuid else 3
                await wait_flags(mask)
                await change()
                await wait_flags(mask | 32)
