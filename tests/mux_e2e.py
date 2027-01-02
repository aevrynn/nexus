"""Exercise concurrent VLESS and Trojan streams on shared TLS carriers."""
import argparse
import asyncio
from contextlib import ExitStack
import json
from pathlib import Path
import random
import socket
import ssl
import struct
import tempfile
import uuid

from e2e_harness import listener_ports, socks5_udp_echo, udp_responders
from quic_loopback import echo, generate_self_signed, run_core, run_process, socks5_connect, wait_tcp


H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RST_STREAM, SETTINGS, GOAWAY = 0, 1, 3, 4, 7
END_STREAM, ACK, END_HEADERS = 1, 1, 4


def h2_frame(kind, stream=0, payload=b"", flags=0):
    return len(payload).to_bytes(3, "big") + struct.pack("!BBI", kind, flags, stream) + payload


async def read_h2_frame(reader, writer, wanted=DATA, sid=1):
    while True:
        header = await reader.readexactly(9)
        kind, flags, stream = struct.unpack("!BBI", header[3:])
        payload = await reader.readexactly(int.from_bytes(header[:3], "big"))
        if kind == SETTINGS and not flags & ACK:
            writer.write(h2_frame(SETTINGS, flags=ACK))
        if kind == wanted and stream == sid:
            return flags, payload
        if kind == RST_STREAM or kind == GOAWAY:
            raise AssertionError(f"unexpected HTTP/2 frame {kind} on {stream}: {payload!r}")


async def h2mux_error_reply(root, port):
    # A bound, non-listening socket keeps the failed destination deterministic.
    with socket.socket() as target, ExitStack() as streams:
        target.bind(("127.0.0.1", 0))
        tls = ssl.create_default_context(cafile=root / "server.crt")
        reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=tls, server_hostname="localhost")
        streams.callback(writer.close)
        host = b"sp.mux.sing-box.arpa"
        user = uuid.UUID((root / "uuid").read_text()).bytes
        vless = b"\0" + user + struct.pack("!BBHBB", 0, 1, 444, 2, len(host)) + host
        writer.write(vless + b"\x01\x02\x00" + H2_PREFACE + h2_frame(SETTINGS))
        if await reader.readexactly(2) != b"\0\0":
            raise AssertionError("VLESS carrier failed")
        # Literal HPACK fields for :method CONNECT and :authority localhost.
        writer.write(h2_frame(HEADERS, 1, b"\x02\x07CONNECT\x01\x09localhost", END_HEADERS))
        request = b"\0\0\x01\x7f\0\0\x01" + struct.pack("!H", target.getsockname()[1])
        writer.write(h2_frame(DATA, 1, request))
        response = bytearray()
        while True:
            flags, payload = await read_h2_frame(reader, writer)
            response.extend(payload)
            if flags & END_STREAM:
                break
        if response not in (b"\x01\x0bdial failed", b"\x01\x14route or dial failed"):
            raise AssertionError(f"missing sing-mux dial failure: {response!r}")
        # The request side was left open. Only NO_ERROR preserves the reply.
        if (await read_h2_frame(reader, writer, RST_STREAM))[1] != bytes(4):
            raise AssertionError("h2mux canceled a completed response")


async def expect_full_pool(proxy, origin):
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy)
    try:
        writer.write(b"\x05\x01\x00\x05\x01\x00\x01\x7f\0\0\x01" + struct.pack("!H", origin))
        reply = await reader.readexactly(12)
        if reply[:4] != b"\x05\x00\x05\x01":
            raise AssertionError(f"full carrier bypassed the pool cap: {reply!r}")
    finally:
        writer.close()
        await writer.wait_closed()


async def h2mux_goaway(root, binary):
    port, proxy = listener_ports(1, tcp_udp=True)
    _, client = pair(root, binary, None, port, proxy, "h2mux", False)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "server.crt", root / "server.key")
    peers = asyncio.Queue()
    server = await asyncio.start_server(lambda r, w: peers.put_nowait((r, w)), "127.0.0.1", port, ssl=tls)
    async with server, client, asyncio.timeout(20):
        await wait_tcp(proxy)
        with ExitStack() as streams:
            async def connect(retire):
                local = await asyncio.open_connection("127.0.0.1", proxy)
                streams.callback(local[1].close)
                _, peer = await asyncio.gather(socks5_connect(*local, 9000), peers.get())
                streams.callback(peer[1].close)
                await peer[0].readuntil(H2_PREFACE)
                peer[1].write(b"\0\0" + h2_frame(SETTINGS, payload=struct.pack("!HI", 3, 1)))
                await read_h2_frame(*peer)  # sing-mux request
                peer[1].write(h2_frame(HEADERS, 1, b"\x88", END_HEADERS))  # :status 200
                if retire:
                    peer[1].write(h2_frame(GOAWAY, payload=struct.pack("!II", 1, 0)))
                # Seeing 'ok' proves the preceding GOAWAY has been consumed.
                peer[1].write(h2_frame(DATA, 1, b"\0ok"))
                if await local[0].readexactly(2) != b"ok":
                    raise AssertionError("h2mux stream did not start")
                return local, peer

            old, retiring = await connect(True)
            new, replacement = await connect(False)  # max-connections is one
            # A full replacement still counts toward max-connections.
            await expect_full_pool(proxy, 9001)
            if not peers.empty():
                raise AssertionError("h2mux opened a second replacement for a full carrier")
            # Increase SETTINGS_MAX_CONCURRENT_STREAMS. Seeing 'up' on the
            # established stream confirms the setting has been processed.
            replacement[1].write(h2_frame(SETTINGS, payload=struct.pack("!HI", 3, 2)))
            replacement[1].write(h2_frame(DATA, 1, b"up"))
            if await new[0].readexactly(2) != b"up":
                raise AssertionError("lost existing stream while updating capacity")
            extra = await asyncio.open_connection("127.0.0.1", proxy)
            streams.callback(extra[1].close)
            await socks5_connect(*extra, 9002)
            await read_h2_frame(*replacement, sid=3)
            replacement[1].write(h2_frame(HEADERS, 3, b"\x88", END_HEADERS))
            replacement[1].write(h2_frame(DATA, 3, b"\0reuse", END_STREAM))
            if await extra[0].read() != b"reuse" or not peers.empty():
                raise AssertionError("failed to reuse connection after SETTINGS increase")
            old[1].write(b"x")
            if (await read_h2_frame(*retiring))[1] != b"x":
                raise AssertionError("retiring carrier lost the active upload")
            old[1].write_eof()
            if not (await read_h2_frame(*retiring))[0] & END_STREAM:
                raise AssertionError("retiring stream lost its half-close")
            for local, peer in ((old, retiring), (new, replacement)):
                peer[1].write(h2_frame(DATA, 1, b"tail", END_STREAM))
                if await local[0].read() != b"tail":
                    raise AssertionError("missing h2mux response after carrier replacement")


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


def pair(root, binary, sing, port, proxy, protocol, padding, *, single_stream=False):
    cert, key = root / "server.crt", root / "server.key"
    user = root / "uuid"
    pad = "#true" if padding else "#false"
    limits = "min-streams 1; max-streams 1; only-tcp #true;" if single_stream else ""
    server, client = root / "server.kdl", root / "client.kdl"
    server.write_text(f'''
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
    client.write_text(f'''
workers 1
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={proxy}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "vl" type="vless" {{
        server host="127.0.0.1" port={port}
        authentication {{ uuid-file "{user}"; }}
        multiplex {{ enabled #true; protocol "{protocol}"; padding {pad}; max-connections 1; {limits} }}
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


async def mux_capacity_and_udp(root, binary, protocol, origin):
    port, proxy = listener_ports(1, tcp_udp=True)
    server, client = pair(root, binary, None, port, proxy, protocol, False, single_stream=True)
    async with server, client, asyncio.timeout(20):
        await asyncio.gather(wait_tcp(port), wait_tcp(proxy))
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy)
        try:
            await socks5_connect(reader, writer, origin)
            await expect_full_pool(proxy, origin)
            # only-tcp sends UDP through the underlying factory even when
            # every multiplexed TCP slot is in use.
            with udp_responders(echo=lambda data, addr: data) as udp:
                payload = b"mux-udp-fallback"
                echoed = await asyncio.to_thread(socks5_udp_echo, proxy, udp["echo"], payload, bind_client=True)
                if echoed != payload:
                    raise AssertionError(f"{protocol} lost UDP fallback traffic")
            writer.write(b"live")
            writer.write_eof()
            if await reader.read() != b"live":
                raise AssertionError(f"{protocol} canceled the active stream at capacity")
        finally:
            writer.close()
            await writer.wait_closed()


async def mux_network_change(root, binary, protocol, origin):
    from core_control_e2e import http_req
    port, control, proxy = listener_ports(2, tcp_udp=True)
    server, client = pair(root, binary, None, port, proxy, protocol, False, single_stream=True)
    secret = root / "mux-token"
    secret.write_text(str(uuid.uuid4()))
    secret.chmod(0o600)
    with (root / "client.kdl").open("a") as cfg:
        cfg.write(f'control http-listen="127.0.0.1:{control}" bearer-token-file="{secret}"\n')
    async with server, client, asyncio.timeout(15):
        await asyncio.gather(wait_tcp(port), wait_tcp(proxy), wait_tcp(control))
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy)
        try:
            await socks5_connect(reader, writer, origin)
            writer.write(b"before")
            assert await reader.readexactly(6) == b"before"
            await expect_full_pool(proxy, origin)
            auth = {"Authorization": "Bearer " + secret.read_text(), "Content-Type": "application/json"}
            code, _, body = await asyncio.to_thread(http_req, control, "POST", "/v1/network-change", auth, b"{}")
            assert code == 200, body
            # The first carrier is still full. A new connection now needs a
            # replacement, while the original stream must continue to work.
            await exchange(proxy, origin, 9)
            writer.write(b"after")
            await writer.drain()
            assert await reader.readexactly(5) == b"after"
        finally:
            writer.close()
            await writer.wait_closed()


async def mux_traffic_labels(root, binary, protocol, origin):
    from core_control_e2e import http_req

    port, control, proxy = listener_ports(2, tcp_udp=True)
    server, client = pair(root, binary, None, port, proxy, protocol, False)
    for name in ("server.kdl", "client.kdl"):
        path = root / name
        config = path.read_text().replace('type="vless"', 'type="trojan"')
        path.write_text(config.replace("uuid-file", "password-file"))
    secret = root / "traffic-token"
    secret.write_text(str(uuid.uuid4()))
    secret.chmod(0o600)
    with (root / "server.kdl").open("a") as cfg:
        cfg.write(f'control http-listen="127.0.0.1:{control}" bearer-token-file="{secret}"\n')
    auth = {"Authorization": "Bearer " + secret.read_text()}
    observed = []

    # Snapshot before replying. Both children are active on the same carrier.
    def echo_and_observe(data, _):
        code, _, body = http_req(control, "GET", "/v1/connections", auth)
        assert code == 200
        observed.extend(item["protocol"] for item in json.loads(body)["connections"])
        return data

    async with server, client, asyncio.timeout(15):
        await asyncio.gather(wait_tcp(port), wait_tcp(proxy), wait_tcp(control))
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy)
        try:
            await socks5_connect(reader, writer, origin)
            writer.write(b"open")
            assert await reader.readexactly(4) == b"open"
            with udp_responders(echo=echo_and_observe) as udp:
                response = await asyncio.to_thread(socks5_udp_echo, proxy, udp["echo"], b"mux", bind_client=True)
                assert response == b"mux"
            assert {"trojan", "trojan-udp"} <= set(observed), (protocol, observed)
            assert not {"vless", "xudp"}.intersection(observed), (protocol, observed)
        finally:
            writer.close()
            await writer.wait_closed()


async def run(root, binary, interop):
    generate_self_signed(root)
    user = root / "uuid"
    user.write_text(str(uuid.uuid4()))
    user.chmod(0o600)
    cases = [("smux-v2", None), ("h2mux", None)]
    if interop:
        cases.extend((name, peer) for name in ("smux", "h2mux") for peer in ("client", "server"))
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
                    if protocol == "h2mux" and not padding and not sing:
                        await h2mux_error_reply(root, port)
            if not sing:
                await mux_capacity_and_udp(root, binary, protocol, origin)
                await mux_network_change(root, binary, protocol, origin)
                await mux_traffic_labels(root, binary, protocol, origin)
    await h2mux_goaway(root, binary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", metavar="nxd", type=Path)
    parser.add_argument("--interop", action="store_true", help="also test both directions with sing-box")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(run(Path(folder), args.nexus.resolve(strict=True), args.interop))
