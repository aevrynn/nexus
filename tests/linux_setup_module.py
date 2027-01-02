"""Exercise the packaged stream setup module against a live SOCKS peer."""
import asyncio
import socket

from quic_loopback import free_port, socks5_connect

HOST = "127.0.0.1"


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


async def verify_setup_module(binary, root, reject, running, client_config):
    # Use exactly the same library through the third-party configuration path.
    # The local test peer coalesces its last reply with application data.
    library = binary.with_name("nxd-tor.so")
    cfg = root / "setup.kdl"
    for isolate in (True, False):
        names = set()

        async def peer(reader, writer):
            try:
                greeting = b"\x05\x02\x00\x02" if isolate else b"\x05\x01\x00"
                expect(await reader.readexactly(len(greeting)), greeting)
                writer.write(b"\x05\x02" if isolate else b"\x05\x00")
                if isolate:
                    expect(await reader.readexactly(1), b"\x01")
                    user = await reader.readexactly((await reader.readexactly(1))[0])
                    assert user.startswith(b"nexus-iso-") and user not in names
                    names.add(user)
                    await reader.readexactly((await reader.readexactly(1))[0])
                    writer.write(b"\x01\x00")
                wire = await reader.readexactly(10)
                assert wire[:4] == b"\x05\x01\x00\x01"
                writer.write(b"\x05\x00\x00\x01" + wire[4:] + b"first")
                writer.write(await reader.readexactly(4))
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        async with asyncio.timeout(12), await asyncio.start_server(peer, HOST, 0) as listener:
            port = free_port(socket.SOCK_STREAM)
            text = client_config(port, listener.sockets[0].getsockname()[1], library).replace('udp #true', 'udp #false')
            await reject(binary, cfg, text, "invalid plugin option: options", "check")
            mode = "#true" if isolate else "#false"
            cfg.write_text(text.replace('options "client"', f'options {{ isolate-streams {mode}; }}'))
            async with running(binary, cfg, port):
                for _ in range(2):
                    reader, writer = await asyncio.open_connection(HOST, port)
                    try:
                        await socks5_connect(reader, writer, 8080)
                        expect(await reader.readexactly(5), b"first")
                        writer.write(b"echo")
                        await writer.drain()
                        expect(await reader.readexactly(4), b"echo")
                    finally:
                        writer.close()
                        await writer.wait_closed()
        assert len(names) == (2 if isolate else 0)
