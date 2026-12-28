"""Verify gRPC and XHTTP pooling across concurrent VLESS loopback streams."""
import argparse
import asyncio
from contextlib import ExitStack
from pathlib import Path
import tempfile
import uuid

from e2e_harness import core_binary, listener_ports, make_cert, nexus_process, tcp_echo
from quic_loopback import socks5_connect


async def forward(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


async def exchange(stream, message):
    reader, writer = stream
    writer.write(message)
    await writer.drain()
    assert await reader.readexactly(len(message)) == message


async def exercise(server_port, proxy, origin, transport):
    # Count TCP connections at the transport boundary independently of the
    # number of business streams and of the kernel's connection teardown timing.
    opened = 0

    async def relay(reader, writer):
        nonlocal opened
        opened += 1
        with ExitStack() as sockets:
            sockets.callback(writer.close)
            streams.callback(writer.close)
            upstream, remote = await asyncio.open_connection("127.0.0.1", server_port)
            sockets.callback(remote.close)
            streams.callback(remote.close)
            try:
                async with asyncio.TaskGroup() as group:
                    group.create_task(forward(reader, remote))
                    group.create_task(forward(upstream, writer))
            except* ConnectionError:
                pass  # Retiring a carrier can reset either half of the relay.

    async def connect(index, barrier=None):
        stream = await asyncio.open_connection("127.0.0.1", proxy)
        streams.callback(stream[1].close)
        if barrier:
            await barrier.wait()
        await socks5_connect(*stream, origin)
        await exchange(stream, bytes([index]) * 2048)
        return stream

    async with asyncio.timeout(15), asyncio.TaskGroup() as relays:
        listener = await asyncio.start_server(lambda r, w: relays.create_task(relay(r, w)), "127.0.0.1", transport)
        with ExitStack() as streams:
            streams.callback(listener.close)
            barrier = asyncio.Barrier(2)
            first, second = await asyncio.gather(connect(1, barrier), connect(2, barrier))
            assert opened == 1, opened
            third = await connect(3)
            fourth = await connect(4)
            await exchange(first, b"first still active")
            initial = opened
            # XHTTP has exhausted both carriers. A queued request can reuse the
            # first slot only once both original leases have been returned.
            async with asyncio.TaskGroup() as group:
                waiting = group.create_task(connect(5))
                first[1].close()
                await exchange(second, b"second still active")
                second[1].close()
            await asyncio.gather(exchange(third, b"third"), exchange(fourth, b"fourth"),
                                 exchange(waiting.result(), b"replacement"))
            return initial, opened


def check(binary, root, origin, name, common, limits, counts):
    port, transport, proxy = listener_ports(2, tcp_udp=True)
    server, client = root / "server.kdl", root / "client.kdl"
    server.write_text(f'''schema-version 1; role "server"; workers 1
inbounds {{ inbound "v" type="vless" {{
    listen host="127.0.0.1" port={port}
    authentication {{ user "test" uuid-file="{root / 'uuid'}"; }}
    tls {{ certificate-file "{root / 'cert.pem'}"; private-key-file "{root / 'key.pem'}"; }}
    transport "{name}" {{ {common} }}
}} }}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
''')
    client.write_text(f'''schema-version 1; role "client"; workers 1
inbounds {{ inbound "s" type="socks5" {{ listen host="127.0.0.1" port={proxy}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "v" type="vless" {{
        server host="127.0.0.1" port={transport}
        authentication {{ uuid-file "{root / 'uuid'}"; }}
        tls {{ server-name "localhost"; ca-file "{root / 'cert.pem'}"; verify #true; }}
        transport "{name}" {{ {common} {limits} }}
    }}
}}
routing {{ final "v"; }}
''')

    with nexus_process(binary, server), nexus_process(binary, client):
        actual = asyncio.run(exercise(port, proxy, origin, transport))
        assert actual == counts, (name, actual)
    print(name, "pooling and replacement passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nexus", nargs="?")
    binary = core_binary(parser.parse_args().nexus)
    with tempfile.TemporaryDirectory() as directory, tcp_echo() as origin:
        root = Path(directory)
        make_cert(root)
        user = root / "uuid"
        user.write_text(str(uuid.uuid4()))
        user.chmod(0o600)
        check(binary, root, origin, "grpc", 'service-name "pool"; authority "localhost";',
              "max-sessions 1; max-concurrent-streams 8;", (1, 1))
        check(binary, root, origin, "xhttp", 'path "/pool"; host "localhost"; mode "stream-one";',
              "xmux { max-connections 2; max-concurrency 2; h-max-request-times 2; };", (2, 3))
