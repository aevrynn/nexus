"""Compare an installed setup-only role with its explicitly selected library."""
import asyncio
from pathlib import Path
import shutil
import socket
import subprocess

from framed_udp import check_udp
from linux_protocol_modules import mapped_modules
from quic_loopback import echo, free_port, socks5_connect


async def verify_setup(binary, root, running, reject, build_fixture):
    host = root / "standalone" / "nxd"
    host.parent.mkdir()
    shutil.copy2(binary, host)
    socks = binary.with_name("nxd-socks5.so")
    host.with_name(socks.name).symlink_to(socks)
    module = binary.with_name("nxd-trojan.so")
    library = host.with_name("example.so")
    shutil.copy2(module, library)
    cert, key = root / "server.crt", root / "server.key"
    password = root / "setup-password"
    password.write_bytes(b"test-setup-value\r\n")
    password.chmod(0o600)
    server, client = root / "provider.kdl", root / "consumer.kdl"
    client_port = free_port(socket.SOCK_STREAM)
    server_port = free_port(socket.SOCK_STREAM)
    while server_port == client_port:
        server_port = free_port(socket.SOCK_STREAM)
    base = 'workers 1\nlog { privacy "verbose"; }\nshutdown-grace-ms 300\n'
    tls = f'tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}'
    auth = f'host-password-file "{password}"'
    text = base + f'''
libraries {{ - "demo" path="{library}"; }}
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port={client_port}; authentication "none"; }}; }}
outbounds {{
    direct
    demo "up" {{
        server host="127.0.0.1" port={server_port}
        {auth}
        {tls}
        udp #true
    }}
}}
routing {{ final "up"; }}
'''
    for body, error in (
        (text.replace(tls, ""), "requires authenticated TLS"),
        (text.replace(auth, ""), "requires host-password-file"),
        (text.replace(auth, auth + '; options "unused"'), "invalid plugin option: options"),
        (text.replace(auth, f'host-password-file "{root}/not-present"'), "invalid plugin option: host-password-file"),
        (text.replace(tls, tls.replace("verify #true", 'verify #true; alpn "http/1.1"') +
                      '; transport "grpc" { service-name "rpc"; }'), "requires HTTP/2 ALPN"),
    ):
        await reject(host, client, body, error, "check")

    async def exchange(port, n):
        reader, writer = await asyncio.open_connection("127.0.0.1", client_port)
        payload = bytes([n]) * (65536 + n)
        try:
            await socks5_connect(reader, writer, port)
            writer.write(payload)
            await writer.drain()
            assert await reader.readexactly(len(payload)) == payload
            writer.write_eof()
            assert await reader.read() == b""
        finally:
            writer.close()
            await writer.wait_closed()

    for transport, module in (
        ("", None),
        ('transport "websocket" { path "/ws"; host "localhost"; }', "nxd-websocket.so"),
        ('transport "httpupgrade" { path "/up"; host "localhost"; }', "nxd-httpupgrade.so"),
        ('transport "grpc" { service-name "rpc"; authority "localhost"; }', "nxd-grpc.so"),
    ):
        server.write_text(base + f'''
libraries {{ - "incoming" path="{library}"; }}
inbounds {{ incoming "server" {{
    listen host="127.0.0.1" port={server_port}
    authentication {{ user "tester" password-file="{password}"; }}
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
    {transport}
}} }}
outbounds {{ direct; }}
routing {{ final "direct"; }}
''')
        client.write_text(text.replace("udp #true", "udp #true\n        " + transport))
        link = host.with_name(module) if module else None
        if link:
            link.symlink_to(binary.with_name(module).resolve())
        subprocess.run([host, "check", "--config", server], check=True, timeout=5)
        subprocess.run([host, "check", "--config", client], check=True, timeout=5)
        async with (asyncio.timeout(25), await asyncio.start_server(echo, "127.0.0.1", 0) as listener,
                    running(host, server, server_port) as sid, running(host, client, client_port) as pid):
            for process in (sid, pid):
                expected = {module} if module else set()
                if process == pid: expected.add(socks.name)
                assert mapped_modules(process) == expected
                assert str(library) in Path(f"/proc/{process}/maps").read_text()
            port = listener.sockets[0].getsockname()[1]
            await asyncio.gather(*(exchange(port, i) for i in range(1, 5)))
            await check_udp(client_port)
            await exchange(port, 6)
        if link:
            link.unlink()
    print("External admission and setup: TLS, WS, HTTPUpgrade, gRPC, TCP FIN, pooled streams and UDP passed")

    # The installed type must run through the exact same public contracts.
    # No request codec, conventional wire header or hard-coded UDP framing.
    alternate = host.with_name("nxd-trojan.so")
    native_server = server.read_text().replace(
        f'libraries {{ - "incoming" path="{library}"; }}', ""
    ).replace('incoming "server"', 'trojan "server"').replace(transport, "")
    native_client = text.replace("udp #true", "").replace(
        f'libraries {{ - "demo" path="{library}"; }}', ""
    ).replace('demo "up"', 'outbound "up" type="trojan"').replace(
        auth, f'authentication {{ password-file "{password}"; }}'
    )
    build_fixture(alternate, "-DSHORT_ADMISSION", source="plugin_setup.cppm")
    await reject(host, server, native_server, "invalid inbound plugin ABI", "check")
    build_fixture(alternate, "-DSHORT_SETUP", source="plugin_setup.cppm")
    await reject(host, client, native_client, "invalid outbound plugin ABI", "check")
    build_fixture(alternate, source="plugin_setup.cppm")
    await reject(host, client, native_client.replace(str(password), str(root / "not-present")),
                 "plugin rejected configuration", "check")
    client.write_text(native_client)
    server.write_text(native_server)
    async with (asyncio.timeout(25), await asyncio.start_server(echo, "127.0.0.1", 0) as listener,
                running(host, server, server_port) as sid, running(host, client, client_port) as pid):
        for process in (sid, pid):
            expected = {alternate.name, socks.name} if process == pid else {alternate.name}
            assert mapped_modules(process) == expected
            assert str(library) not in Path(f"/proc/{process}/maps").read_text()
        await exchange(listener.sockets[0].getsockname()[1], 7)
        await check_udp(client_port)
    print("Installed request-stream replacement without a request codec passed")
