"""Loopback host authentication and structured plugin options."""
import asyncio
import fcntl
from pathlib import Path
import socket
import subprocess

from quic_loopback import echo, free_port

HOST = "127.0.0.1"


async def verify_auth(binary, root, library, server_config, running, reject):
    key = root / "host.password"
    key.write_bytes(b"pass\n")
    key.chmod(0o600)
    cfg = root / "auth.kdl"
    port = free_port(socket.SOCK_STREAM)
    base = server_config(port, library).replace('example "entry"', 'example.auth "entry"')
    await reject(binary, cfg, base, "plugin rejected configuration", "check")
    cfg.write_text(base.replace('options "server"', f'host-password-file "{key}"; options "server"'))
    async with (asyncio.timeout(12), running(binary, cfg, port),
                await asyncio.start_server(echo, HOST, 0) as listener):
        dest = listener.sockets[0].getsockname()[1]
        for token in (b"fail", b"pass", b"nope", b"pass"):
            reader, writer = await asyncio.open_connection(HOST, port)
            try:
                writer.write(token)
                if token != b"pass":
                    assert await reader.read(1) == b""
                    continue
                writer.write(bytes([1, 127, 0, 0, 1]) + dest.to_bytes(2, "big"))
                assert await reader.readexactly(1) == b"~"
                writer.write(b"authenticated")
                await writer.drain()
                assert await reader.readexactly(13) == b"authenticated"
            finally:
                writer.close()
                await writer.wait_closed()


async def verify_options(binary, root, build_fixture, running, reject):
    library = build_fixture(root / "options.so", source="protocol_options.cppm")
    port = free_port(socket.SOCK_STREAM)
    cfg = root / "options.kdl"
    password, data, crlf = (root / p for p in ("plain.bin", "binary.bin", "crlf.bin"))
    for path, value in ((password, b"fixture-local-value\n"), (data, b"X\0Y\n"),
                        (crlf, b"fixture-local-value\r\n")):
        path.write_bytes(value)
        path.chmod(0o600)
    sidecar = Path(f"{password}.serial.counter")
    text = f'''
workers 1
log {{ privacy "verbose"; }}
libraries {{ library "views" path="{library}"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct; }}
routing {{ final "direct"; }}
services {{
    views "empty" {{ }}
    views "scalar" {{ options "raw"; }}
    views "ordered" {{
        options {{
            (item)entry (label)"first" -42 18446744073709551615 1.25 #null 18446744073709551616 enabled=#true password-file="{password}" {{
                data-file "{data}"
                data-file "{crlf}"
            }}
            entry "last"
        }}
    }}
}}
'''
    cfg.write_text(text)
    subprocess.run([binary, "check", "--config", cfg], check=True, timeout=5)
    assert not sidecar.exists(), "prepare must not advance the counter"
    link = root / "link.bin"
    link.symlink_to(data)
    for before, after, reason in (
        ('entry "last"', 'entry "contains-sensitive-data"', "entry"),
        ('entry "last"', 'entry "conflict"', "shared credential policy mismatch"),
        ('enabled=#true', 'enabled=#false', "entry"),
        ('options "raw"', 'options "contains-sensitive-data"', "mode"),
        (str(data), str(root / "missing.bin"), "data-file"),
        (str(data), str(link), "data-file"),
    ):
        await reject(binary, cfg, text.replace(before, after), reason, "check",
                     hidden=(b"contains-sensitive-data", b"fixture-local-value"))
    assert not sidecar.exists()
    cfg.write_text(text)
    async with running(binary, cfg, port):
        assert sidecar.read_bytes() == b"7\n"
    with Path(f"{sidecar}.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cfg.write_text(text.replace('entry "last"', 'entry "busy"'))
        async with running(binary, cfg, port):
            assert sidecar.read_bytes() == b"7\n"
    # A fresh configuration must observe persisted progress above its floor.
    cfg.write_text(text)
    async with running(binary, cfg, port):
        assert sidecar.read_bytes() == b"9\n"
    exhausted = b"18446744073709551615\n"
    sidecar.write_bytes(exhausted)
    cfg.write_text(text.replace('entry "last"', 'entry "exhausted"'))
    async with running(binary, cfg, port):
        assert sidecar.read_bytes() == exhausted
    sidecar.write_bytes(b"broken\n")
    await reject(binary, cfg, text, "counter", "check")
    assert sidecar.read_bytes() == b"broken\n"
