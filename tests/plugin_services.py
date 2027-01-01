"""Service startup rollback and locally terminated inbound sessions."""
import asyncio
import json
import os
import socket

from quic_loopback import free_port


async def verify_services(binary, root, build, reject, running):
    lib = root / "service.so"
    build(lib, source="protocol_service.cppm")
    port = free_port(socket.SOCK_STREAM)
    cfg = root / "service.kdl"
    base = f'''
workers 1
log {{ privacy "verbose"; }}
shutdown-grace-ms 200
libraries {{ library "local" path={json.dumps(str(lib))}; }}
inbounds {{
    local "entry" {{
        listen host="127.0.0.1" port={port}
    }}
}}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
services {{
    local "first" {{ }}
'''
    failure = base + '    local "bad" { options "fail"; }\n}\n'
    cfg.write_text(failure)
    await check(binary, cfg)
    await reject(binary, cfg, failure, "plugin service failed to start: bad")
    await ping(binary, cfg, base + "}\n", port, running)

    # Three declared paths share one resident image. Two roles and two
    # selectors must not initialize the image or a selector a second time.
    directory = root / "directory.so"
    build(directory, "-DNAMED_SERVICES", source="protocol_service.cppm")
    symlink, hardlink = root / "symlink.so", root / "hardlink.so"
    symlink.symlink_to(directory)
    hardlink.hardlink_to(directory)
    other = free_port(socket.SOCK_STREAM)
    while other == port:
        other = free_port(socket.SOCK_STREAM)
    named = f'''
workers 1
log {{ privacy "verbose"; }}
libraries {{
    library "first" path="{directory}"
    library "second" path="{symlink}"
    library "third" path="{hardlink}"
}}
inbounds {{
    first.test-service "one" {{ listen host="127.0.0.1" port={port}; }}
    second.test-service "two" {{ listen host="127.0.0.1" port={other}; }}
}}
outbounds {{ direct; }}
routing {{ final "direct"; }}
services {{ third.manager "controller" {{ }}; }}
'''
    for selector, error in (
            ("first.wrong", "invalid selected protocol descriptor"),
            ("first.mismatch", "unexpected selected protocol name"),
            ("first.missing", "unknown plugin protocol"),
            ("first.manager", "unsupported plugin role"),
            ("first", "unsupported plugin role"),
            ("first.multi.name", "invalid plugin protocol")):
        await reject(binary, cfg, named.replace("first.test-service", selector), error, "check")
    await ping(binary, cfg, named, port, running, other)


async def check(binary, cfg):
    proc = await asyncio.create_subprocess_exec(
        binary, "check", "--config", cfg, env={**os.environ, "NX_FIXTURE_CHECK": "1"})
    try:
        assert await asyncio.wait_for(proc.wait(), 5) == 0
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


async def ping(binary, cfg, text, port, running, *other_ports):
    cfg.write_text(text)
    await check(binary, cfg)
    async with running(binary, cfg, port), asyncio.timeout(5):
        for target in (port, *other_ports):
            reader, writer = await asyncio.open_connection("127.0.0.1", target)
            try:
                writer.write(b"pi")
                await writer.drain()
                writer.write(b"ng")
                await writer.drain()
                assert await reader.read() == b"pong"
            finally:
                writer.close()
                await writer.wait_closed()
