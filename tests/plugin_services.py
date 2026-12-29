"""Service startup rollback and locally terminated inbound sessions."""
import asyncio
import json
import os
from pathlib import Path
import socket
import subprocess

from quic_loopback import free_port


async def verify_services(binary, root, reject, running):
    repo = Path(__file__).resolve().parents[1]
    lib = root / "service.so"
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-fPIC", "-shared", "-I", repo / "include",
                    repo / "tests/fixtures/protocol_service.c", "-o", lib], check=True)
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
    subprocess.run([binary, "check", "--config", cfg], check=True, timeout=5)
    await reject(binary, cfg, failure, "plugin service failed to start: bad")
    cfg.write_text(base + "}\n")
    async with running(binary, cfg, port):
        async with asyncio.timeout(5):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer.write(b"ping")
                await writer.drain()
                assert await reader.read() == b"pong"
            finally:
                writer.close()
                await writer.wait_closed()
