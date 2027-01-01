"""Async Linux loopback fixtures for migration tests and protocol benchmarks."""
from __future__ import annotations

import asyncio
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import uuid
from contextlib import asynccontextmanager


def free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def list_process_udp_ports(pid: int) -> set[int]:
    inodes: set[str] = set()
    fd_dir = pathlib.Path(f"/proc/{pid}/fd")
    if not fd_dir.is_dir():
        return set()
    for entry in fd_dir.iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[8:-1])
    ports: set[int] = set()
    for proc_file in ("/proc/net/udp", "/proc/net/udp6"):
        p = pathlib.Path(proc_file)
        if not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 10 and cols[9] in inodes:
                ports.add(int(cols[1].split(":")[1], 16))
    return ports


async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(4096):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def wait_tcp(port: int) -> None:
    while True:
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.02)
            continue
        writer.close()
        await writer.wait_closed()
        return


async def wait_udp(pid: int, previous: set[int], expected: int | None = None) -> set[int]:
    while True:
        try:
            ports = list_process_udp_ports(pid)
        except PermissionError:
            # During taskset's execve the procfs fd directory can briefly
            # deny access. Report a persistent permission problem immediately
            # after the next readiness tick.
            await asyncio.sleep(0.01)
            ports = list_process_udp_ports(pid)
        if ports - previous and (expected is None or expected in ports):
            return ports
        await asyncio.sleep(0.01)


def run_core(binary: pathlib.Path, config: pathlib.Path, *, cpu: int | None = None):
    command = [binary, "run", "--config", config]
    if cpu is not None:
        command = ["taskset", "-c", str(cpu), *command]
    return run_process(command, config.name)


@asynccontextmanager
async def run_process(command, label):
    with tempfile.TemporaryFile() as log:
        proc = await asyncio.create_subprocess_exec(
            *command, stdout=asyncio.subprocess.DEVNULL, stderr=log)
        try:
            yield proc.pid
        finally:
            if proc.returncode is None:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), 3)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                except ProcessLookupError:
                    await proc.wait()
            if proc.returncode:
                log.seek(0)
                print(label, proc.returncode, log.read().decode(errors="replace"), file=sys.stderr)


async def socks5_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, dst_port: int) -> None:
    writer.write(b"\x05\x01\x00")
    if await reader.readexactly(2) != b"\x05\x00":
        raise AssertionError("SOCKS5 greeting failed")
    writer.write(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dst_port))
    reply = await reader.readexactly(10)
    if reply[:4] != b"\x05\x00\x00\x01":
        raise AssertionError(f"SOCKS5 CONNECT failed: {reply!r}")


def generate_self_signed(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    cert = root / "server.crt"
    key = root / "server.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return cert, key


@asynccontextmanager
async def quic_pair(binary: pathlib.Path, root: pathlib.Path, cert: pathlib.Path, key: pathlib.Path, proto: str,
                    *, link=None, client_cpu=None, server_cpu=None, server_binary=None, server_host="127.0.0.1",
                    protect_path=None):
    if proto not in ("hysteria2", "tuic"):
        raise ValueError(proto)
    server_port = free_port(socket.SOCK_DGRAM)
    if link is not None:
        link.server = (server_host, server_port)
    destination_host = "127.0.0.1" if link is not None else server_host
    destination_port = link.port if link is not None else server_port
    socks_port = free_port(socket.SOCK_STREAM)
    ctrl_port = free_port(socket.SOCK_STREAM)
    while ctrl_port == socks_port:
        ctrl_port = free_port(socket.SOCK_STREAM)
    token = "mig-secret-token"
    pw_file = root / f"{proto}_pw.txt"
    pw_file.write_text("super-secret-password\n", encoding="utf-8")
    os.chmod(pw_file, 0o600)
    token_file = root / f"{proto}_ctrl_token.txt"
    token_file.write_text(token + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)
    uuid_file = root / f"{proto}_uuid.txt"
    uuid_file.write_text(str(uuid.uuid4()) + "\n", encoding="utf-8")
    os.chmod(uuid_file, 0o600)

    if proto == "hysteria2":
        srv_in = f'''    inbound "hy2-in" type="hysteria2" {{
        listen host="{server_host}" port={server_port}
        authentication {{ user "u1" password-file="{pw_file}"; }}
        tls {{
            certificate-file "{cert}"
            private-key-file "{key}"
        }}
    }}'''
        cli_out = f'''    outbound "proxy" type="hysteria2" {{
        server host="{destination_host}" port={destination_port}
        authentication {{ password-file "{pw_file}"; }}
        tls {{
            server-name "localhost"
            ca-file "{cert}"
            verify #true
        }}
    }}'''
    else:
        srv_in = f'''    inbound "tuic-in" type="tuic" {{
        listen host="{server_host}" port={server_port}
        congestion-control "bbr"
        authentication {{ user "u1" uuid-file="{uuid_file}" password-file="{pw_file}"; }}
        tls {{
            certificate-file "{cert}"
            private-key-file "{key}"
        }}
    }}'''
        cli_out = f'''    outbound "proxy" type="tuic" {{
        server host="{destination_host}" port={destination_port}
        congestion-control "bbr"
        authentication {{ uuid-file "{uuid_file}"; password-file "{pw_file}"; }}
        tls {{
            server-name "localhost"
            ca-file "{cert}"
            verify #true
        }}
    }}'''

    if protect_path:
        cli_out = cli_out.replace('        server host=', f'        protect-path "{protect_path}"\n        server host=')
    srv_cfg = root / f"{proto}_server.kdl"
    srv_cfg.write_text(
        f'inbounds {{\n{srv_in}\n}}\n'
        f'outbounds {{\n    outbound "direct" type="direct"\n}}\n'
        f'routing {{\n    final "direct"\n}}\n',
        encoding="utf-8",
    )
    cli_cfg = root / f"{proto}_client.kdl"
    cli_cfg.write_text(
        f''
        f'control http-listen="127.0.0.1:{ctrl_port}" bearer-token-file="{token_file}"\n'
        f'inbounds {{\n    inbound "socks" type="socks5" {{\n        listen host="127.0.0.1" port={socks_port}\n        authentication "none"\n    }}\n}}\n'
        f'outbounds {{\n{cli_out}\n    outbound "direct" type="direct"\n}}\n'
        f'routing {{\n    final "proxy"\n}}\n',
        encoding="utf-8",
    )

    async with (
        run_core(server_binary or binary, srv_cfg, cpu=server_cpu) as server,
        run_core(binary, cli_cfg, cpu=client_cpu) as client,
    ):
        await asyncio.wait_for(asyncio.gather(
            wait_tcp(socks_port), wait_tcp(ctrl_port), wait_udp(server, set(), server_port)), 8)
        yield client, server, socks_port, ctrl_port, token
