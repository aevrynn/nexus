#!/usr/bin/env python3
"""Live end-to-end QUIC active connection migration verification (Hysteria 2 + TUIC v5).

Verifies that triggering `POST /v1/network-change` mid-stream on an active Hysteria 2 or
TUIC v5 client migrates the live QUIC connection onto a newly bound local UDP port via
ngtcp2_conn_initiate_immediate_migration (PATH_CHALLENGE/PATH_RESPONSE) WITHOUT dropping
the open TCP stream, across multiple consecutive handoffs.
"""
from __future__ import annotations

import http.client
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid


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


class EchoServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.sock.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            while not self._stop.is_set():
                try:
                    data = conn.recv(4096)
                except OSError:
                    break
                if not data:
                    break
                conn.sendall(data)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def wait_tcp(port: int, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"TCP port {port} did not open within {timeout}s")


def socks5_connect(proxy_port: int, dst_port: int) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0)
    s.settimeout(5.0)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise AssertionError("SOCKS5 greeting failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dst_port))
    rep = s.recv(10)
    if len(rep) < 4 or rep[1] != 0:
        raise AssertionError(f"SOCKS5 CONNECT failed: {rep!r}")
    return s


def trigger_network_change(ctrl_port: int, token: str) -> None:
    conn = http.client.HTTPConnection("127.0.0.1", ctrl_port, timeout=5.0)
    try:
        conn.request("POST", "/v1/network-change", body="{}", headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        })
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        if resp.status not in (200, 202):
            raise AssertionError(f"POST /v1/network-change failed: {resp.status} {body}")
    finally:
        conn.close()


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise AssertionError(f"stream closed early after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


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


def verify_protocol(binary: pathlib.Path, root: pathlib.Path, cert: pathlib.Path, key: pathlib.Path,
                    echo_port: int, proto: str) -> None:
    server_port = free_port(socket.SOCK_DGRAM)
    socks_port = free_port(socket.SOCK_STREAM)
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
        listen host="127.0.0.1" port={server_port}
        authentication {{ user "u1" password-file="{pw_file}"; }}
        tls {{
            certificate-file "{cert}"
            private-key-file "{key}"
        }}
    }}'''
        cli_out = f'''    outbound "proxy" type="hysteria2" {{
        server host="127.0.0.1" port={server_port}
        authentication {{ password-file "{pw_file}"; }}
        tls {{
            server-name "localhost"
            ca-file "{cert}"
            verify #true
        }}
    }}'''
    else:
        srv_in = f'''    inbound "tuic-in" type="tuic" {{
        listen host="127.0.0.1" port={server_port}
        congestion-control "bbr"
        authentication {{ user "u1" uuid-file="{uuid_file}" password-file="{pw_file}"; }}
        tls {{
            certificate-file "{cert}"
            private-key-file "{key}"
        }}
    }}'''
        cli_out = f'''    outbound "proxy" type="tuic" {{
        server host="127.0.0.1" port={server_port}
        congestion-control "bbr"
        authentication {{ uuid-file "{uuid_file}"; password-file "{pw_file}"; }}
        tls {{
            server-name "localhost"
            ca-file "{cert}"
            verify #true
        }}
    }}'''

    srv_cfg = root / f"{proto}_server.kdl"
    srv_cfg.write_text(
        f'schema-version 1\nrole "server"\ninbounds {{\n{srv_in}\n}}\n'
        f'outbounds {{\n    outbound "direct" type="direct"\n}}\n'
        f'routing {{\n    final "direct"\n}}\n',
        encoding="utf-8",
    )
    cli_cfg = root / f"{proto}_client.kdl"
    cli_cfg.write_text(
        f'schema-version 1\nrole "client"\n'
        f'control http-listen="127.0.0.1:{ctrl_port}" bearer-token-file="{token_file}"\n'
        f'inbounds {{\n    inbound "socks" type="socks5" {{\n        listen host="127.0.0.1" port={socks_port}\n        authentication "none"\n    }}\n}}\n'
        f'outbounds {{\n{cli_out}\n    outbound "direct" type="direct"\n}}\n'
        f'routing {{\n    final "proxy"\n}}\n',
        encoding="utf-8",
    )

    srv = subprocess.Popen([str(binary), "run", "--config", str(srv_cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    cli = subprocess.Popen([str(binary), "run", "--config", str(cli_cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        try:
            wait_tcp(socks_port)
            wait_tcp(ctrl_port)
        except AssertionError:
            srv_err = (srv.stderr.read().decode("utf-8", errors="replace") if srv.poll() is not None and srv.stderr else "")
            cli_err = (cli.stderr.read().decode("utf-8", errors="replace") if cli.poll() is not None and cli.stderr else "")
            raise AssertionError(f"{proto} startup failed\nsrv(rc={srv.poll()}): {srv_err}\ncli(rc={cli.poll()}): {cli_err}")
        time.sleep(0.15)

        with socks5_connect(socks_port, echo_port) as stream:
            p1 = f"{proto}:BEFORE_MIGRATION:".encode() + b"A" * 2048
            stream.sendall(p1)
            if recv_exact(stream, len(p1)) != p1:
                raise AssertionError(f"{proto}: pre-migration echo mismatch")

            ports_before = list_process_udp_ports(cli.pid)
            if not ports_before:
                raise AssertionError(f"{proto}: expected active client UDP port before migration")

            # Handoff #1 mid-stream
            trigger_network_change(ctrl_port, token)
            time.sleep(0.2)
            ports_after_1 = list_process_udp_ports(cli.pid)
            if not ports_after_1 or ports_after_1 == ports_before:
                raise AssertionError(
                    f"{proto}: expected client UDP port to change on migration #1 "
                    f"(before={ports_before}, after={ports_after_1})"
                )

            p2 = f"{proto}:AFTER_MIGRATION_1:".encode() + b"B" * 4096
            stream.sendall(p2)
            if recv_exact(stream, len(p2)) != p2:
                raise AssertionError(f"{proto}: post-migration #1 echo mismatch")

            # Handoff #2 mid-stream
            trigger_network_change(ctrl_port, token)
            time.sleep(0.2)
            ports_after_2 = list_process_udp_ports(cli.pid)
            if not ports_after_2 or ports_after_2 == ports_after_1:
                raise AssertionError(
                    f"{proto}: expected client UDP port to change on migration #2 "
                    f"(after1={ports_after_1}, after2={ports_after_2})"
                )

            p3 = f"{proto}:AFTER_MIGRATION_2:".encode() + b"C" * 4096
            stream.sendall(p3)
            if recv_exact(stream, len(p3)) != p3:
                raise AssertionError(f"{proto}: post-migration #2 echo mismatch")

        print(f"PASS: {proto} active QUIC path migration preserved live stream across 2 handoffs "
              f"(UDP ports: {sorted(ports_before)} -> {sorted(ports_after_1)} -> {sorted(ports_after_2)})")
    finally:
        for proc in (cli, srv):
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <path-to-nexus-binary>", file=sys.stderr)
        return 2
    binary = pathlib.Path(sys.argv[1]).resolve(strict=True)
    echo = EchoServer()
    try:
        with tempfile.TemporaryDirectory(prefix="nexus-quic-mig-") as td:
            root = pathlib.Path(td)
            cert, key = generate_self_signed(root)
            verify_protocol(binary, root, cert, key, echo.port, "hysteria2")
            verify_protocol(binary, root, cert, key, echo.port, "tuic")
    finally:
        echo.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
