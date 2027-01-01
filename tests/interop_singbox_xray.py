#!/usr/bin/env python3
"""Cross-implementation live interop verification: Nexus <-> sing-box.

Tests TCP and UDP loopback proxy traffic across independent implementations:
  1. Nexus client (SOCKS5 -> Trojan+TLS) -> sing-box server (Trojan+TLS -> direct)
  2. Nexus client (SOCKS5 -> VLESS+TLS)  -> sing-box server (VLESS+TLS -> direct)
  3. Nexus client (SOCKS5 -> SS2022)     -> sing-box server (SS2022 -> direct)
  4. sing-box client (SOCKS5 -> VLESS+TLS) -> Nexus server (VLESS+TLS -> direct)
  5. Snell v4/v5 and v6 in both directions, including converted JSON and UDP.
  Xray-core runs independently in interop_xray.py.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from e2e_harness import listener_ports, nexus_process, tools_binary
from framed_udp import check_udp


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port 127.0.0.1:{port} did not become ready within {timeout}s")


def start_echo_server() -> tuple[int, threading.Event, threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.2)
    port = int(srv.getsockname()[1])
    stop = threading.Event()

    def handle(conn: socket.socket) -> None:
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)

    def serve() -> None:
        with srv:
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                threading.Thread(target=handle, args=(c,), daemon=True).start()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return port, stop, t


def socks5_roundtrip(socks_port: int, dst_port: int, payload: bytes) -> None:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=6.0) as s:
        s.settimeout(6.0)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 greeting failed")
        req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dst_port)
        s.sendall(req)
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT failed: {rep!r}")
        s.sendall(payload)
        got = bytearray()
        while len(got) < len(payload):
            chunk = s.recv(len(payload) - len(got))
            if not chunk:
                raise RuntimeError(f"short echo: {len(got)}/{len(payload)}")
            got.extend(chunk)
        if bytes(got) != payload:
            raise RuntimeError("echo payload mismatch")


def gen_self_signed_cert(tmp: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    cert = tmp / "server.crt"
    key = tmp / "server.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key), "-out", str(cert), "-days", "2", "-nodes",
            "-subj", "/CN=interop.example.test",
            "-addext", "subjectAltName=DNS:interop.example.test,IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def find_nexus_bin() -> pathlib.Path:
    if env := os.environ.get("NEXUS_BIN"):
        return pathlib.Path(env)
    root = pathlib.Path(__file__).resolve().parent.parent
    cands = sorted(root.glob("target/*/*/bin/nxd"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not cands:
        raise RuntimeError("Build nxd with `mcpp build --features profile-linux nxd`")
    return cands[0]


def stop_proc(p: subprocess.Popen[str]) -> None:
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=2)


def run_pair(
    name: str,
    server_cmd: list[str],
    server_port: int,
    client_cmd: list[str],
    client_socks_port: int,
    echo_port: int,
    *,
    udp: bool = False,
) -> None:
    srv = subprocess.Popen(server_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    cli = None
    try:
        wait_port(server_port)
        cli = subprocess.Popen(client_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        wait_port(client_socks_port)
        payload = (f"interop-{name}-" * 512).encode("ascii")
        socks5_roundtrip(client_socks_port, echo_port, payload)
        if udp:
            asyncio.run(check_udp(client_socks_port))
            socks5_roundtrip(client_socks_port, echo_port, b"after UDP")
        print(f"PASS: {name} ({len(payload)} bytes)")
    except Exception as exc:
        srv_err = srv.stderr.read() if srv.stderr and srv.poll() is not None else ""
        cli_err = cli.stderr.read() if cli and cli.stderr and cli.poll() is not None else ""
        raise RuntimeError(f"{name} failed: {exc}\n--- server ---\n{srv_err}\n--- client ---\n{cli_err}") from exc
    finally:
        if cli is not None:
            stop_proc(cli)
        stop_proc(srv)


def snell_pairs(tmp: pathlib.Path, core: pathlib.Path, singbox: str, echo: int) -> None:
    # Feed exactly the same outbound to both clients. Conversion must retain
    # the user key and selected mode as well as the transport settings.
    psk, user = "0123456789abcdef0123456789abcdef", "interop-user-key"
    for name, value in (("psk", psk), ("user", user)):
        (tmp / name).write_text(value)
        (tmp / name).chmod(0o600)
    server, client = tmp / "snell-server.json", tmp / "snell-client.json"
    incoming, outgoing = tmp / "snell-in.kdl", tmp / "snell-out.kdl"
    for version, modes in ((4, ("none", "http", "tls")), (6, ("default", "unshaped", "unsafe-raw"))):
        key = "obfs_mode" if version == 4 else "mode"
        inbound_version = 5 if version == 4 else 6
        for mode in modes:
            port, proxy = listener_ports(1, tcp_udp=True)
            common = {"type": "snell", "tag": "sn", "psk": psk, key: mode}
            inbound = dict(common, version=inbound_version, listen="127.0.0.1", listen_port=port,
                           users=[{"name": "local", "userkey": user}])
            outbound = dict(common, version=version, server="127.0.0.1", server_port=port,
                            userkey=user, reuse=True, network=["tcp", "udp"])
            if mode in ("http", "tls"):
                outbound["obfs_host"] = "cdn.example.test"
            server.write_text(json.dumps({"log": {"level": "error"}, "inbounds": [inbound],
                                          "outbounds": [{"type": "direct"}]}))
            socks = {"type": "socks", "listen": "127.0.0.1", "listen_port": proxy}
            client.write_text(json.dumps({"log": {"level": "error"}, "inbounds": [socks], "outbounds": [outbound]}))
            obfs_host = 'obfs-host "cdn.example.test"' if mode in ("http", "tls") else ""
            outgoing.write_text(f'''
workers 1
inbounds {{ socks5 "proxy" {{ listen host="127.0.0.1" port={proxy}; authentication "none"; }} }}
outbounds {{
    direct
    snell "sn" {{
        server host="127.0.0.1" port={port}
        version {version}
        psk-file "{tmp / 'psk'}"
        user-file "{tmp / 'user'}"
        {key.replace('_', '-')} "{mode}"
        {obfs_host}
        reuse #true
    }}
}}
routing {{ final "sn"; }}
''')
            incoming.write_text(f'''
workers 1
inbounds {{
    snell "sn" {{
        listen host="127.0.0.1" port={port}
        version {inbound_version}
        psk-file "{tmp / 'psk'}"
        {key.replace('_', '-')} "{mode}"
        users {{ user "local" user-file="{tmp / 'user'}"; }}
    }}
}}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
''')
            label = f"Snell {version}->{inbound_version} {mode} TCP+UDP"
            run_pair(f"Nexus->sing-box {label}", [singbox, "run", "-c", str(server)], port,
                     [str(core), "run", "-c", str(outgoing)], proxy, echo, udp=True)
            run_pair(f"sing-box->Nexus {label}", [str(core), "run", "-c", str(incoming)], port,
                     [singbox, "run", "-c", str(client)], proxy, echo, udp=True)


def main() -> int:
    nexus_bin = find_nexus_bin()
    singbox_bin = shutil.which("sing-box")
    if not singbox_bin:
        print("SKIP: sing-box not found in PATH")
        return 0

    echo_port, stop_echo, _ = start_echo_server()
    try:
        with tempfile.TemporaryDirectory(prefix="nexus-interop-") as td:
            tmp = pathlib.Path(td)
            snell_pairs(tmp, nexus_bin, singbox_bin, echo_port)
            cert, key = gen_self_signed_cert(tmp)
            uuid_str = "11111111-2222-3333-4444-555555555555"
            trojan_pass = "interop-trojan-secret-password"
            ss_key = base64.b64encode(os.urandom(16)).decode("ascii")
            for fname, content in (("uuid.txt", uuid_str), ("pass.txt", trojan_pass), ("ss.key", ss_key)):
                fp = tmp / fname
                fp.write_text(content)
                os.chmod(fp, 0o600)
            os.chmod(key, 0o600)

            # 1. Nexus client -> sing-box server (Trojan + TLS)
            sb_port, nx_port = free_port(), free_port()
            sb_cfg = tmp / "sb_trojan.json"
            sb_cfg.write_text(json.dumps({
                "log": {"level": "error"},
                "inbounds": [{
                    "type": "trojan", "tag": "tj-in", "listen": "127.0.0.1", "listen_port": sb_port,
                    "users": [{"name": "u1", "password": trojan_pass}],
                    "tls": {"enabled": True, "server_name": "interop.example.test",
                            "certificate_path": str(cert), "key_path": str(key)},
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}],
            }))
            nx_cfg = tmp / "nx_trojan.kdl"
            nx_cfg.write_text(f'''
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={nx_port}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "tj" type="trojan" {{
        server host="127.0.0.1" port={sb_port}
        authentication {{ password-file "{tmp / "pass.txt"}" }}
        tls {{ server-name "interop.example.test"; ca-file "{cert}"; verify #true; }}
    }}
}}
routing {{ final "tj" }}
''')
            run_pair("Nexus->sing-box Trojan+TLS", [singbox_bin, "run", "-c", str(sb_cfg)], sb_port,
                     [str(nexus_bin), "run", "-c", str(nx_cfg)], nx_port, echo_port)

            # 2. Nexus client -> sing-box server (VLESS + TLS)
            sb_port, nx_port = free_port(), free_port()
            sb_cfg = tmp / "sb_vless.json"
            sb_cfg.write_text(json.dumps({
                "log": {"level": "error"},
                "inbounds": [{
                    "type": "vless", "tag": "vl-in", "listen": "127.0.0.1", "listen_port": sb_port,
                    "users": [{"name": "u1", "uuid": uuid_str}],
                    "tls": {"enabled": True, "server_name": "interop.example.test",
                            "certificate_path": str(cert), "key_path": str(key)},
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}],
            }))
            nx_cfg = tmp / "nx_vless.kdl"
            nx_cfg.write_text(f'''
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={nx_port}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "vl" type="vless" {{
        server host="127.0.0.1" port={sb_port}
        authentication {{ uuid-file "{tmp / "uuid.txt"}" }}
        tls {{ server-name "interop.example.test"; ca-file "{cert}"; verify #true; }}
    }}
}}
routing {{ final "vl" }}
''')
            run_pair("Nexus->sing-box VLESS+TLS", [singbox_bin, "run", "-c", str(sb_cfg)], sb_port,
                     [str(nexus_bin), "run", "-c", str(nx_cfg)], nx_port, echo_port)

            # 3. Nexus client -> sing-box server (Shadowsocks-2022 AES-128-GCM)
            sb_port, nx_port = free_port(), free_port()
            sb_cfg = tmp / "sb_ss2022.json"
            sb_cfg.write_text(json.dumps({
                "log": {"level": "error"},
                "inbounds": [{
                    "type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1", "listen_port": sb_port,
                    "method": "2022-blake3-aes-128-gcm", "password": ss_key,
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}],
            }))
            nx_cfg = tmp / "nx_ss2022.kdl"
            nx_cfg.write_text(f'''
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={nx_port}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "ss" type="shadowsocks" {{
        server host="127.0.0.1" port={sb_port}
        method "2022-blake3-aes-128-gcm"
        key-file "{tmp / "ss.key"}"
    }}
}}
routing {{ final "ss" }}
''')
            run_pair("Nexus->sing-box SS2022", [singbox_bin, "run", "-c", str(sb_cfg)], sb_port,
                     [str(nexus_bin), "run", "-c", str(nx_cfg)], nx_port, echo_port)

            # 4. sing-box client -> Nexus server (VLESS + TLS)
            nx_srv_port, sb_cli_port = free_port(), free_port()
            nx_srv_cfg = tmp / "nx_srv_vless.kdl"
            nx_srv_cfg.write_text(f'''
inbounds {{
    inbound "vl" type="vless" {{
        listen host="127.0.0.1" port={nx_srv_port}
        authentication {{ user "u1" uuid-file="{tmp / "uuid.txt"}" }}
        tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
    }}
}}
outbounds {{ outbound "direct" type="direct" }}
routing {{ final "direct" }}
''')
            sb_cli_cfg = tmp / "sb_cli_vless.json"
            sb_cli_cfg.write_text(json.dumps({
                "log": {"level": "error"},
                "inbounds": [{"type": "socks", "tag": "s5", "listen": "127.0.0.1", "listen_port": sb_cli_port}],
                "outbounds": [{
                    "type": "vless", "tag": "vl", "server": "127.0.0.1", "server_port": nx_srv_port,
                    "uuid": uuid_str,
                    "tls": {"enabled": True, "server_name": "interop.example.test", "certificate_path": str(cert)},
                }],
            }))
            run_pair("sing-box->Nexus VLESS+TLS", [str(nexus_bin), "run", "-c", str(nx_srv_cfg)], nx_srv_port,
                     [singbox_bin, "run", "-c", str(sb_cli_cfg)], sb_cli_port, echo_port)

            # 5. Nexus client -> sing-box server (VLESS + Vision + TLS, >8 KiB record boundary)
            sb_port, nx_port = free_port(), free_port()
            sb_cfg = tmp / "sb_vision.json"
            sb_cfg.write_text(json.dumps({
                "log": {"level": "error"},
                "inbounds": [{
                    "type": "vless", "tag": "vl-vis", "listen": "127.0.0.1", "listen_port": sb_port,
                    "users": [{"name": "u1", "uuid": uuid_str, "flow": "xtls-rprx-vision"}],
                    "tls": {"enabled": True, "server_name": "interop.example.test",
                            "certificate_path": str(cert), "key_path": str(key)},
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}],
            }))
            nx_cfg = tmp / "nx_vision.kdl"
            nx_cfg.write_text(f'''
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={nx_port}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "vl" type="vless" {{
        server host="127.0.0.1" port={sb_port}
        authentication {{ uuid-file "{tmp / "uuid.txt"}" }}
        flow "xtls-rprx-vision"
        tls {{ server-name "interop.example.test"; ca-file "{cert}"; verify #true; }}
    }}
}}
routing {{ final "vl" }}
''')
            run_pair("Nexus->sing-box VLESS+Vision+TLS", [singbox_bin, "run", "-c", str(sb_cfg)], sb_port,
                     [str(nexus_bin), "run", "-c", str(nx_cfg)], nx_port, echo_port)

            # 6. Nexus <-> Nexus VLESS Encryption (PQ zero-TLS) + plaintext HTTPUpgrade
            gen = subprocess.check_output([tools_binary(nexus_bin), "generate", "vless-enc"], text=True)
            dec_val = enc_val = ""
            for line in gen.splitlines():
                s = line.strip()
                if s.startswith('"decryption":'):
                    dec_val = s.split(":", 1)[1].strip().strip('"')
                elif s.startswith('"encryption":'):
                    enc_val = s.split(":", 1)[1].strip().strip('"')
            if not dec_val or not enc_val:
                raise RuntimeError(f"failed parsing generate vless-enc: {gen!r}")
            nx_srv_port, nx_cli_port = free_port(), free_port()
            (tmp / "nx_srv_enc_hu.kdl").write_text(f'''
inbounds {{
    inbound "vl" type="vless" {{
        listen host="127.0.0.1" port={nx_srv_port}
        authentication {{ user "u1" uuid-file="{tmp / "uuid.txt"}" }}
        decryption "{dec_val}"
        transport "httpupgrade" {{ path "/pq-hu"; host "interop.example.test"; }}
    }}
}}
outbounds {{ outbound "direct" type="direct" }}
routing {{ final "direct" }}
''')
            (tmp / "nx_cli_enc_hu.kdl").write_text(f'''
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={nx_cli_port}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "vl" type="vless" {{
        server host="127.0.0.1" port={nx_srv_port}
        authentication {{ uuid-file "{tmp / "uuid.txt"}" }}
        encryption "{enc_val}"
        transport "httpupgrade" {{ path "/pq-hu"; host "interop.example.test"; }}
    }}
}}
routing {{ final "vl" }}
''')
            run_pair("Nexus<->Nexus VLESS-Enc+HTTPUpgrade (zero-TLS)",
                     [str(nexus_bin), "run", "-c", str(tmp / "nx_srv_enc_hu.kdl")], nx_srv_port,
                     [str(nexus_bin), "run", "-c", str(tmp / "nx_cli_enc_hu.kdl")], nx_cli_port, echo_port)

            # 7. Nexus FakeIP DNS Type 65 (HTTPS) NODATA suppression vs Type 1 (A) FakeIP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as us:
                us.bind(("127.0.0.1", 0))
                dns_port = int(us.getsockname()[1])
            s5_port = free_port()
            (tmp / "nx_fakeip_dns.kdl").write_text(f'''
state {{ directory "{tmp / "state"}" }}
dns {{
    listen host="127.0.0.1" port={dns_port}
    servers {{
        server "fip" type="udp" host="127.0.0.1" port=5354
    }}
    final "fip"
    fake-ip server="fip" ipv4-pool="198.18.0.0/16"
}}
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={s5_port}; authentication "none"; }} }}
outbounds {{ outbound "direct" type="direct" }}
routing {{ final "direct" }}
''')
            with nexus_process(nexus_bin, tmp / "nx_fakeip_dns.kdl"):
                def dns_q(qid: int, qtype: int) -> bytes:
                    hdr = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
                    qname = b"\x07example\x03com\x00" + struct.pack("!HH", qtype, 1)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
                        c.settimeout(3.0)
                        c.sendto(hdr + qname, ("127.0.0.1", dns_port))
                        return c.recv(4096)
                r_a = dns_q(0x1234, 1)
                r_https = dns_q(0x1235, 65)
                if (struct.unpack("!H", r_a[2:4])[0] & 0x0f) != 0 or struct.unpack("!H", r_a[6:8])[0] != 1:
                    raise RuntimeError(f"FakeIP A query failed: {r_a.hex()}")
                if (struct.unpack("!H", r_https[2:4])[0] & 0x0f) != 0 or struct.unpack("!H", r_https[6:8])[0] != 0:
                    raise RuntimeError(f"FakeIP HTTPS(65) did not return NOERROR NODATA: {r_https.hex()}")
                print("PASS: Nexus FakeIP DNS A->FakeIP + HTTPS(65)->NOERROR NODATA")

    finally:
        stop_echo.set()

    return 0


if __name__ == "__main__":
    sys.exit(main())
