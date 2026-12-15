#!/usr/bin/env python3
"""Cross-implementation live interop verification: Nexus <-> Xray-core (26.11+).

Tests real TCP loopback proxy traffic across independent implementations:
  1. Nexus client -> Xray server : VLESS + Vision + REALITY + ML-DSA-65
  2. Xray client  -> Nexus server: VLESS + Vision + REALITY + ML-DSA-65
  3. Nexus client -> Xray server : VLESS + XHTTP (stream-one) + TLS
  4. Nexus client -> Xray server : VLESS + XHTTP (packet-up) + TLS
  5. Xray client  -> Nexus server: VLESS + XHTTP (stream-one) + TLS
  6. Nexus client -> Xray server : VLESS Encryption (ML-KEM-768 PQ, zero-TLS)
  7. Xray client  -> Nexus server: VLESS Encryption (ML-KEM-768 PQ, zero-TLS + HTTPUpgrade)
"""
from __future__ import annotations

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


def start_echo_server() -> tuple[int, threading.Event]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.2)
    port = int(srv.getsockname()[1])
    stop = threading.Event()

    def handle(conn: socket.socket) -> None:
        with conn:
            while data := conn.recv(65536):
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

    threading.Thread(target=serve, daemon=True).start()
    return port, stop


def start_cover_tls(cert: pathlib.Path, key: pathlib.Path) -> tuple[int, subprocess.Popen[bytes]]:
    port = free_port()
    proc = subprocess.Popen(
        [
            "openssl", "s_server", "-accept", f"127.0.0.1:{port}",
            "-cert", str(cert), "-key", str(key), "-tls1_3",
            "-alpn", "h2,http/1.1", "-quiet",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    wait_port(port)
    return port, proc


def socks5_roundtrip(socks_port: int, dst_port: int, payload: bytes) -> None:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=8.0) as s:
        s.settimeout(10.0)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 greeting failed")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dst_port))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT failed: {rep!r}")
        err: list[BaseException] = []

        def tx() -> None:
            try:
                s.sendall(payload)
            except BaseException as exc:
                err.append(exc)

        th = threading.Thread(target=tx, daemon=True)
        th.start()
        got = bytearray()
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                raise RuntimeError(f"short echo: {len(got)}/{len(payload)}")
            got.extend(chunk)
        th.join(timeout=8.0)
        if err:
            raise err[0]
        if bytes(got) != payload:
            raise RuntimeError("echo payload mismatch")


def gen_self_signed_cert(tmp: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, str]:
    cert, key = tmp / "server.crt", tmp / "server.key"
    # Pad SAN list so cover-site Certificate message exceeds ML-DSA-65 extension (~3.5 KiB) for REALITY length matching.
    extra_sans = ",".join(f"DNS:cover-{i:03d}.interop.example.test" for i in range(100))
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:4096",
            "-keyout", str(key), "-out", str(cert), "-days", "2", "-nodes",
            "-subj", "/CN=localhost",
            "-addext", f"subjectAltName=DNS:localhost,DNS:interop.example.test,IP:127.0.0.1,{extra_sans}",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    os.chmod(key, 0o600)
    fp = subprocess.check_output(
        ["openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256"], text=True,
    )
    sha256_hex = fp.split("=", 1)[1].strip().replace(":", "").lower()
    return cert, key, sha256_hex


def find_nexus_bin() -> pathlib.Path:
    if env := os.environ.get("NEXUS_BIN"):
        return pathlib.Path(env)
    root = pathlib.Path(__file__).resolve().parent.parent
    cands = sorted(root.glob("target/*/*/bin/nexus"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not cands:
        raise RuntimeError("nexus binary not found; set NEXUS_BIN")
    return cands[0]


def stop_proc(p: subprocess.Popen[str] | subprocess.Popen[bytes]) -> None:
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=2)


def run_pair(name: str, srv_cmd: list[str], srv_port: int, cli_cmd: list[str], cli_port: int, echo_port: int) -> None:
    srv = subprocess.Popen(srv_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    cli = None
    try:
        wait_port(srv_port)
        cli = subprocess.Popen(cli_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        wait_port(cli_port)
        payload = (f"xray-interop-{name}-" * 512).encode("ascii")
        socks5_roundtrip(cli_port, echo_port, payload)
        print(f"PASS: {name} ({len(payload)} bytes)")
    except Exception as exc:
        stop_proc(srv)
        if cli is not None:
            stop_proc(cli)
        s_out, s_err = srv.communicate(timeout=2)
        c_out, c_err = cli.communicate(timeout=2) if cli is not None else ("", "")
        raise RuntimeError(
            f"{name} failed: {exc}\n--- server ---\n{s_out}{s_err}\n--- client ---\n{c_out}{c_err}"
        ) from exc
    finally:
        if cli is not None:
            stop_proc(cli)
        stop_proc(srv)


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def parse_xray_vlessenc_pq(text: str) -> tuple[str, str]:
    in_pq = False
    dec = enc = ""
    for line in text.splitlines():
        s = line.strip()
        if "ML-KEM-768" in s:
            in_pq = True
        elif in_pq and s.startswith('"decryption":'):
            dec = s.split(":", 1)[1].strip().strip('"')
        elif in_pq and s.startswith('"encryption":'):
            enc = s.split(":", 1)[1].strip().strip('"')
    if not dec or not enc:
        raise RuntimeError(f"failed parsing xray vlessenc: {text!r}")
    return dec, enc


def write_secret(path: pathlib.Path, value: str) -> pathlib.Path:
    path.write_text(value, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def main() -> int:
    xray_bin = os.environ.get("NEXUS_XRAY_BIN") or shutil.which("xray")
    if not xray_bin:
        print("SKIP: xray not found (set NEXUS_XRAY_BIN or install xray in PATH)")
        return 0
    nexus_bin = find_nexus_bin()
    echo_port, stop_echo = start_echo_server()
    with tempfile.TemporaryDirectory(prefix="nexus-xray-interop-") as td:
        tmp = pathlib.Path(td)
        cert, key, cert_sha256 = gen_self_signed_cert(tmp)
        cover_port, cover_proc = start_cover_tls(cert, key)
        xray_freedom = {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}
        try:
            uuid_str = "11111111-2222-3333-4444-555555555555"
            uuid_f = write_secret(tmp / "uuid.txt", uuid_str)
            x25519 = parse_kv(subprocess.check_output([xray_bin, "x25519"], text=True))
            rk_priv = x25519["PrivateKey"]
            rk_pub = x25519.get("Password (PublicKey)") or x25519["PublicKey"]
            rk_priv_f = write_secret(tmp / "rk.priv", rk_priv)
            mldsa = parse_kv(subprocess.check_output([xray_bin, "mldsa65"], text=True))
            dsa_seed, dsa_verify = mldsa["Seed"], mldsa["Verify"]
            dsa_seed_f = write_secret(tmp / "dsa.seed", dsa_seed)
            pq_dec, pq_enc = parse_xray_vlessenc_pq(subprocess.check_output([xray_bin, "vlessenc"], text=True))

            # 1. Nexus client -> Xray server: VLESS + Vision + REALITY + ML-DSA-65
            xr_p, nx_p = free_port(), free_port()
            (tmp / "xr_srv_reality.json").write_text(json.dumps({
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "listen": "127.0.0.1", "port": xr_p, "protocol": "vless",
                    "settings": {"clients": [{"id": uuid_str, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": {
                            "target": f"127.0.0.1:{cover_port}", "serverNames": ["localhost"],
                            "privateKey": rk_priv, "shortIds": ["a1b2"], "mldsa65Seed": dsa_seed,
                        },
                    },
                }],
                "outbounds": [xray_freedom],
            }))
            (tmp / "nx_cli_reality.kdl").write_text(f'''schema-version 1
role "client"
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={nx_p}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "r" type="vless" {{
        server host="127.0.0.1" port={xr_p}
        authentication {{ uuid-file "{uuid_f}" }}
        flow "xtls-rprx-vision"
        tls {{ server-name "localhost"; alpn "h2" "http/1.1"; reality {{ public-key "{rk_pub}"; short-id "a1b2"; mldsa65-verify "{dsa_verify}"; }}; }}
    }}
}}
routing {{ final "r" }}
''')
            run_pair("Nexus->Xray VLESS+Vision+REALITY+ML-DSA-65",
                     [xray_bin, "run", "-c", str(tmp / "xr_srv_reality.json")], xr_p,
                     [str(nexus_bin), "run", "-c", str(tmp / "nx_cli_reality.kdl")], nx_p, echo_port)

            # 2. Xray client -> Nexus server: VLESS + Vision + REALITY + ML-DSA-65
            nx_p, xr_p = free_port(), free_port()
            (tmp / "nx_srv_reality.kdl").write_text(f'''schema-version 1
role "server"
inbounds {{
    inbound "r" type="vless" {{
        listen host="127.0.0.1" port={nx_p}
        authentication {{ user "u1" uuid-file="{uuid_f}" flow="xtls-rprx-vision" }}
        tls {{ reality {{ private-key-file "{rk_priv_f}"; mldsa65-seed-file "{dsa_seed_f}"; fallback host="127.0.0.1" port={cover_port}; server-name "localhost"; short-id "a1b2"; }} }}
    }}
}}
outbounds {{ outbound "direct" type="direct" }}
routing {{ final "direct" }}
''')
            (tmp / "xr_cli_reality.json").write_text(json.dumps({
                "log": {"loglevel": "warning"},
                "inbounds": [{"listen": "127.0.0.1", "port": xr_p, "protocol": "socks", "settings": {"udp": False}}],
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": nx_p, "users": [{"id": uuid_str, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": {
                            "serverName": "localhost", "fingerprint": "chrome",
                            "publicKey": rk_pub, "shortId": "a1b2", "mldsa65Verify": dsa_verify,
                        },
                    },
                }],
            }))
            run_pair("Xray->Nexus VLESS+Vision+REALITY+ML-DSA-65",
                     [str(nexus_bin), "run", "-c", str(tmp / "nx_srv_reality.kdl")], nx_p,
                     [xray_bin, "run", "-c", str(tmp / "xr_cli_reality.json")], xr_p, echo_port)

            # 3 & 4. Nexus client -> Xray server: VLESS + XHTTP (stream-one & packet-up) + TLS
            for mode in ("stream-one", "packet-up"):
                xr_p, nx_p = free_port(), free_port()
                (tmp / f"xr_srv_xhttp_{mode}.json").write_text(json.dumps({
                    "log": {"loglevel": "warning"},
                    "inbounds": [{
                        "listen": "127.0.0.1", "port": xr_p, "protocol": "vless",
                        "settings": {"clients": [{"id": uuid_str}], "decryption": "none"},
                        "streamSettings": {
                            "network": "xhttp", "security": "tls",
                            "tlsSettings": {"certificates": [{"certificateFile": str(cert), "keyFile": str(key)}]},
                            "xhttpSettings": {"path": "/xh", "host": "interop.example.test", "mode": mode},
                        },
                    }],
                    "outbounds": [xray_freedom],
                }))
                (tmp / f"nx_cli_xhttp_{mode}.kdl").write_text(f'''schema-version 1
role "client"
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={nx_p}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "xh" type="vless" {{
        server host="127.0.0.1" port={xr_p}
        authentication {{ uuid-file "{uuid_f}" }}
        tls {{ server-name "interop.example.test"; ca-file "{cert}"; verify #true; }}
        transport "xhttp" {{ path "/xh"; host "interop.example.test"; mode "{mode}"; }}
    }}
}}
routing {{ final "xh" }}
''')
                run_pair(f"Nexus->Xray VLESS+XHTTP({mode})+TLS",
                         [xray_bin, "run", "-c", str(tmp / f"xr_srv_xhttp_{mode}.json")], xr_p,
                         [str(nexus_bin), "run", "-c", str(tmp / f"nx_cli_xhttp_{mode}.kdl")], nx_p, echo_port)

            # 5. Xray client -> Nexus server: VLESS + XHTTP (stream-one) + TLS
            nx_p, xr_p = free_port(), free_port()
            (tmp / "nx_srv_xhttp.kdl").write_text(f'''schema-version 1
role "server"
inbounds {{
    inbound "xh" type="vless" {{
        listen host="127.0.0.1" port={nx_p}
        authentication {{ user "u1" uuid-file="{uuid_f}" }}
        tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
        transport "xhttp" {{ path "/xh"; host "interop.example.test"; mode "stream-one"; }}
    }}
}}
outbounds {{ outbound "direct" type="direct" }}
routing {{ final "direct" }}
''')
            (tmp / "xr_cli_xhttp.json").write_text(json.dumps({
                "log": {"loglevel": "warning"},
                "inbounds": [{"listen": "127.0.0.1", "port": xr_p, "protocol": "socks", "settings": {"udp": False}}],
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": nx_p, "users": [{"id": uuid_str, "encryption": "none"}]}]},
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "tlsSettings": {"serverName": "interop.example.test", "pinnedPeerCertSha256": cert_sha256},
                        "xhttpSettings": {"path": "/xh", "host": "interop.example.test", "mode": "stream-one"},
                    },
                }],
            }))
            run_pair("Xray->Nexus VLESS+XHTTP(stream-one)+TLS",
                     [str(nexus_bin), "run", "-c", str(tmp / "nx_srv_xhttp.kdl")], nx_p,
                     [xray_bin, "run", "-c", str(tmp / "xr_cli_xhttp.json")], xr_p, echo_port)

            # 6. Nexus client -> Xray server: VLESS Encryption (ML-KEM-768 PQ, zero-TLS)
            xr_p, nx_p = free_port(), free_port()
            (tmp / "xr_srv_pqenc.json").write_text(json.dumps({
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "listen": "127.0.0.1", "port": xr_p, "protocol": "vless",
                    "settings": {"clients": [{"id": uuid_str}], "decryption": pq_dec},
                    "streamSettings": {"network": "raw", "security": "none"},
                }],
                "outbounds": [xray_freedom],
            }))
            (tmp / "nx_cli_pqenc.kdl").write_text(f'''schema-version 1
role "client"
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={nx_p}; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "pq" type="vless" {{
        server host="127.0.0.1" port={xr_p}
        authentication {{ uuid-file "{uuid_f}" }}
        encryption "{pq_enc}"
    }}
}}
routing {{ final "pq" }}
''')
            run_pair("Nexus->Xray VLESS-Enc(ML-KEM-768 zero-TLS)",
                     [xray_bin, "run", "-c", str(tmp / "xr_srv_pqenc.json")], xr_p,
                     [str(nexus_bin), "run", "-c", str(tmp / "nx_cli_pqenc.kdl")], nx_p, echo_port)

            # 7. Xray client -> Nexus server: VLESS Encryption (ML-KEM-768 PQ, zero-TLS + HTTPUpgrade)
            nx_p, xr_p = free_port(), free_port()
            (tmp / "nx_srv_pqenc_hu.kdl").write_text(f'''schema-version 1
role "server"
inbounds {{
    inbound "pq" type="vless" {{
        listen host="127.0.0.1" port={nx_p}
        authentication {{ user "u1" uuid-file="{uuid_f}" }}
        decryption "{pq_dec}"
        transport "httpupgrade" {{ path "/pq-hu"; host "interop.example.test"; }}
    }}
}}
outbounds {{ outbound "direct" type="direct" }}
routing {{ final "direct" }}
''')
            (tmp / "xr_cli_pqenc_hu.json").write_text(json.dumps({
                "log": {"loglevel": "warning"},
                "inbounds": [{"listen": "127.0.0.1", "port": xr_p, "protocol": "socks", "settings": {"udp": False}}],
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": nx_p, "users": [{"id": uuid_str, "encryption": pq_enc}]}]},
                    "streamSettings": {
                        "network": "httpupgrade", "security": "none",
                        "httpupgradeSettings": {"path": "/pq-hu", "host": "interop.example.test"},
                    },
                }],
            }))
            run_pair("Xray->Nexus VLESS-Enc(ML-KEM-768 zero-TLS+HTTPUpgrade)",
                     [str(nexus_bin), "run", "-c", str(tmp / "nx_srv_pqenc_hu.kdl")], nx_p,
                     [xray_bin, "run", "-c", str(tmp / "xr_cli_pqenc_hu.json")], xr_p, echo_port)
        finally:
            stop_proc(cover_proc)
            stop_echo.set()
    return 0


if __name__ == "__main__":
    sys.exit(main())
