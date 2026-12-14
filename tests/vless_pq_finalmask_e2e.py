#!/usr/bin/env python3
"""Full two-process Nexus E2E loopback test for:
1. `nexus generate mldsa65`, `vless-enc`, `reality-keypair`
2. Zero-TLS VLESS Encryption (ML-KEM-768 PQ) + FinalMask TCP (HTTP header + fragment)
3. TLS-layered VLESS Encryption + FinalMask TCP (tlshello)
4. Trojan + TLS + FinalMask TCP (tlshello)
5. TUIC QUIC + FinalMask UDP (Salamander + DTLS + WireGuard headers)
6. REALITY + ML-DSA-65 positive relay + tampered mldsa65-verify rejection
"""
from __future__ import annotations

import base64
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent


def find_nexus() -> pathlib.Path:
    if env := os.environ.get("NEXUS_BIN"):
        return pathlib.Path(env)
    cands = sorted((ROOT / "target").glob("*/*/bin/nexus"), key=lambda p: p.stat().st_mtime, reverse=True)
    for c in cands:
        if c.is_file():
            return c
    raise FileNotFoundError("nexus binary not found; set NEXUS_BIN")


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_secret(path: pathlib.Path, content: str) -> str:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)
    return str(path)


class EchoServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _serve(self, c: socket.socket) -> None:
        with c:
            while data := c.recv(65536):
                c.sendall(data)

    def _run(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
                threading.Thread(target=self._serve, args=(conn,), daemon=True).start()
            except TimeoutError:
                continue
            except OSError:
                break

    def close(self) -> None:
        self.stop_ev.set()
        self.sock.close()


class DummyTlsTarget:
    """Minimal TLS 1.3 handshake responder for REALITY fallback/target cover."""

    def __init__(self, cert: pathlib.Path, key: pathlib.Path) -> None:
        self.port = free_tcp_port()
        self.proc = subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{self.port}",
             "-cert", str(cert), "-key", str(key), "-tls1_3", "-quiet"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("openssl s_server failed to start")

    def close(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def wait_tcp(port: int, proc: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            o, e = proc.communicate()
            raise RuntimeError(f"nexus exited early rc={proc.returncode}\nSTDOUT:\n{o}\nSTDERR:\n{e}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"timeout waiting for tcp 127.0.0.1:{port}")


def socks5_echo(proxy_port: int, dst_port: int, payload: bytes) -> None:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=8.0) as s:
        s.settimeout(8.0)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00", "socks5 method negotiation failed"
        req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst_port.to_bytes(2, "big")
        s.sendall(req)
        rep = s.recv(10)
        assert len(rep) >= 4 and rep[1] == 0, f"socks5 connect failed: {rep!r}"
        err: list[BaseException] = []

        def _tx() -> None:
            try:
                s.sendall(payload)
            except BaseException as exc:
                err.append(exc)

        th = threading.Thread(target=_tx, daemon=True)
        th.start()
        got = bytearray()
        while len(got) < len(payload):
            chunk = s.recv(65536)
            assert chunk, f"unexpected EOF at {len(got)}/{len(payload)}"
            got.extend(chunk)
        th.join(timeout=8.0)
        if err:
            raise err[0]
        assert bytes(got) == payload, "echo payload mismatch"


def run_pair(nexus: pathlib.Path, tmp: pathlib.Path, name: str, srv_kdl: str, cli_kdl: str,
             srv_tcp_port: int | None, cli_s5_port: int, echo_port: int,
             payload: bytes, expect_fail: bool = False) -> None:
    srv_cfg = tmp / f"{name}_srv.kdl"
    cli_cfg = tmp / f"{name}_cli.kdl"
    srv_cfg.write_text(srv_kdl, encoding="utf-8")
    cli_cfg.write_text(cli_kdl, encoding="utf-8")
    srv = subprocess.Popen([str(nexus), "run", "--config", str(srv_cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    cli = subprocess.Popen([str(nexus), "run", "--config", str(cli_cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        if srv_tcp_port is not None:
            wait_tcp(srv_tcp_port, srv)
        else:
            time.sleep(0.4)
            assert srv.poll() is None, f"{name} server exited early: {srv.communicate()}"
        wait_tcp(cli_s5_port, cli)
        if expect_fail:
            failed = False
            try:
                socks5_echo(cli_s5_port, echo_port, payload)
            except Exception:
                failed = True
            assert failed, f"{name}: expected failure, but relay succeeded!"
        else:
            socks5_echo(cli_s5_port, echo_port, payload)
        print(f"  [PASS] {name}")
    finally:
        for p in (cli, srv):
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


def main() -> int:
    nexus = find_nexus()
    print(f"Using nexus binary: {nexus}")
    with tempfile.TemporaryDirectory(prefix="nexus-pq-fm-e2e-") as td:
        tmp = pathlib.Path(td)
        # Generate self-signed cert for TLS/Trojan/TUIC/REALITY cover
        cert = tmp / "cert.pem"
        key = tmp / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-keyout", str(key), "-out", str(cert),
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-days", "1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        os.chmod(key, 0o600)

        # 1. Test `nexus generate` PQ commands
        dsa_out = subprocess.check_output([str(nexus), "generate", "mldsa65"], text=True)
        dsa_seed = re.search(r"Seed:\s*(\S+)", dsa_out).group(1)
        dsa_verify = re.search(r"Verify:\s*(\S+)", dsa_out).group(1)

        rk_out = subprocess.check_output([str(nexus), "generate", "reality-keypair"], text=True)
        rk_priv_b64 = re.search(r"PrivateKey:\s*(\S+)", rk_out).group(1)
        rk_pub_b64 = re.search(r"PublicKey:\s*(\S+)", rk_out).group(1)
        b64url_to_hex = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).hex()
        rk_priv = b64url_to_hex(rk_priv_b64)
        rk_pub = b64url_to_hex(rk_pub_b64)

        ve_out = subprocess.check_output([str(nexus), "generate", "vless-enc"], text=True)
        decs = re.findall(r'"decryption":\s*"([^"]+)"', ve_out)
        encs = re.findall(r'"encryption":\s*"([^"]+)"', ve_out)
        assert len(decs) == 2 and len(encs) == 2, f"unexpected vless-enc output: {ve_out}"
        pq_dec, pq_enc = decs[1], encs[1]  # Post-Quantum ML-KEM-768

        uuid_f = write_secret(tmp / "alice.uuid", "11111111-2222-3333-4444-555555555555\n")
        pass_f = write_secret(tmp / "pass.secret", "s3cr3t-password-value\n")
        sal_f = write_secret(tmp / "salamander.secret", "salamander-obfs-psk-2026\n")
        rk_priv_f = write_secret(tmp / "reality.key", rk_priv + "\n")
        dsa_seed_f = write_secret(tmp / "mldsa65.seed", dsa_seed + "\n")

        echo = EchoServer()
        cover = DummyTlsTarget(cert, key)
        payload = os.urandom(256 * 1024)
        small = b"nexus-pq-finalmask-e2e-verification-payload" * 32

        try:
            # Scenario A: Zero-TLS VLESS Encryption (ML-KEM-768 PQ) + FinalMask TCP (HTTP header + fragment)
            p_srv, p_cli = free_tcp_port(), free_tcp_port()
            fm_http = """finalmask {
        tcp {
          header type="http" host="cdn.example.com" path="/stream"
          fragment packets="1-2" length="16-48" interval-ms="0-1"
        }
      }"""
            run_pair(
                nexus, tmp, "vless_enc_notls_finalmask_http",
                f"""schema-version 1
role "server"
workers 1
inbounds {{
  inbound "vless-in" type="vless" {{
    listen host="127.0.0.1" port={p_srv}
    authentication {{ user "alice" uuid-file="{uuid_f}"; }}
    decryption "{pq_dec}"
    {fm_http}
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}""",
                f"""schema-version 1
role "client"
workers 1
inbounds {{ inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={p_cli}; authentication "none"; }} }}
outbounds {{
  outbound "direct" type="direct"
  outbound "vless-out" type="vless" {{
    server host="127.0.0.1" port={p_srv}
    authentication {{ uuid-file "{uuid_f}"; }}
    encryption "{pq_enc}"
    {fm_http}
  }}
}}
routing {{ final "vless-out"; }}""",
                p_srv, p_cli, echo.port, payload,
            )

            # Scenario B: TLS-layered VLESS Encryption + FinalMask TCP (tlshello)
            p_srv, p_cli = free_tcp_port(), free_tcp_port()
            run_pair(
                nexus, tmp, "vless_enc_tls_finalmask_tlshello",
                f"""schema-version 1
role "server"
workers 1
inbounds {{
  inbound "vless-in" type="vless" {{
    listen host="127.0.0.1" port={p_srv}
    authentication {{ user "alice" uuid-file="{uuid_f}"; }}
    decryption "{pq_dec}"
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}""",
                f"""schema-version 1
role "client"
workers 1
inbounds {{ inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={p_cli}; authentication "none"; }} }}
outbounds {{
  outbound "direct" type="direct"
  outbound "vless-out" type="vless" {{
    server host="127.0.0.1" port={p_srv}
    authentication {{ uuid-file "{uuid_f}"; }}
    encryption "{pq_enc}"
    tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
    finalmask {{ tcp {{ fragment packets="tlshello" length="10-25" interval-ms="0-1"; }} }}
  }}
}}
routing {{ final "vless-out"; }}""",
                p_srv, p_cli, echo.port, small,
            )

            # Scenario C: Trojan + TLS + FinalMask TCP (tlshello)
            p_srv, p_cli = free_tcp_port(), free_tcp_port()
            run_pair(
                nexus, tmp, "trojan_tls_finalmask_tlshello",
                f"""schema-version 1
role "server"
workers 1
inbounds {{
  inbound "tr-in" type="trojan" {{
    listen host="127.0.0.1" port={p_srv}
    authentication {{ user "alice" password-file="{pass_f}"; }}
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}""",
                f"""schema-version 1
role "client"
workers 1
inbounds {{ inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={p_cli}; authentication "none"; }} }}
outbounds {{
  outbound "direct" type="direct"
  outbound "tr-out" type="trojan" {{
    server host="127.0.0.1" port={p_srv}
    authentication {{ password-file "{pass_f}"; }}
    tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
    finalmask {{ tcp {{ fragment packets="tlshello" length="12-24" interval-ms="0-1"; }} }}
  }}
}}
routing {{ final "tr-out"; }}""",
                p_srv, p_cli, echo.port, small,
            )

            # Scenario D: TUIC QUIC + FinalMask UDP (Salamander + DTLS + WireGuard headers)
            p_srv, p_cli = free_udp_port(), free_tcp_port()
            fm_udp = f"""finalmask {{
        udp {{
          salamander password-file="{sal_f}"
          header type="dtls"
          header type="wireguard"
        }}
      }}"""
            run_pair(
                nexus, tmp, "tuic_quic_finalmask_udp",
                f"""schema-version 1
role "server"
workers 1
inbounds {{
  inbound "tuic-in" type="tuic" {{
    listen host="127.0.0.1" port={p_srv}
    authentication {{ user "alice" uuid-file="{uuid_f}" password-file="{pass_f}"; }}
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
    {fm_udp}
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}""",
                f"""schema-version 1
role "client"
workers 1
inbounds {{ inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={p_cli}; authentication "none"; }} }}
outbounds {{
  outbound "direct" type="direct"
  outbound "tuic-out" type="tuic" {{
    server host="127.0.0.1" port={p_srv}
    authentication {{ uuid-file "{uuid_f}"; password-file "{pass_f}"; }}
    tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
    {fm_udp}
  }}
}}
routing {{ final "tuic-out"; }}""",
                None, p_cli, echo.port, payload,
            )

            # Scenario E: REALITY + ML-DSA-65 positive + tampered verify negative
            p_srv, p_cli = free_tcp_port(), free_tcp_port()
            reality_srv_kdl = f"""schema-version 1
role "server"
workers 1
inbounds {{
  inbound "vless-r" type="vless" {{
    listen host="127.0.0.1" port={p_srv}
    authentication {{ user "alice" uuid-file="{uuid_f}"; }}
    tls {{
      reality {{
        private-key-file "{rk_priv_f}"
        mldsa65-seed-file "{dsa_seed_f}"
        fallback host="127.0.0.1" port={cover.port}
        server-name "localhost"
        short-id "a1b2"
      }}
    }}
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}"""
            run_pair(
                nexus, tmp, "reality_mldsa65_positive",
                reality_srv_kdl,
                f"""schema-version 1
role "client"
workers 1
inbounds {{ inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={p_cli}; authentication "none"; }} }}
outbounds {{
  outbound "direct" type="direct"
  outbound "r-out" type="vless" {{
    server host="127.0.0.1" port={p_srv}
    authentication {{ uuid-file "{uuid_f}"; }}
    tls {{
      server-name "localhost"
      reality {{ public-key "{rk_pub}"; short-id "a1b2"; mldsa65-verify "{dsa_verify}"; }}
    }}
  }}
}}
routing {{ final "r-out"; }}""",
                p_srv, p_cli, echo.port, small,
            )

            bad_verify = ("A" if dsa_verify[0] != "A" else "B") + dsa_verify[1:]
            p_srv, p_cli = free_tcp_port(), free_tcp_port()
            run_pair(
                nexus, tmp, "reality_mldsa65_tampered_reject",
                f"""schema-version 1
role "server"
workers 1
inbounds {{
  inbound "vless-r" type="vless" {{
    listen host="127.0.0.1" port={p_srv}
    authentication {{ user "alice" uuid-file="{uuid_f}"; }}
    tls {{
      reality {{
        private-key-file "{rk_priv_f}"
        mldsa65-seed-file "{dsa_seed_f}"
        fallback host="127.0.0.1" port={cover.port}
        server-name "localhost"
        short-id "a1b2"
      }}
    }}
  }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}""",
                f"""schema-version 1
role "client"
workers 1
inbounds {{ inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={p_cli}; authentication "none"; }} }}
outbounds {{
  outbound "direct" type="direct"
  outbound "r-out" type="vless" {{
    server host="127.0.0.1" port={p_srv}
    authentication {{ uuid-file "{uuid_f}"; }}
    tls {{
      server-name "localhost"
      reality {{ public-key "{rk_pub}"; short-id "a1b2"; mldsa65-verify "{bad_verify}"; }}
    }}
  }}
}}
routing {{ final "r-out"; }}""",
                p_srv, p_cli, echo.port, small, expect_fail=True,
            )
        finally:
            cover.close()
            echo.close()

    print("ALL PQ VLESS & FINALMASK E2E SCENARIOS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
