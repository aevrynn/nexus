#!/usr/bin/env python3
"""Loopback HTTP/2, HTTP/3, CONNECT-UDP and NaiveProxy integration tests."""
import argparse, concurrent.futures, json, os, pathlib, socket, ssl, struct, subprocess, sys, tempfile, threading, time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler

from core_control_e2e import http_req
from e2e_harness import (DnsPeer, core_binary, echo_pair, exact, free_port, http_peer, listener_ports, make_cert,
                         nexus_process, serve_local, socks5_connect, socks5_udp_echo)


CURL = ["/usr/bin/curl", "-q", "--noproxy", "", "-sS"]


class HttpGetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"nexus-h2-curl-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args) -> None: pass

def write_kdl(path: pathlib.Path, content: str) -> pathlib.Path:
    path.write_text(content)
    return path

def write_pw(path: pathlib.Path, pw: str) -> pathlib.Path:
    path.write_text(pw); os.chmod(path, 0o600); return path


def check_fetch(nexus, port, config=None, *, expect_timeout=False):
    tools = os.environ.get("NEXUS_TOOLS_BIN") or nexus
    args = [tools, "tools", "fetch", f"http://127.0.0.1:{port}/", "--json"]
    if config:
        args += ["--config", config, "--outbound", "hc"]
    timeout_ms = 500 if expect_timeout else 3000
    result = subprocess.run([*args, "--timeout-ms", str(timeout_ms)], capture_output=True, timeout=6)
    if expect_timeout:
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert "timed out" in json.loads(result.stdout)["error"], result.stdout
        return
    assert result.returncode == 0, (result.stdout, result.stderr)
    reply = json.loads(result.stdout)
    assert reply["status"] == 200 and reply["body_preview"] == "nexus-h2-curl-ok", reply


def check_standalone_dns(nexus, client):
    # No DNS listener: both requests must finish on the single fallback
    # worker even though the CONNECT pool keeps an idle connection alive.
    token = write_pw(client.with_suffix(".token"), "loopback-dns-standalone-test-2026")
    api = free_port()
    with DnsPeer() as peer:
        config = write_kdl(client.with_name("dns.kdl"), client.read_text() + f'''
control http-listen="127.0.0.1:{api}" bearer-token-file="{token}"
dns {{
  servers {{ server "loop" type="tcp" host="127.0.0.1" port={peer.port} detour="hc"; }}
  final "loop"
}}
''')
        with nexus_process(nexus, config):
            for name in ("first.test", "second.test"):
                status, _, body = http_req(api, "GET", f"/v1/dns/query?name={name}&type=A",
                                           {"Authorization": f"Bearer {token.read_text()}"}, timeout=7)
                assert status == 200 and b"127.0.0.1" in body, (status, body)
                assert (name, 1) in peer.queries, peer.queries

def socks5_echo(proxy_port: int, dst_port: int, payload: bytes, byte_by_byte: bool = False) -> bytes:
    with socks5_connect(proxy_port, "127.0.0.1", dst_port) as s:
        if byte_by_byte:
            # The echo acknowledges each byte before the next write, regardless of scheduling.
            reply = bytearray()
            for value in payload:
                s.sendall(bytes([value]))
                reply.extend(exact(s, 1))
            return bytes(reply)
        s.sendall(payload)
        return exact(s, len(payload))


def check_half_close(proxy_port: int) -> None:
    # The target waits for FIN before replying. Its response crosses multiple
    # receive windows and must drain completely before the downstream EOF.
    request = os.urandom(96 * 1024 + 17)
    reply = os.urandom(512 * 1024 + 31)
    with socket.create_server(("127.0.0.1", 0)) as target:
        target.settimeout(5)

        def respond() -> None:
            peer, _ = target.accept()
            with peer:
                peer.settimeout(5)
                assert exact(peer, len(request)) == request, "payload before upload FIN changed"
                assert peer.recv(1) == b"", "upload FIN missing or trailing data"
                peer.sendall(reply)
                peer.shutdown(socket.SHUT_WR)

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            sent = pool.submit(respond)
            with socks5_connect(proxy_port, "127.0.0.1", target.getsockname()[1]) as client:
                client.sendall(request)
                client.shutdown(socket.SHUT_WR)
                assert exact(client, len(reply)) == reply, "reply after upload FIN changed"
                assert client.recv(1) == b"", "download FIN missing or trailing data"
            sent.result()


def h1_proxy(cert: pathlib.Path, key: pathlib.Path, port: int):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key)); ctx.set_alpn_protocols(["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))

    def serve(raw: socket.socket) -> None:
        try:
            with ctx.wrap_socket(raw, server_side=True) as tls:
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 8192:
                    c = tls.recv(4096)
                    if not c: return
                    buf += c
                first_line = buf.split(b"\r\n", 1)[0].decode()
                method, target, _ = first_line.split(" ")
                if method == "CONNECT":
                    h, p = target.rsplit(":", 1)
                    up_sock = socket.create_connection((h, int(p)), timeout=5.0)
                    tls.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                else:
                    from urllib.parse import urlsplit
                    u = urlsplit(target)
                    up_sock = socket.create_connection((u.hostname, u.port or 80), timeout=5.0)
                    rest = buf.split(b"\r\n", 1)[1]
                    req_path = (u.path or "/") + (f"?{u.query}" if u.query else "")
                    up_sock.sendall(f"{method} {req_path} HTTP/1.1\r\n".encode() + rest)
                with up_sock as up:
                    def pipe(a: socket.socket, b: socket.socket) -> None:
                        try:
                            while d := a.recv(8192): b.sendall(d)
                        except OSError: pass
                    t1 = threading.Thread(target=pipe, args=(tls, up), daemon=True)
                    t2 = threading.Thread(target=pipe, args=(up, tls), daemon=True)
                    t1.start(); t2.start(); t1.join(); t2.join()
        except OSError: pass

    def accept(sock):
        threading.Thread(target=serve, args=(sock.accept()[0],), daemon=True).start()

    return serve_local([srv], accept)


def h2_decoy_probe(port: int, cert: pathlib.Path, headers_kv: list[tuple[str, str]]) -> tuple[str, bytes]:
    hpack = b"".join(b"\x00" + bytes([len(k.encode())]) + k.encode() + bytes([len(v.encode())]) + v.encode() for k, v in headers_kv)
    def frame(ft: int, fl: int, sid: int, pl: bytes) -> bytes:
        return struct.pack("!I", len(pl))[1:] + bytes([ft, fl]) + struct.pack("!I", sid) + pl
    ctx = ssl.create_default_context(cafile=str(cert)); ctx.set_alpn_protocols(["h2"])
    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5.0), server_hostname="localhost") as tls:
        assert tls.selected_alpn_protocol() == "h2"
        tls.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + frame(1, 0x05, 1, hpack))
        raw = bytearray(); dl = time.monotonic() + 4.0
        while time.monotonic() < dl:
            try:
                tls.settimeout(0.4); chunk = tls.recv(4096)
                if not chunk: break
                raw.extend(chunk)
                if b"<html" in raw.lower(): break
            except TimeoutError:
                if raw: break
        data = bytes(raw)
        assert b"407" not in data, f"Naive decoy MUST NOT contain 407, got {data!r}"
        low = data.lower()
        return ("200" if (b"welcome" in low or b"200" in data) else ("404" if (b"404 not found" in low or b"404" in data) else "other")), data

def suite_1_h2_proxy(nexus: pathlib.Path, d: pathlib.Path, echo_port: int, http_port: int, cert: pathlib.Path, key: pathlib.Path) -> None:
    pw = write_pw(d / "h2.pw", "loopback-test")
    sp_port, cp_port = free_port(), free_port()
    server = write_kdl(d / "s1s.kdl", f'''
inbounds {{
  inbound "h2-in" type="http" {{
      listen host="127.0.0.1" port={sp_port}; authentication "password" username="u" password-file="{pw}"
      tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}; http2 #true
  }}
}}
outbounds {{
  outbound "direct" type="direct";
}}
 routing {{ final "direct"; }}
''')
    client = write_kdl(d / "s1c.kdl", f'''
inbounds {{
  inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={cp_port}; authentication "none"; }}
}}
outbounds {{
  outbound "hc" type="http-connect" {{
      http-version "h2"; server host="127.0.0.1" port={sp_port}; authentication username="u" password-file="{pw}"
      tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
  }}
  outbound "direct" type="direct";
}}
 routing {{ final "hc"; }}
''')
    with ExitStack() as stack:
        stack.enter_context(nexus_process(nexus, server))
        check_standalone_dns(nexus, client)
        check_fetch(nexus, http_port)
        check_fetch(nexus, http_port, client)
        with socket.create_server(("127.0.0.1", 0)) as silent:
            check_fetch(nexus, silent.getsockname()[1], client, expect_timeout=True)
        stack.enter_context(nexus_process(nexus, client))
        payload = os.urandom(65536 + 123)
        assert socks5_echo(cp_port, echo_port, payload) == payload, "Suite 1 H2 CONNECT echo mismatch"
        ok = subprocess.run([
            *CURL, "--proxy-http2", "--proxy", f"https://127.0.0.1:{sp_port}",
            "--proxy-cacert", str(cert), "--proxy-user", "u:loopback-test", f"http://127.0.0.1:{http_port}/",
        ], check=True, capture_output=True, text=True, timeout=8)
        assert ok.stdout == "nexus-h2-curl-ok", f"curl H2 unexpected: {ok.stdout!r}"
        bad = subprocess.run([
            *CURL, "-o", "/dev/null", "-w", "%{http_code}", "--proxy-http2",
            "--proxy", f"https://127.0.0.1:{sp_port}", "--proxy-cacert", str(cert),
            "--proxy-user", "u:badpw", f"http://127.0.0.1:{http_port}/",
        ], capture_output=True, text=True, timeout=8)
        assert "407" in bad.stdout or "407" in bad.stderr, (bad.stdout, bad.stderr)
        print("Suite 1 PASS: HTTP/2 CONNECT + curl --proxy-http2 + 407 auth")

def suite_2_auto_h1_fallback(nexus: pathlib.Path, d: pathlib.Path, echo_port: int, http_port: int, cert: pathlib.Path, key: pathlib.Path) -> None:
    h1_port, cp_port = free_port(), free_port()
    client = write_kdl(d / "s2c.kdl", f'''
inbounds {{
  inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={cp_port}; authentication "none"; }}
}}
outbounds {{
  outbound "hc" type="http-connect" {{
      http-version "auto"; server host="127.0.0.1" port={h1_port}
      tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
  }}
  outbound "direct" type="direct";
}}
 routing {{ final "hc"; }}
''')
    with h1_proxy(cert, key, h1_port), nexus_process(nexus, client):
        payload = b"auto-alpn-http11-fallback-" * 200
        assert socks5_echo(cp_port, echo_port, payload) == payload, "Suite 2 auto->H1 fallback echo failed"
        c = subprocess.run([
            *CURL, "--http1.1", "--proxy", f"https://127.0.0.1:{h1_port}",
            "--proxy-cacert", str(cert), f"http://127.0.0.1:{http_port}/",
        ], check=True, capture_output=True, text=True, timeout=8)
        assert c.stdout == "nexus-h2-curl-ok"
        print("Suite 2 PASS: auto ALPN fallback to HTTP/1.1 + curl HTTPS/1.1 proxy")

def suite_3_h3_proxy_and_connect_udp(nexus: pathlib.Path, d: pathlib.Path, echo_port: int, udp_port: int, http_port: int, cert: pathlib.Path, key: pathlib.Path) -> None:
    pw = write_pw(d / "h3.pw", "h3sec")
    sp_port, cp_port = free_port(udp=True), free_port()
    server = write_kdl(d / "s3s.kdl", f'''
inbounds {{
  inbound "h3-in" type="http" {{
      listen host="127.0.0.1" port={sp_port}; authentication "password" username="u3" password-file="{pw}"
      tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}; http2 #false; http3 #true
      datagram-library "module:masque"
  }}
}}
outbounds {{
  outbound "direct" type="direct";
}}
 routing {{ final "direct"; }}
''')
    client = write_kdl(d / "s3c.kdl", f'''
inbounds {{
  inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={cp_port}; authentication "none"; }}
}}
outbounds {{
  outbound "hc" type="http-connect" {{
      http-version "h3"; server host="127.0.0.1" port={sp_port}; authentication username="u3" password-file="{pw}"
      datagram-library "module:masque"
      tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
  }}
  outbound "direct" type="direct";
}}
 routing {{ final "hc"; }}
''')
    with nexus_process(nexus, server), nexus_process(nexus, client):
        check_fetch(nexus, http_port, client)
        with socket.create_server(("127.0.0.1", 0)) as silent:
            check_fetch(nexus, silent.getsockname()[1], client, expect_timeout=True)
        check_half_close(cp_port)
        tcp_msg = b"h3-connect-tcp-payload-" * 300
        assert socks5_echo(cp_port, echo_port, tcp_msg) == tcp_msg, "Suite 3 H3 CONNECT TCP failed"
        udp_msg = b"rfc9298-connect-udp-ping"
        assert socks5_udp_echo(cp_port, udp_port, udp_msg) == udp_msg, "Suite 3 RFC 9298 CONNECT-UDP failed"
        print("Suite 3 PASS: HTTP/3 CONNECT + RFC 9298 CONNECT-UDP")

def naive_cli_kdl(port: int, srv_port: int, user: str, pw: pathlib.Path, cert: pathlib.Path, proto: str, pad: bool) -> str:
    windows = "stream-receive-window 262144; connection-receive-window 2097152" if proto == "h3" else ""
    return f'''
inbounds {{
  inbound "s5" type="socks5" {{ listen host="127.0.0.1" port={port}; authentication "none"; }}
}}
outbounds {{
  outbound "nv" type="naive" {{
      protocol "{proto}"; server host="127.0.0.1" port={srv_port}; authentication username="{user}" password-file="{pw}"
      tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}; padding {"#true" if pad else "#false"}
      {windows}
  }}
  outbound "direct" type="direct";
}}
 routing {{ final "nv"; }}
'''

def suite_4_naive_h2(nexus: pathlib.Path, d: pathlib.Path, echo_port: int, cert: pathlib.Path, key: pathlib.Path) -> None:
    pw = write_pw(d / "n2.pw", "naivepw")
    sp_port, c1_port, c2_port = free_port(), free_port(), free_port()
    server = write_kdl(d / "s4s.kdl", f'''
inbounds {{
  inbound "naive-in" type="naive" {{
      listen host="127.0.0.1" port={sp_port}; protocol "h2"
      tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
      authentication {{ user "alice" username="alice" password-file="{pw}"; }}; padding #true; fallback-status 404
  }}
}}
outbounds {{
  outbound "direct" type="direct";
}}
 routing {{ final "direct"; }}
''')
    padded = write_kdl(d / "s4p.kdl", naive_cli_kdl(c1_port, sp_port, "alice", pw, cert, "h2", True))
    plain = write_kdl(d / "s4n.kdl", naive_cli_kdl(c2_port, sp_port, "alice", pw, cert, "h2", False))
    with nexus_process(nexus, server), nexus_process(nexus, padded), nexus_process(nexus, plain):
        big = os.urandom(70000)
        assert socks5_echo(c1_port, echo_port, big) == big, "Suite 4 padding ON >64KiB failed"
        assert socks5_echo(c1_port, echo_port, b"frag1byte-test", byte_by_byte=True) == b"frag1byte-test", "Suite 4 1-byte frag failed"
        assert socks5_echo(c2_port, echo_port, b"nopad-plain-stream") == b"nopad-plain-stream", "Suite 4 padding OFF failed"
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(socks5_echo, c1_port, echo_port, f"mux-{i}".encode() * 64) for i in range(6)]
            for i, f in enumerate(futs): assert f.result() == f"mux-{i}".encode() * 64
        st1, body1 = h2_decoy_probe(sp_port, cert, [(":method", "GET"), (":path", "/"), (":scheme", "https"), (":authority", "localhost")])
        assert st1 == "404" and b"<html" in body1.lower(), f"Expected 404 HTML decoy, got {body1!r}"
        st2, body2 = h2_decoy_probe(sp_port, cert, [
            (":method", "CONNECT"), (":authority", f"127.0.0.1:{echo_port}"), ("proxy-authorization", "Basic d3Jvbmc6d3Jvbmc="),
        ])
        assert st2 == "404" and b"<html" in body2.lower(), f"Expected 404 decoy on bad auth, got {body2!r}"
        print("Suite 4 PASS: NaiveProxy H2 padding ON/OFF + 1B frag + >64KiB + mux + 404 HTML decoy")

def suite_5_naive_h3_and_both(nexus: pathlib.Path, d: pathlib.Path, echo_port: int, cert: pathlib.Path, key: pathlib.Path) -> None:
    pw = write_pw(d / "n3.pw", "h3pass")
    c3_port, c2_port, sp_port = listener_ports(2, tcp_udp=True)
    server = write_kdl(d / "s5s.kdl", f'''
inbounds {{
  inbound "naive-both" type="naive" {{
      listen host="127.0.0.1" port={sp_port}; protocol "both"
      tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
      authentication {{ user "bob" username="bob" password-file="{pw}"; }}; padding #true; fallback-status 200
  }}
}}
outbounds {{
  outbound "direct" type="direct";
}}
 routing {{ final "direct"; }}
''')
    h3 = write_kdl(d / "s5h3.kdl", naive_cli_kdl(c3_port, sp_port, "bob", pw, cert, "h3", True))
    h2 = write_kdl(d / "s5h2.kdl", naive_cli_kdl(c2_port, sp_port, "bob", pw, cert, "h2", True))
    with nexus_process(nexus, server), nexus_process(nexus, h3), nexus_process(nexus, h2):
        check_half_close(c3_port)
        check_half_close(c2_port)
        big = os.urandom(68000)
        assert socks5_echo(c3_port, echo_port, big) == big, "Suite 5 Naive H3 >64KiB failed"
        assert socks5_echo(c2_port, echo_port, b"dual-both-h2") == b"dual-both-h2", "Suite 5 Naive both-H2 failed"
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(socks5_echo, c3_port, echo_port, f"h3mux-{i}".encode() * 50) for i in range(4)]
            for i, f in enumerate(futs): assert f.result() == f"h3mux-{i}".encode() * 50
        st, body = h2_decoy_probe(sp_port, cert, [(":method", "GET"), (":path", "/"), (":scheme", "https"), (":authority", "localhost")])
        assert st == "200" and b"<html" in body.lower(), f"Expected 200 HTML decoy, got {body!r}"
        print("Suite 5 PASS: NaiveProxy H3 + protocol=both + mux + 200 HTML decoy")

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nexus", metavar="NXD")
    nexus = core_binary(ap.parse_args().nexus)
    with (tempfile.TemporaryDirectory(prefix="nexus-http-") as td, http_peer(HttpGetHandler) as http_port,
          echo_pair() as (echo_port, udp_port)):
        d = pathlib.Path(td)
        cert, key = make_cert(d)
        suite_1_h2_proxy(nexus, d, echo_port, http_port, cert, key)
        suite_2_auto_h1_fallback(nexus, d, echo_port, http_port, cert, key)
        suite_3_h3_proxy_and_connect_udp(nexus, d, echo_port, udp_port, http_port, cert, key)
        suite_4_naive_h2(nexus, d, echo_port, cert, key)
        suite_5_naive_h3_and_both(nexus, d, echo_port, cert, key)
    print("naive_h2_h3_connect_udp_e2e: ALL 5 SUITES PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
