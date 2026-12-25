#!/usr/bin/env python3
"""Self-contained cross-platform loopback PGO training workload for Nexus.

Works on Linux, macOS, and Windows. Exercises SOCKS5 (TCP bulk, short-connection
CPS, UDP ASSOCIATE), mixed traffic through network changes, ruleset matching,
local DNS proxy/cache, HTTP (plain
HTTP/1.1 forwarding and HTTP CONNECT), Shadowsocks-2022 (AES-128-GCM native UDP
+ ChaCha20-Poly1305 UoT v2), VLESS+TLS, Trojan+TLS, Hysteria2, and TUIC v5 using
stdlib servers and local Nexus processes. Pair client-only builds with a full
core via --server-binary. Only the target processes contribute to the profile.
"""

import argparse, contextlib, json, os, secrets, shutil, socket, struct, subprocess, sys, tempfile, threading
from http.client import HTTPConnection
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pgo_loopback import (
    LoopbackEchoServer, build_dns_query, chmod_0600, exact, reserve_port, stop_nexus_proc,
)
from pgo_profiles import check_process


@contextlib.contextmanager
def run_nexus(binary: Path, config: Path, sample_dir: Path | None):
    # Keep auxiliary servers out of the target's profile, even when both are instrumented.
    prefix = config.stem
    env = os.environ.copy()
    env["LLVM_PROFILE_FILE"] = str((sample_dir or config.parent) / f"{prefix}-%p-%m.profraw")
    ready = threading.Event()
    output = bytearray()
    proc = subprocess.Popen([str(binary), "run", "--config", str(config)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)

    def drain() -> None:
        with proc.stdout:
            for line in proc.stdout:
                output.extend(line)
                if b" listening on " in line:
                    ready.set()
        ready.set()  # Early EOF must also wake the caller.

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        if not ready.wait(15) or b" listening on " not in output or proc.poll() is not None:
            raise RuntimeError(f"{prefix} did not start: {output.decode(errors='replace')}")
        yield proc
    finally:
        stop_nexus_proc(proc)
        reader.join(timeout=2)
    if proc.returncode != 0:
        raise RuntimeError(f"{prefix} exited with code {proc.returncode}: {output.decode(errors='replace')}")
    if sample_dir:
        check_process(sample_dir, prefix, proc.pid)


class Socks5RejectError(RuntimeError): pass

def socks5_connect(proxy_port: int, target_port: int, domain: str | None = None) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=8)
    sock.settimeout(12); sock.sendall(b"\x05\x01\x00")
    if exact(sock, 2) != b"\x05\x00": raise RuntimeError("SOCKS5 greeting rejected")
    addr = (b"\x01" + socket.inet_aton("127.0.0.1")) if domain is None else (b"\x03" + bytes([len(domain)]) + domain.encode("ascii"))
    sock.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", target_port))
    rep = exact(sock, 4)
    if rep[1] != 0:
        sock.close()
        if rep[1] == 2: raise Socks5RejectError("SOCKS5 policy reject")
        raise RuntimeError(f"SOCKS5 connect failed: {rep[1]}")
    exact(sock, 6 if rep[3] == 1 else (18 if rep[3] == 4 else exact(sock, 1)[0] + 2))
    return sock


def exercise_socks5_tcp(proxy_port: int, echo_port: int, streams: int, bytes_per_stream: int, short_conns: int) -> None:
    chunk = bytes(range(256)) * 256  # 64 KiB

    def bulk_one() -> None:
        with socks5_connect(proxy_port, echo_port) as s:
            recv_total = 0
            def reader() -> None:
                nonlocal recv_total
                while recv_total < bytes_per_stream:
                    if not (data := s.recv(65536)): raise RuntimeError(f"bulk EOF at {recv_total}/{bytes_per_stream}")
                    recv_total += len(data)
            rt = threading.Thread(target=reader); rt.start(); remaining = bytes_per_stream
            while remaining > 0:
                n = min(remaining, len(chunk)); s.sendall(chunk[:n]); remaining -= n
            s.shutdown(socket.SHUT_WR); rt.join(timeout=30)
            if rt.is_alive() or recv_total != bytes_per_stream: raise RuntimeError(f"bulk echo mismatch: {recv_total}/{bytes_per_stream}")

    def cps_worker(count: int) -> None:
        msg = b"nexus-pgo-cps-ping-0123456789abcdef"
        for _ in range(count):
            with socks5_connect(proxy_port, echo_port) as s:
                s.sendall(msg)
                if exact(s, len(msg)) != msg: raise RuntimeError("short-conn echo mismatch")

    with ThreadPoolExecutor(max_workers=streams) as pool:
        for f in [pool.submit(bulk_one) for _ in range(streams)]: f.result()
        for f in [pool.submit(cps_worker, max(1, short_conns // streams)) for _ in range(streams)]: f.result()


def exercise_socks5_udp(proxy_port: int, udp_echo_port: int, packets: int) -> None:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=8) as ctrl:
        ctrl.settimeout(8); ctrl.sendall(b"\x05\x01\x00")
        if exact(ctrl, 2) != b"\x05\x00": raise RuntimeError("SOCKS5 UDP greeting rejected")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00"); rep = exact(ctrl, 10)
        if rep[1] != 0: raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {rep[1]}")
        relay_port, hdr = struct.unpack("!H", rep[8:10])[0], b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp_echo_port)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(5)
            for i in range(packets):
                size = (48, 200, 512, 1000, 1160)[i % 5]
                pkt = hdr + i.to_bytes(4, "big") + b"x" * (size - 4)
                udp.sendto(pkt, ("127.0.0.1", relay_port))
                if udp.recvfrom(65535)[0] != pkt: raise RuntimeError("SOCKS5 UDP echo mismatch")


def exercise_dns_and_rules(dns_port: int, proxy_port: int, echo_port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.3)
        probe = build_dns_query(999, "h0.pgo-train.invalid")
        for _ in range(10):
            s.sendto(probe, ("127.0.0.1", dns_port))
            try:
                ans, _ = s.recvfrom(4096)
                if len(ans) >= 16 and ans[:2] == probe[:2] and ans[-4:] == b"\x7f\x00\x00\x01": break
            except TimeoutError:
                continue
        else:
            raise RuntimeError("DNS listener readiness timeout")
        s.settimeout(2)
        for r in range(6):
            for i in range(20):
                q = build_dns_query(1000 + r * 20 + i, f"h{i}.pgo-train.invalid"); s.sendto(q, ("127.0.0.1", dns_port)); ans, _ = s.recvfrom(4096)
                if len(ans) < 16 or ans[:2] != q[:2] or ans[-4:] != b"\x7f\x00\x00\x01": raise RuntimeError("DNS proxy response mismatch")
    msg = b"nexus-pgo-domain-rule"
    for i in range(16):
        with socks5_connect(proxy_port, echo_port, domain=f"h{i}.pgo-train.invalid") as s:
            s.sendall(msg)
            if exact(s, len(msg)) != msg: raise RuntimeError("domain-routed echo mismatch")
    blocked = False
    try:
        with socks5_connect(proxy_port, echo_port, domain="r0.pgo-block.invalid"): pass
    except Socks5RejectError: blocked = True
    if not blocked: raise RuntimeError("expected reject rule to block domain")


def exercise_mixed(proxy_port: int, dns_port: int, echo: LoopbackEchoServer,
                   control_port: int | None, token: str) -> None:
    # Retain a live stream through both load phases. Change the network between
    # bursts so cancellation of an in-flight DNS/UDP request cannot skew the run.
    with socks5_connect(proxy_port, echo.tcp_port) as stream, ThreadPoolExecutor(max_workers=3) as pool:
        for phase in range(2):
            tasks = [
                pool.submit(exercise_dns_and_rules, dns_port, proxy_port, echo.tcp_port),
                pool.submit(exercise_socks5_tcp, proxy_port, echo.tcp_port, 4, 2 * 1024 * 1024, 100),
                pool.submit(exercise_socks5_udp, proxy_port, echo.udp_port, 96),
            ]
            for i in range(96):
                payload = bytes([phase, i]) * (16, 128, 512, 2048, 8192)[i % 5]
                stream.sendall(payload)
                if exact(stream, len(payload)) != payload:
                    raise RuntimeError("persistent mixed TCP stream mismatch")
            for task in tasks:
                task.result()
            if phase == 0 and control_port:
                with contextlib.closing(HTTPConnection("127.0.0.1", control_port, timeout=8)) as control:
                    control.request("POST", "/v1/network-change", b"{}", {
                        "Authorization": f"Bearer {token}", "Content-Type": "application/json",
                    })
                    response = control.getresponse()
                    if response.status != 200 or json.loads(response.read()).get("accepted") is not True:
                        raise RuntimeError("network change was not accepted")
                print("  [train] Network change accepted, resuming on the same TCP stream", flush=True)


def exercise_http_proxy(proxy_port: int, http_port: int, echo_port: int) -> None:
    def forward_worker(count: int) -> None:
        req = f"GET http://127.0.0.1:{http_port}/pgo HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n".encode()
        for _ in range(count):
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=8) as s:
                s.settimeout(8); s.sendall(req); out = bytearray()
                while part := s.recv(16384): out.extend(part)
                if not out.startswith(b"HTTP/1.1 200 OK") or b"nexus-pgo-http-ok" not in out: raise RuntimeError("HTTP forward response mismatch")
    def connect_worker(count: int, payload_bytes: int) -> None:
        req, data = f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode(), b"H" * payload_bytes
        for _ in range(count):
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=8) as s:
                s.settimeout(10); s.sendall(req); hdr = bytearray()
                while b"\r\n\r\n" not in hdr: hdr.extend(exact(s, 1))
                if not hdr.startswith(b"HTTP/1.1 200"): raise RuntimeError(f"HTTP CONNECT failed: {hdr!r}")
                s.sendall(data)
                if exact(s, len(data)) != data: raise RuntimeError("HTTP CONNECT echo mismatch")

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(forward_worker, 30) for _ in range(4)] + [pool.submit(connect_worker, 20, 4096) for _ in range(4)] + [pool.submit(connect_worker, 2, 1024 * 1024) for _ in range(2)]
        for f in futs: f.result()


def kdl_str(value: object) -> str:
    esc = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    out = ['"']
    for ch in str(value):
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF: raise ValueError(f"lone surrogate U+{code:04X} is not valid in KDL strings")
        if ch in esc: out.append(esc[ch])
        elif code <= 0x1F or 0x7F <= code <= 0x9F or code in (0x200E, 0x200F, 0x2028, 0x2029, 0xFEFF) or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            out.append(f"\\u{{{code:04x}}}")
        else: out.append(ch)
    return "".join(out) + '"'

def find_openssl() -> str | None:
    if found := shutil.which("openssl"): return found
    if os.name == "nt":
        for cand in (r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"):
            if Path(cand).is_file(): return cand
    return None

def generate_selfsigned_pem(openssl_bin: str, cert_path: Path, key_path: Path) -> None:
    subprocess.run([openssl_bin, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", str(key_path), "-out", str(cert_path)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    chmod_0600(key_path)


def run_tunnel_pair(binary: Path, server: Path, profraw_dir: Path | None, root: Path, tag: str, label: str, kind: int,
                    echo: LoopbackEchoServer, streams: int, mb: int, cps: int, udp_pkts: int,
                    mk_in, mk_out, dual_port: bool = False, srv_workers: int = 2) -> None:
    sp = reserve_port(kind, dual=dual_port)
    cp = reserve_port(socket.SOCK_STREAM, exclude=(sp,))
    sc, cc = root / f"{tag}-srv.kdl", root / f"{tag}-cli.kdl"
    sc.write_text(f'schema-version 1\nrole "server"\nworkers {srv_workers}\ninbounds {{\n  {mk_in(sp)}\n}}\noutbounds {{ outbound "direct" type="direct"; }}\nrouting {{ final "direct"; }}\n', encoding="utf-8")
    cc.write_text(f'schema-version 1\nrole "client"\nworkers 2\ninbounds {{\n  inbound "local" type="socks5" {{ listen host="127.0.0.1" port={cp}; authentication "none"; }}\n}}\noutbounds {{\n  outbound "direct" type="direct"\n  {mk_out(sp)}\n}}\nrouting {{ final "edge"; }}\n', encoding="utf-8")
    print(f"  [train] Phase {label} TCP bulk + CPS + UDP...", flush=True)
    with run_nexus(server, sc, profraw_dir if server == binary else None), run_nexus(binary, cc, profraw_dir):
        with ThreadPoolExecutor(max_workers=1) as pool:
            udp = pool.submit(exercise_socks5_udp, cp, echo.udp_port, udp_pkts)
            exercise_socks5_tcp(cp, echo.tcp_port, streams=streams, bytes_per_stream=mb * 1024 * 1024, short_conns=cps)
            udp.result()
        # Train sustained receive and flow-control paths without a matching upload.
        with socks5_connect(cp, echo.download_port) as stream:
            stream.sendall(b"D")
            for i in range(128):
                if exact(stream, 65536) != bytes([i]) * 65536:
                    raise RuntimeError(f"{tag}: download mismatch in block {i}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Path to Nexus binary (usually PGO Stage 1)")
    parser.add_argument("--profraw-dir", type=Path, required=True, help="Directory for LLVM .profraw output")
    parser.add_argument("--client-only", action="store_true", help="Train an outbound-only core")
    parser.add_argument("--server-binary", type=Path, help="Full Nexus peer for client-only protocol training")
    parser.add_argument("--require-backend", choices=("epoll", "io_uring"), help="Reject a fallback during paired Linux training")
    parser.add_argument("--allow-empty-profraw", action="store_true", help="Smoke test without collecting profiles")
    args = parser.parse_args()
    binary, profraw_dir = args.binary.resolve(strict=True), args.profraw_dir.resolve()
    profraw_dir.mkdir(parents=True, exist_ok=True)
    if any(profraw_dir.glob("*.profraw")):
        parser.error("use a fresh --profraw-dir to avoid merging stale samples")
    server = args.server_binary.resolve(strict=True) if args.server_binary else None
    samples = None if args.allow_empty_profraw else profraw_dir
    with tempfile.TemporaryDirectory(prefix="nexus-pgo-train-") as tmp_str, LoopbackEchoServer() as echo:
        root = Path(tmp_str)
        cli_env = os.environ.copy()
        cli_env["LLVM_PROFILE_FILE"] = str(root / "cli-%m.profraw")
        ver = json.loads(subprocess.check_output([str(binary), "--version", "--json"], env=cli_env))
        if args.require_backend and ver.get("backend") != args.require_backend:
            parser.error(f"expected {args.require_backend} for training, got {ver.get('backend')}")
        print(f"  [train] Backend: {ver.get('backend')}", flush=True)
        if not (args.client_only or "client-only" in ver.get("features", [])):
            if server:
                parser.error("--server-binary is only for client-only builds")
            server = binary
        openssl_bin = find_openssl()
        if server and not openssl_bin:
            parser.error("OpenSSL is required for local TLS and QUIC training")
        socks_port = reserve_port(socket.SOCK_STREAM)
        dns_listen_port = reserve_port(socket.SOCK_STREAM, exclude=(socks_port,), dual=True)
        http_proxy_port = reserve_port(socket.SOCK_STREAM, exclude=(socks_port, dns_listen_port))
        rs_path = root / "pgo-rules.kdl"
        rs_lines = ['schema-version 2', 'kind "predicate"'] + [f'rule type="domain-suffix" value="r{i}.pgo-block.invalid"' for i in range(64)] + [f'rule type="ip-cidr" value="198.18.{i}.0/24"' for i in range(64)]
        rs_path.write_text("\n".join(rs_lines) + "\n", encoding="utf-8")
        socks_cfg, http_cfg = root / "socks5.kdl", root / "http.kdl"
        control_port, token, control_cfg = None, "", ""
        if "control-http" in ver.get("features", []):
            control_port = reserve_port(socket.SOCK_STREAM, exclude=(socks_port, dns_listen_port, http_proxy_port))
            token = secrets.token_urlsafe(32)
            token_file = root / "control.token"
            token_file.write_text(token, encoding="ascii")
            chmod_0600(token_file)
            control_cfg = f'control http-listen="127.0.0.1:{control_port}" bearer-token-file={kdl_str(token_file)}\n'
        socks_cfg.write_text(
            f'schema-version 1\nrole "client"\nworkers 2\n{control_cfg}inbounds {{\n  socks5 "local" {{ listen host="127.0.0.1" port={socks_port}; authentication "none"; }}\n}}\noutbounds {{ direct "direct"; block "reject"; }}\ndns {{\n  listen host="127.0.0.1" port={dns_listen_port}\n  servers {{ udp "up" host="127.0.0.1" port={echo.dns_port}; }}\n  strategy "ipv4_only"\n  final "up"\n}}\nrouting {{\n  rulesets {{ blk path={kdl_str(rs_path)} format="kdl"; }}\n  rules {{ - rule-set "blk" to="reject"; }}\n  final "direct"\n}}\n',
            encoding="utf-8",
        )
        http_cfg.write_text(
            f'schema-version 1\nrole "client"\nworkers 2\ninbounds {{\n  http "local" {{ listen host="127.0.0.1" port={http_proxy_port}; authentication "none"; }}\n}}\noutbounds {{ direct "direct"; block "reject"; }}\nrouting {{ final "direct"; }}\n',
            encoding="utf-8",
        )
        subprocess.run([str(binary), "check", "--config", str(socks_cfg)], check=True, env=cli_env, stdout=subprocess.DEVNULL)
        uid = subprocess.check_output([str(binary), "generate", "uuid"], text=True, encoding="utf-8", env=cli_env).strip()
        print("  [train] Phase 1/7: Mixed SOCKS5 TCP + CPS + UDP + DNS + ruleset...", flush=True)
        with run_nexus(binary, socks_cfg, samples):
            exercise_mixed(socks_port, dns_listen_port, echo, control_port, token)
        print("  [train] Phase 2/7: HTTP forward + CONNECT...", flush=True)
        with run_nexus(binary, http_cfg, samples):
            exercise_http_proxy(http_proxy_port, echo.http_port, echo.tcp_port)

        if server:
            for tag, method, key_size, bulk_mb, udp_opt in (("ss-16", "2022-blake3-aes-128-gcm", 16, 4, 'udp-mode "native";'), ("ss-32-uot", "2022-blake3-chacha20-poly1305", 32, 2, 'udp-over-tcp "v2";'), ("ss-32-udp", "2022-blake3-chacha20-poly1305", 32, 1, 'udp-mode "native";')):
                ss_key = subprocess.check_output([str(binary), "generate", "ss2022-key", str(key_size)], text=True, encoding="utf-8", env=cli_env).strip()
                kf = root / f"{tag}.key"
                kf.write_text(ss_key + "\n", encoding="utf-8")
                chmod_0600(kf)
                run_tunnel_pair(
                    binary, server, samples, root, tag, f"3/7: SS-2022 ({method} {tag})", socket.SOCK_STREAM, echo, 4 if bulk_mb > 1 else 2, bulk_mb, 120 if bulk_mb > 1 else 40, 96,
                    lambda sp, m=method, p=kf: f'shadowsocks "ss" {{ listen host="127.0.0.1" port={sp}; method {kdl_str(m)}; key-file {kdl_str(p)}; }}',
                    lambda sp, m=method, p=kf, u=udp_opt: f'outbound "edge" type="shadowsocks" {{ server host="127.0.0.1" port={sp}; method {kdl_str(m)}; key-file {kdl_str(p)}; {u} }}',
                    dual_port=True,
                )
            cert_path, key_path, pw_file, uid_file = root / "pgo.crt", root / "pgo.key", root / "pgo.pw", root / "pgo.uuid"
            generate_selfsigned_pem(openssl_bin, cert_path, key_path)
            pw_file.write_text(f"{secrets.token_urlsafe(18)}\n", encoding="utf-8")
            uid_file.write_text(f"{uid}\n", encoding="utf-8")
            chmod_0600(pw_file); chmod_0600(uid_file)
            tls_srv = f'tls {{ certificate-file {kdl_str(cert_path)}; private-key-file {kdl_str(key_path)}; }}'
            tls_cli = f'tls {{ server-name "localhost"; ca-file {kdl_str(cert_path)}; verify #true; }}'
            for tag, label, kind, st, mb, cps, up, mi, mo in (
                ("vl", "4/7: VLESS+TLS", socket.SOCK_STREAM, 4, 4, 100, 96,
                 lambda sp: f'vless "edge" {{ listen host="127.0.0.1" port={sp}; authentication {{ user "pgo" uuid-file={kdl_str(uid_file)}; }}; {tls_srv}; }}',
                 lambda sp: f'vless "edge" {{ server host="127.0.0.1" port={sp}; authentication {{ uuid-file {kdl_str(uid_file)}; }}; {tls_cli}; }}'),
                ("tr", "5/7: Trojan+TLS", socket.SOCK_STREAM, 2, 2, 60, 64,
                 lambda sp: f'trojan "edge" {{ listen host="127.0.0.1" port={sp}; authentication {{ user "pgo" password-file={kdl_str(pw_file)}; }}; {tls_srv}; }}',
                 lambda sp: f'trojan "edge" {{ server host="127.0.0.1" port={sp}; authentication {{ password-file {kdl_str(pw_file)}; }}; {tls_cli}; }}'),
                ("hy2", "6/7: Hysteria2 QUIC", socket.SOCK_DGRAM, 4, 4, 120, 128,
                 lambda sp: f'inbound "edge" type="hysteria2" {{ listen host="127.0.0.1" port={sp}; authentication {{ user "pgo" password-file={kdl_str(pw_file)}; }}; {tls_srv}; }}',
                 lambda sp: f'outbound "edge" type="hysteria2" {{ server host="127.0.0.1" port={sp}; udp-fragment #false; authentication {{ password-file {kdl_str(pw_file)}; }}; {tls_cli}; }}'),
                ("tuic", "7/7: TUIC v5 QUIC", socket.SOCK_DGRAM, 4, 4, 120, 128,
                 lambda sp: f'inbound "edge" type="tuic" {{ listen host="127.0.0.1" port={sp}; congestion-control "bbr"; authentication {{ user "pgo" uuid-file={kdl_str(uid_file)} password-file={kdl_str(pw_file)}; }}; {tls_srv}; }}',
                 lambda sp: f'outbound "edge" type="tuic" {{ server host="127.0.0.1" port={sp}; congestion-control "bbr"; authentication {{ uuid-file {kdl_str(uid_file)}; password-file {kdl_str(pw_file)}; }}; {tls_cli}; }}'),
            ):
                run_tunnel_pair(binary, server, samples, root, tag, label, kind, echo, st, mb, cps, up, mi, mo, srv_workers=1 if (tag == "tuic" or (tag == "hy2" and sys.platform != "linux")) else 2)
        else:
            print("  [train] Phases 3-7 skipped (client-only binary has no server inbounds)", flush=True)

    profraws = [p for p in sorted(profraw_dir.glob("*.profraw")) if p.stat().st_size > 0]
    expected = 2 + (0 if not server else 14 if server == binary else 7)
    if samples and len(profraws) < expected:
        print(f"error: expected at least {expected} profiles in {profraw_dir}", file=sys.stderr)
        return 1
    print(f"  [train] Complete ({expected} target processes, {len(profraws)} profiles)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
