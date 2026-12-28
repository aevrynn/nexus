"""Loopback regression for DNS queries carried through a VLESS UDP detour."""
import contextlib
import json
import socket
import ssl
import struct
import subprocess
import threading
import uuid
from pathlib import Path

from core_control_e2e import TOKEN, http_req
from e2e_harness import (DnsPeer, dns_request, exact, listener_ports, make_cert,
                         nexus_process, question, tcp_responder, tools_binary, wait_for_control_logs)


def check_setup_timeouts(nexus_bin, control, http):
    # A single blocked TLS handshake affected two queries. A short waiter
    # and a query dropped on an idle connection timed out after their writes.
    queries = {"connect": 2, "send": 0, "receive": 2}
    stages = {"other": 0, "bootstrap": 0, "tcp": 0, "fast_open": 0, "tls": 1, "protocol": 0,
              "prepare": 0, "tcp_prepare": 0, "tcp_network": 0}
    info = subprocess.check_output([tools_binary(nexus_bin), "control", control, "diagnostics"], text=True, timeout=6)
    logs = wait_for_control_logs(nexus_bin, control, "dns", "DNS detour timed out", sum(queries.values()))
    assert "event=125" in logs and "stage=connect connect=tls" in logs and "stage=receive" in logs, logs
    assert "qname=<redacted>" in logs and "stall.test" not in logs and "reuse.test" not in logs, logs
    values = dict(field.split("=", 1) for field in info.split() if "=" in field)
    headers = {"Authorization": f"Bearer {TOKEN}"}
    status, _, data = http_req(http, "GET", "/v1/diagnostics", headers)
    assert status == 200, status
    diagnostics = json.loads(data)
    assert diagnostics["dns_detour_timeouts"] == queries, diagnostics
    assert diagnostics["dns_detour_connect_timeouts"] == stages, diagnostics
    status, _, data = http_req(http, "GET", "/metrics", headers)
    assert status == 200, status
    metrics = data.decode().splitlines()
    resets = diagnostics["tun_tcp_resets"]
    assert "connect_timeout" in resets and not any(resets.values()), resets
    for reason in resets:
        assert values[f"tun-tcp-{reason}-resets"] == "0", info
        assert f'nexus_tun_tcp_resets_total{{reason="{reason}"}} 0' in metrics, metrics
    for key, metric, counts in (("", "", queries), ("connect-", "connect_", stages)):
        for stage, count in counts.items():
            assert values[f"dns-detour-{key}{stage}-timeouts"] == str(count), info
            assert f'nexus_dns_detour_{metric}timeouts_total{{stage="{stage}"}} {count}' in metrics, metrics


def test_detour_tcp_retry(nexus_bin: Path, root: Path, build_dns_query):
    cert, key = make_cert(root)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    user = uuid.uuid4()
    credential = root / "detour.uuid"
    credential.write_text(f"{user}\n")
    credential.chmod(0o600)
    commands = []
    release = threading.Event()
    stall = threading.Event()
    held = threading.Event()
    handshakes = []
    truncated_types = []
    dropped = threading.Event()
    reset_closed = threading.Event()
    control = root / "detour.sock"
    token = root / "detour-token"
    token.write_text(TOKEN)
    token.chmod(0o600)

    def reset_network():
        headers = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
        status, _, body = http_req(http, "POST", "/v1/network-change", headers, b"{}")
        assert status == 200 and json.loads(body)["accepted"], (status, body)

    def serve_reused(stream, first_id):
        # Same question and client ID, different answers. The second request
        # must ignore the duplicate even if the original waiter has left.
        used = {first_id}
        previous = b""
        for ip in ("192.0.2.43", "192.0.2.44", None):
            packet = exact(stream, int.from_bytes(exact(stream, 2), "big"))
            name, kind, end = question(packet)
            assert (name, kind) == ("reuse.test", 1)
            assert packet[:2] not in used
            used.add(packet[:2])
            if ip is None:
                # Keep the carrier open but withhold this answer. Concurrent
                # clients must be able to open a fresh connection immediately.
                blocked.enter_context(socket.socket(fileno=stream.detach()))
                dropped.set()
                return
            answer = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:end]
            answer += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
            frame = struct.pack("!H", len(answer)) + answer
            stream.sendall(previous + frame)
            previous = frame

    def proxy(conn):
        if stall.is_set():
            # TCP succeeded. Consume the ClientHello without replying and
            # wait for the last DNS waiter to close this connection.
            assert exact(conn, 1) == b"\x16"
            handshakes.append(True)
            # Keep this socket open while the listener accepts an independent
            # urgent query. The old tunnel must not carry any of its payload.
            blocked.enter_context(conn.dup())
            held.set()
            return
        with tls.wrap_socket(conn, server_side=True) as stream:
            # Fixed-peer VLESS UDP and DNS over TCP both use a two-byte length.
            assert exact(stream, 18) == b"\0" + user.bytes + b"\0"
            command, port, kind, addr = struct.unpack("!BHB4s", exact(stream, 8))
            assert (port, kind, addr) == (direct.port, 1, socket.inet_aton("127.0.0.1"))
            commands.append(command)
            packet = exact(stream, int.from_bytes(exact(stream, 2), "big"))
            name, qtype, end = question(packet)
            if name == "batch-retry.test" and command == 1:
                assert truncated_types == [qtype]
                ip = (socket.inet_aton("192.0.2.77") if qtype == 1 else
                      socket.inet_pton(socket.AF_INET6, "2001:db8::77"))
                reply = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:end]
                reply += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(ip)) + ip
                stream.sendall(b"\0\0" + struct.pack("!H", len(reply)) + reply)
                return
            if name in ("batch.test", "deadline.test", "batch-retry.test"):
                # A and AAAA are outstanding together on a single UDP tunnel.
                assert command == 2
                packets = [packet, exact(stream, int.from_bytes(exact(stream, 2), "big"))]
                assert packets[0][:2] != packets[1][:2]
                assert {question(p)[1] for p in packets} == {1, 28}
                replies = []
                for pkt in packets:
                    domain, kind, end = question(pkt)
                    assert domain == name
                    ip = (socket.inet_aton("192.0.2.77") if kind == 1 else
                          socket.inet_pton(socket.AF_INET6, "2001:db8::77"))
                    msg = pkt[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + pkt[12:end]
                    msg += b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(ip)) + ip
                    replies.append(struct.pack("!H", len(msg)) + msg)
                if name == "deadline.test":
                    # The first waiter times out. Its late answer must not
                    # complete the surviving AAAA waiter, or close its tunnel.
                    assert release.wait(4)
                    if question(packets[0])[1] == 28:
                        replies.reverse()
                    stream.sendall(b"\0\0" + replies[0] + replies[1])
                elif name == "batch-retry.test":
                    # Only the last outstanding request needs to drain before
                    # falling back. A duplicate of the retired ID is ignored.
                    _, retry_type, end = question(packets[1])
                    truncated_types.append(retry_type)
                    tc = packets[1][:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + packets[1][12:end]
                    stream.sendall(b"\0\0" + replies[0] * 2 + struct.pack("!H", len(tc)) + tc)
                else:
                    stream.sendall(b"\0\0" + replies[1] * 2 + replies[0])
                return
            assert qtype == 1 and name in ("retry.test", "recovered.test", "urgent.test", "fresh.test", "reset.test")
            if name == "retry.test" and command == 2:
                reply = packet[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + packet[12:end]
            else:
                assert command == (1 if name == "retry.test" else 2)
                reply = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:end]
                reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.42")
            stream.sendall(b"\0\0" + struct.pack("!H", len(reply)) + reply)
            if name == "recovered.test":
                serve_reused(stream, packet[:2])
            elif name == "fresh.test":
                try:
                    assert stream.recv(1) == b"", "retired connection received new data"
                except ConnectionResetError:
                    pass
                reset_closed.set()

    # Direct queries would receive a different answer and be recorded by the peer.
    with contextlib.ExitStack() as blocked, DnsPeer() as direct, tcp_responder(proxy) as proxy_port:
        socks, http, dns = listener_ports(2, tcp_udp=True)
        cfg = root / "detour-retry.kdl"
        cfg.write_text(f'''
workers 1
control socket="{control}" http-listen="127.0.0.1:{http}" bearer-token-file="{token}" metrics=#true
inbounds {{ socks5 "socks" {{ listen "127.0.0.1:{socks}"; authentication "none"; }}; }}
outbounds {{
    direct
    outbound "via" type="vless" {{
        server host="127.0.0.1" port={proxy_port}
        authentication {{ uuid-file "{credential}"; }}
        packet-encoding "fixed"
        tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
    }}
}}
dns {{
    listen host="127.0.0.1" port={dns}
    servers {{ server "stub" type="udp" host="127.0.0.1" port={direct.port} detour="via"; }}
    rules {{
        - domain="deadline.test" query-type="A" to="stub" timeout-ms=800 disable-cache=#true
        - domain="deadline.test" query-type="AAAA" to="stub" timeout-ms=4000 disable-cache=#true
        - domain="stall.test" to="stub" timeout-ms=1800 disable-cache=#true
        - domain="urgent.test" to="stub" timeout-ms=800 disable-cache=#true
        - domain="reuse.test" to="stub" timeout-ms=1800 disable-cache=#true
        - domain="fresh.test" to="stub" timeout-ms=800 disable-cache=#true
    }}
    final "stub"
}}
routing {{ final "direct"; }}
''')
        with nexus_process(nexus_bin, cfg):
            assert dns_request(dns, "retry.test") == (0, "192.0.2.42")
            for domain in ("batch.test", "batch-retry.test"):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(4)
                    for kind in (1, 28):
                        client.sendto(build_dns_query(0xABCD, domain, kind), ("127.0.0.1", dns))
                    replies = [client.recv(4096), client.recv(4096)]
                assert all(p[:2] == b"\xab\xcd" and question(p)[0] == domain for p in replies)
                answers = {question(p)[1]: p for p in replies}
                assert answers[1].endswith(socket.inet_aton("192.0.2.77"))
                assert answers[28].endswith(socket.inet_pton(socket.AF_INET6, "2001:db8::77"))
                if domain == "batch.test":
                    reset_network()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(5)
                for kind in (1, 28):
                    client.sendto(build_dns_query(kind, "deadline.test", kind), ("127.0.0.1", dns))
                try:
                    failure = client.recv(4096)
                    assert question(failure)[1] == 1 and failure[3] & 15 == 2, failure
                finally:
                    release.set()
                surviving = client.recv(4096)
                assert question(surviving)[1] == 28 and surviving.endswith(socket.inet_pton(socket.AF_INET6, "2001:db8::77"))
            info = subprocess.check_output([tools_binary(nexus_bin), "control", control, "diagnostics"], text=True, timeout=6)
            assert "dns-detour-receive-timeouts=1" in info, info
            assert "dns-detour-connect-timeouts=0" in info and "dns-detour-send-timeouts=0" in info, info
            stall.set()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(5)
                for kind in (1, 28):
                    client.sendto(build_dns_query(kind, "stall.test", kind), ("127.0.0.1", dns))
                assert held.wait(3), "did not see a TLS ClientHello"
                stall.clear()
                assert dns_request(dns, "urgent.test") == (0, "192.0.2.42")
                failures = [client.recv(4096), client.recv(4096)]
                assert {question(p)[1] for p in failures} == {1, 28} and all(p[3] & 15 == 2 for p in failures)
            assert dns_request(dns, "recovered.test") == (0, "192.0.2.42")
            for ip in ("192.0.2.43", "192.0.2.44"):
                assert dns_request(dns, "reuse.test") == (0, ip)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(4)
                client.sendto(build_dns_query(0x1234, "reuse.test", 1), ("127.0.0.1", dns))
                assert dropped.wait(3), "reuse sent the trial query on another connection"
                assert dns_request(dns, "fresh.test") == (0, "192.0.2.42")
                failure = client.recv(4096)
                assert failure[:2] == b"\x12\x34" and failure[3] & 15 == 2, failure
            reset_network()
            assert reset_closed.wait(3), "network change left an idle tunnel registered"
            assert dns_request(dns, "reset.test") == (0, "192.0.2.42")
            check_setup_timeouts(nexus_bin, control, http)
    assert handshakes == [True], handshakes
    assert commands == [2, 1, 2, 2, 1, 2, 2, 2, 2, 2], commands
    assert not direct.queries, direct.queries
    print("DNS VLESS truncation, concurrent deadlines, TLS timeout attribution and recovery PASSED", flush=True)
