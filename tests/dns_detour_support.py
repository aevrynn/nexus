"""Loopback regression for DNS queries carried through a VLESS UDP detour."""
import socket
import ssl
import struct
import subprocess
import threading
import uuid
from pathlib import Path

from e2e_harness import DnsPeer, dns_request, exact, listener_ports, make_cert, nexus_process, question, tcp_responder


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
    control = root / "detour.sock"

    def proxy(conn):
        with tls.wrap_socket(conn, server_side=True) as stream:
            # Fixed-peer VLESS UDP and DNS over TCP both use a two-byte length.
            assert exact(stream, 18) == b"\0" + user.bytes + b"\0"
            command, port, kind, addr = struct.unpack("!BHB4s", exact(stream, 8))
            assert (port, kind, addr) == (direct.port, 1, socket.inet_aton("127.0.0.1"))
            commands.append(command)
            packet = exact(stream, int.from_bytes(exact(stream, 2), "big"))
            name, qtype, end = question(packet)
            if name in ("batch.test", "deadline.test"):
                # A and AAAA are outstanding together. Return the second reply
                # first, followed by its duplicate and then the first answer.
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
                else:
                    stream.sendall(b"\0\0" + replies[1] * 2 + replies[0])
                return
            assert (name, qtype) == ("retry.test", 1)
            if command == 2:
                reply = packet[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + packet[12:end]
            else:
                assert command == 1
                reply = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:end]
                reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.42")
            stream.sendall(b"\0\0" + struct.pack("!H", len(reply)) + reply)

    # Direct queries would receive a different answer and be recorded by the peer.
    with DnsPeer() as direct, tcp_responder(proxy) as proxy_port:
        socks, dns = listener_ports(1, tcp_udp=True)
        cfg = root / "detour-retry.kdl"
        cfg.write_text(f'''schema-version 1
role "client"
workers 1
control socket="{control}"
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
        - domain="deadline.test" query-type="A" server="stub" timeout-ms=800 disable-cache=#true
        - domain="deadline.test" query-type="AAAA" server="stub" timeout-ms=4000 disable-cache=#true
    }}
    final "stub"
}}
routing {{ final "direct"; }}
''')
        with nexus_process(nexus_bin, cfg):
            assert dns_request(dns, "retry.test") == (0, "192.0.2.42")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(4)
                for kind in (1, 28):
                    client.sendto(build_dns_query(0xABCD, "batch.test", kind), ("127.0.0.1", dns))
                replies = [client.recv(4096), client.recv(4096)]
            assert all(p[:2] == b"\xab\xcd" for p in replies)
            answers = {question(p)[1]: p for p in replies}
            assert answers[1].endswith(socket.inet_aton("192.0.2.77"))
            assert answers[28].endswith(socket.inet_pton(socket.AF_INET6, "2001:db8::77"))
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
            info = subprocess.check_output([nexus_bin, "control", control, "diagnostics"], text=True, timeout=6)
            assert "dns-detour-receive-timeouts=1" in info, info
            assert "dns-detour-connect-timeouts=0" in info and "dns-detour-send-timeouts=0" in info, info
    assert commands == [2, 1, 2, 2], commands
    assert not direct.queries, direct.queries
    print("DNS VLESS truncation fallback, multiplexed UDP replies and individual deadlines PASSED", flush=True)
