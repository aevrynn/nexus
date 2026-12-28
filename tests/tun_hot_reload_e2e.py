#!/usr/bin/env python3
"""Linux IPv4 TUN route and DNS reloads, plus strict routing with loopback listeners."""
import asyncio
import json
import os
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path

from control_sse_probe_e2e import http_req, wait_operation
from e2e_harness import (
    DnsPeer, bind_same_port, echo_pair, enter_test_network, exact, ip, isolated_network, line, listener_ports,
    make_cert, nexus_process, peer_network, process, question, reload_signal, serve_local, socks5_connect,
    tcp_responder, wire_name,
)


def dns_query_a(host: str, port: int, domain: str) -> str:
    qid = 0x4242
    req = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + wire_name(domain) + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        s.sendto(req, (host, port))
        resp, _ = s.recvfrom(4096)
    assert len(resp) >= 16 and struct.unpack("!H", resp[:2])[0] == qid, resp.hex()
    assert struct.unpack("!H", resp[6:8])[0] >= 1, f"no A answer in {resp.hex()}"
    return socket.inet_ntoa(resp[-4:])


async def http_post_reload(port: int) -> dict:
    code, _, body = await asyncio.to_thread(http_req, port, "POST", "/v1/reload")
    assert code == 202, (code, body)
    return await wait_operation(port, json.loads(body)["operation_id"], "reload")


def http_connect_echo(proxy_port: int, ip_str: str, target_port: int, payload: bytes) -> None:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
        s.settimeout(5)
        req = f"CONNECT {ip_str}:{target_port} HTTP/1.1\r\nHost: {ip_str}:{target_port}\r\n\r\n".encode()
        s.sendall(req)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(1024)
            assert chunk, "HTTP CONNECT closed before headers"
            buf.extend(chunk)
        assert buf.startswith(b"HTTP/1.1 200"), bytes(buf)
        s.sendall(payload)
        assert exact(s, len(payload)) == payload


def ipv4_only_index(dev: str) -> int:
    mode = Path("/proc/sys/net/ipv6/conf") / dev / "addr_gen_mode"
    if mode.exists():
        assert mode.read_text().strip() == "1", f"IPv6 address generation enabled on {dev}"
    assert not ip("-6", "address", "show", "dev", dev).strip(), dev
    assert not ip("-6", "route", "show", "dev", dev).strip(), dev
    return socket.if_nametoindex(dev)


def test_inline_routing_hot_reload(binary: str, root: Path) -> None:
    address = "198.51.100.10"
    dest = address + "/32"
    ip("addr", "add", dest, "dev", "lo")
    ip("route", "add", "local", dest, "dev", "lo", "table", "100", "src", "127.0.0.1")
    ip("rule", "del", "priority", "0")
    ip("rule", "add", "priority", "1", "fwmark", "43", "lookup", "100")
    ip("rule", "add", "priority", "2", "to", dest, "table", "main")
    ip("rule", "add", "priority", "3", "lookup", "local")

    config = root / "inline-reload.kdl"

    def write_cfg(rule_line: str) -> None:
        config.write_text(f'''
inbounds {{
  inbound "tun-in" type="tun" {{
    interface-name "nx-reload"
    inet4-address "10.91.0.1/30"
    socket-mark 43
    udp-mapping "address-port-dependent"
  }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "block" type="block"
}}
routing {{
  rules udp=#true {{
    {rule_line}
    - final "direct"
  }}
}}
''')

    write_cfg('- ip-cidr "203.0.113.0/24" to="block"')
    with nexus_process(binary, config, ready=b"TUN listening") as proxy:
        idx0 = ipv4_only_index("nx-reload")
        ip("route", "add", dest, "dev", "nx-reload", "src", "10.91.0.1")
        with echo_pair(address) as (tcp_port, udp_port):
            target = (address, udp_port)
            with socket.create_connection((address, tcp_port), timeout=4) as stream, \
                 socket.socket(type=socket.SOCK_DGRAM) as prev_udp, socket.socket(type=socket.SOCK_DGRAM) as fresh_udp:
                prev_udp.settimeout(3)
                prev_udp.sendto(b"before", target)
                assert prev_udp.recvfrom(4096) == (b"before", target)
                stream.sendall(b"before")
                assert exact(stream, 6) == b"before"

                write_cfg(f'- ip-cidr "{dest}" to="block"')
                assert reload_signal(proxy) is None
                assert ipv4_only_index("nx-reload") == idx0, "TUN device was recreated on inline route reload"

                # Established TCP keeps its route. Each UDP flow must invalidate the old route cache.
                stream.sendall(b"preserved")
                assert exact(stream, 9) == b"preserved"

                for client in (prev_udp, fresh_udp):
                    client.sendto(b"blocked", target)
                assert not select.select([prev_udp, fresh_udp], [], [], 0.35)[0], "UDP used a stale route"
                try:
                    with socket.create_connection((address, tcp_port), timeout=2) as fresh_tcp:
                        fresh_tcp.sendall(b"blocked")
                        assert fresh_tcp.recv(32) == b""
                except (ConnectionRefusedError, ConnectionResetError):
                    pass

                write_cfg(f'- ip-cidr "{dest}" to="direct"')
                assert reload_signal(proxy) is None
                assert ipv4_only_index("nx-reload") == idx0, "TUN device was recreated on second inline route reload"
                fresh_udp.settimeout(3)
                for client in (prev_udp, fresh_udp):
                    client.sendto(b"restored", target)
                    assert client.recvfrom(4096) == (b"restored", target)
                with socket.create_connection((address, tcp_port), timeout=4) as reopened:
                    reopened.sendall(b"unblocked")
                    assert exact(reopened, 9) == b"unblocked"
    print("PASS TUN reload preserved TCP and ifindex, and refreshed both UDP routes")


def test_live_dns_swap(binary: str, root: Path, dns_a: DnsPeer, dns_b: DnsPeer, listen_host: str) -> None:
    ip_a, ip_b, dns_vip = "198.51.100.11", "198.51.100.12", "198.51.100.85"
    for addr in (ip_a, ip_b):
        ip("addr", "add", addr + "/32", "dev", "lo")
        ip("route", "add", "local", addr + "/32", "dev", "lo", "table", "101", "src", "127.0.0.1")
    ip("rule", "del", "priority", "0")
    ip("rule", "add", "priority", "1", "fwmark", "44", "lookup", "101")
    ip("rule", "add", "priority", "2", "to", dns_vip + "/32", "table", "main")
    ip("rule", "add", "priority", "3", "lookup", "local")

    dns_a.ipv4_answer, dns_b.ipv4_answer = ip_a, ip_b
    for peer in (dns_a, dns_b):
        peer.no_data.add(("live.test", 28))
    def send_tag(listener):
        with listener.accept()[0] as conn:
            conn.sendall(b"PEER_A" if listener.getsockname()[0] == ip_a else b"PEER_B")

    ctl_port, mixed_port, dns_listen = listener_ports(2, tcp_udp=True)
    config = root / "tun-dns-live.kdl"

    def write_cfg(upstream_port: int) -> None:
        config.write_text(f'''
control http-listen="127.0.0.1:{ctl_port}"
inbounds {{
  inbound "mixed-in" type="mixed" {{
    listen host="127.0.0.1" port={mixed_port}
    authentication "none"
  }}
  inbound "tun-in" type="tun" {{
    interface-name "nx-dns-live"
    inet4-address "10.92.0.1/30"
    socket-mark 44
    udp-mapping "address-port-dependent"
  }}
}}
outbounds {{
  outbound "direct" type="direct"
}}
dns {{
  listen host="{listen_host}" port={dns_listen}
  servers {{
    server "up" type="udp" host="127.0.0.1" port={upstream_port}
  }}
  final "up"
}}
routing {{
  rules udp=#true {{
    - action="hijack-dns" {{ ip-cidr "{dns_vip}/32"; port 53; }}
    - final "direct"
  }}
}}
''')

    write_cfg(dns_a.port)
    common_port, peers = bind_same_port([(socket.AF_INET, socket.SOCK_STREAM, addr) for addr in (ip_a, ip_b)])
    with (serve_local(peers, send_tag),
          nexus_process(binary, config, ready=(b"Mixed listening", b"TUN listening on nx-dns-live"))):
        idx0 = ipv4_only_index("nx-dns-live")
        ip("route", "add", dns_vip + "/32", "dev", "nx-dns-live", "src", "10.92.0.1")

        assert dns_query_a(dns_vip, 53, "live.test") == ip_a
        assert dns_query_a(listen_host, dns_listen, "live.test") == ip_a
        with socks5_connect(mixed_port, "live.test", common_port) as s:
            assert exact(s, 6) == b"PEER_A"

        write_cfg(dns_b.port)
        result = asyncio.run(http_post_reload(ctl_port))
        assert result["state"] == "succeeded", result
        assert ipv4_only_index("nx-dns-live") == idx0, "TUN device was recreated on live DNS swap"

        assert dns_query_a(dns_vip, 53, "live.test") == ip_b
        assert dns_query_a(listen_host, dns_listen, "live.test") == ip_b
        with socks5_connect(mixed_port, "live.test", common_port) as s:
            assert exact(s, 6) == b"PEER_B"
    print(f"PASS TUN DNS swap preserved the interface with listener on {listen_host}")


def test_tun_dns_detour(binary: str, root: Path) -> None:
    cert, key = make_cert(root)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    user, credential = uuid.uuid4(), root / "tun-detour.uuid"
    credential.write_text(f"{user}\n")
    credential.chmod(0o600)
    config = root / "tun-detour.kdl"
    expired, reset = threading.Event(), threading.Event()

    def proxy(conn):
        with tls.wrap_socket(conn, server_side=True) as stream:
            assert exact(stream, 18) == b"\0" + user.bytes + b"\0"
            assert exact(stream, 8) == struct.pack("!BHB4s", 2, direct.port, 1, socket.inet_aton("127.0.0.1"))
            requests, ids = [], set()
            connections.append(requests)
            while True:
                try:
                    header = stream.recv(1)
                except (ConnectionResetError, ssl.SSLEOFError):
                    break
                if not header:
                    break
                packet = exact(stream, int.from_bytes(header + exact(stream, 1), "big"))
                name, kind, end = question(packet)
                assert kind == 1 and packet[:2] not in ids
                ids.add(packet[:2])
                requests.append(name)
                reply = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:end]
                reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.77")
                prefix = b"\0\0" if len(requests) == 1 else b""
                stream.sendall(prefix + struct.pack("!H", len(reply)) + reply)
            if requests and requests[-1] == "idle.test":
                expired.set()
            if requests and requests[-1] == "fresh.test":
                reset.set()

    # No standalone DNS listener. All queries enter the TUN hijack rule.
    for limit in (0, 3):
        connections = []
        with DnsPeer() as direct, tcp_responder(proxy) as port:
            control, = listener_ports(1)
            config.write_text(f'''
workers 1
sessions-per-listener {limit}
control http-listen="127.0.0.1:{control}"
inbounds {{
  inbound "tun" type="tun" {{
    interface-name "nx-detour"
    inet4-address "10.93.0.1/30"
    udp-idle-ms 3000
    socket-mark 44
  }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "block" type="block"
  outbound "via" type="vless" {{
    server host="127.0.0.1" port={port}
    authentication {{ uuid-file "{credential}"; }}
    packet-encoding "fixed"
    tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
  }}
}}
dns {{
  servers {{ server "stub" type="udp" host="127.0.0.1" port={direct.port} detour="via"; }}
  final "stub"
}}
routing {{
  rules udp=#true {{
    - action="hijack-dns" {{ ip-cidr "10.93.0.2/32"; port 53; }}
    - ip-cidr "203.0.113.1/32" to="block"
    - final "direct"
  }}
}}
''')
            with nexus_process(binary, config, ready=b"TUN listening on nx-detour"):
                # Let the supervisor consume the topology change from TUN creation.
                assert http_req(control, "GET", "/v1/diagnostics")[0] == 200
                for name in ("first.test", "next.test"):
                    assert dns_query_a("10.93.0.2", 53, name) == "192.0.2.77"
                if limit:
                    assert connections == [["first.test"], ["next.test"]], connections
                else:
                    assert connections == [["first.test", "next.test"]], connections
                    config.write_text(config.read_text().replace("203.0.113.1", "203.0.113.2"))
                    result = asyncio.run(http_post_reload(control))
                    assert result["state"] == "succeeded", result
                    for name in ("after.test", "idle.test"):
                        assert dns_query_a("10.93.0.2", 53, name) == "192.0.2.77"
                    assert connections[-1] == ["after.test", "idle.test"], connections
                    assert expired.wait(4.5), "idle TUN DNS session survived its UDP idle budget"
                    assert dns_query_a("10.93.0.2", 53, "fresh.test") == "192.0.2.77"
                    assert connections[-1] == ["fresh.test"], connections
                    assert http_req(control, "POST", "/v1/network-change", body="{}")[0] == 200
                    assert reset.wait(2), "network reset did not retire idle TUN DNS"
                    assert dns_query_a("10.93.0.2", 53, "reset.test") == "192.0.2.77"
                    assert connections[-1] == ["reset.test"], connections
            assert not direct.queries, direct.queries
    print("PASS TUN DNS detour reuse, quota isolation, reload and idle expiry")


def test_strict_route_loopback_coexistence(binary: str, root: Path) -> None:
    def validate_kdl(name: str, text: str) -> subprocess.CompletedProcess:
        p = root / name
        p.write_text(text)
        return subprocess.run([binary, "check", "--config", str(p)], capture_output=True, text=True)

    good = validate_kdl("strict-good.kdl", '''
inbounds {
  inbound "mixed-in" type="mixed" { listen host="127.0.0.1" port=17890; authentication "none"; }
  inbound "socks-v6" type="socks5" { listen host="::1" port=17891; authentication "none"; }
  inbound "tun-in" type="tun" { interface-name "nx-v"; inet4-address "198.51.100.1/32"; auto-route #true; strict-route #true; }
}
outbounds {
  outbound "direct" type="direct"
}
routing { final "direct"; }
''')
    assert good.returncode == 0, good.stderr

    bad_any = validate_kdl("strict-bad-any.kdl", '''
inbounds {
  inbound "mixed-in" type="mixed" { listen host="0.0.0.0" port=17890; authentication "none"; }
  inbound "tun-in" type="tun" { interface-name "nx-v"; inet4-address "198.51.100.1/32"; auto-route #true; strict-route #true; }
}
outbounds {
  outbound "direct" type="direct"
}
routing { final "direct"; }
''')
    assert bad_any.returncode != 0 and "loopback mixed, socks5 or http" in bad_any.stderr, bad_any.stderr

    bad_two_tun = validate_kdl("strict-bad-two-tun.kdl", '''
inbounds {
  inbound "tun-a" type="tun" { interface-name "nx-a"; inet4-address "198.51.100.1/32"; auto-route #true; strict-route #true; }
  inbound "tun-b" type="tun" { interface-name "nx-b"; inet4-address "198.51.100.2/32"; }
}
outbounds {
  outbound "direct" type="direct"
}
routing { final "direct"; }
''')
    assert bad_two_tun.returncode != 0 and "loopback mixed, socks5 or http" in bad_two_tun.stderr, bad_two_tun.stderr

    with peer_network() as (peer_pid, prefix):
        ip("link", "add", "nxphys", "type", "veth", "peer", "name", "nxpeer")
        ip("link", "set", "nxpeer", "netns", str(peer_pid))
        ip("link", "set", "nxphys", "up")
        ip("link", "set", "nxpeer", "up", prefix=prefix)
        ip("address", "add", "192.0.2.1/24", "dev", "nxphys")
        ip("address", "add", "192.0.2.2/24", "dev", "nxpeer", prefix=prefix)

        mixed_port, ctl_port = listener_ports(2)
        cfg = root / "strict-coexist.kdl"
        base_cfg = f'''
control http-listen="127.0.0.1:{ctl_port}"
inbounds {{
  inbound "mixed-in" type="mixed" {{
    listen host="127.0.0.1" port={mixed_port}
    authentication "none"
  }}
  inbound "tun-in" type="tun" {{
    interface-name "nx-strict-mix"
    inet4-address "198.51.100.1/32"
    auto-route #true
    strict-route #true
  }}
}}
outbounds {{
  outbound "direct" type="direct"
}}
dns {{
  servers {{
    server "up" type="udp" host="192.0.2.2" port=53
  }}
  final "up"
}}
'''
        cfg.write_text(base_cfg + 'routing { final "direct"; }\n')
        echo_script = Path(__file__).with_name("e2e_harness.py")
        with process([*prefix, sys.executable, str(echo_script), "--echo"], stdin=subprocess.PIPE) as target:
            assert line(target) == b"ready\n"
            ready = (b"Mixed listening on 127.0.0.1:", b"TUN listening on nx-strict-mix")
            with nexus_process(binary, cfg, ready=ready):
                idx0 = ipv4_only_index("nx-strict-mix")
                # 1. TUN strict-route direct capture
                with socket.create_connection(("192.0.2.2", 18080), timeout=5) as s:
                    s.settimeout(5)
                    s.sendall(b"via-tun")
                    assert exact(s, 7) == b"via-tun"
                # 2. Loopback SOCKS5 & HTTP CONNECT coexistence (loop-free via fwmark)
                with socks5_connect(mixed_port, "192.0.2.2", 18080) as s:
                    s.sendall(b"via-socks5")
                    assert exact(s, 10) == b"via-socks5"
                http_connect_echo(mixed_port, "192.0.2.2", 18080, b"via-http-connect")
                # 3. Changing strict-route DNS hijack via reload must fail cleanly without tearing down TUN
                cfg.write_text(base_cfg + 'routing { rules udp=#true { - port 53 action="hijack-dns"; - final "direct"; }; }\n')
                result = asyncio.run(http_post_reload(ctl_port))
                assert result["state"] == "failed" and result["restart_required"], result
                assert ipv4_only_index("nx-strict-mix") == idx0
                http_connect_echo(mixed_port, "192.0.2.2", 18080, b"after-failed-reload")
    print("PASS test 3: Linux strict-route + loopback mixed coexistence & hijack guard verified")


def run_subtest(binary: str, case: str) -> None:
    enter_test_network()
    with tempfile.TemporaryDirectory(prefix=f"nexus-tun-{case}-") as tmp:
        root = Path(tmp)
        if case == "inline":
            test_inline_routing_hot_reload(binary, root)
        elif case in ("dns", "dns-tun"):
            with DnsPeer() as first, DnsPeer() as second:
                test_live_dns_swap(binary, root, first, second, "10.92.0.1" if case == "dns-tun" else "127.0.0.1")
        elif case == "dns-detour":
            test_tun_dns_detour(binary, root)
        elif case == "strict":
            test_strict_route_loopback_coexistence(binary, root)
        else:
            raise ValueError(case)


if __name__ == "__main__":
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    if "NEXUS_TEST_PARENT_NETNS" in os.environ:
        run_subtest(binary, sys.argv[2])
    else:
        for case in sys.argv[2:] or ("inline", "dns", "dns-tun", "dns-detour", "strict"):
            isolated_network(__file__, binary, case, timeout=45)
