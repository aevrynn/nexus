#!/usr/bin/env python3
"""Linux IPv4 TUN route and DNS reloads, plus strict routing with loopback listeners."""
import asyncio
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from control_sse_probe_e2e import http_req, socks5_connect, wait_operation
from e2e_harness import (
    DnsPeer, enter_test_network, exact, free_port, ip, isolated_network, line, listener_ports,
    process, reload_signal, wire_name,
)
from tun_inbound_e2e import start_tcp_echo, start_udp_echo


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


def socks5_connect_domain(proxy_port: int, domain: str, target_port: int) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.settimeout(5)
    s.sendall(b"\x05\x01\x00")
    assert exact(s, 2) == b"\x05\x00"
    enc = domain.encode("ascii")
    s.sendall(bytes([5, 1, 0, 3, len(enc)]) + enc + struct.pack("!H", target_port))
    hdr = exact(s, 4)
    assert hdr[:2] == b"\x05\x00", hdr
    if hdr[3] == 1:
        exact(s, 6)
    elif hdr[3] == 4:
        exact(s, 18)
    else:
        n = exact(s, 1)[0]
        exact(s, n + 2)
    return s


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
        config.write_text(f'''schema-version 1
role "client"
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
    with subprocess.Popen(["stdbuf", "-oL", binary, "run", "--config", str(config)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as proxy:
        servers = []
        try:
            assert select.select([proxy.stdout], [], [], 6)[0] and b"TUN listening" in proxy.stdout.readline()
            idx0 = ipv4_only_index("nx-reload")
            ip("route", "add", dest, "dev", "nx-reload", "src", "10.91.0.1")
            tcp, tcp_port, tcp_stop = start_tcp_echo(address)
            udp, udp_port, udp_stop = start_udp_echo(address)
            servers.extend(((tcp, tcp_stop), (udp, udp_stop)))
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
        finally:
            proxy.terminate()
            _, errors = proxy.communicate(timeout=5)
            for srv, stop in servers:
                stop.set()
                srv.close()
            assert proxy.returncode == 0, errors
    print("PASS TUN reload preserved TCP and ifindex, and refreshed both UDP routes")


def test_live_dns_swap(binary: str, root: Path, dns_a: DnsPeer, dns_b: DnsPeer) -> None:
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
    common_port = free_port()

    def start_tagged_echo(host: str, tag: bytes):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, common_port))
        srv.listen(8)
        srv.settimeout(0.1)
        stop = threading.Event()

        def run():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with c:
                    c.sendall(tag)

        threading.Thread(target=run, daemon=True).start()
        return srv, stop

    srv_a, sa = start_tagged_echo(ip_a, b"PEER_A")
    srv_b, sb = start_tagged_echo(ip_b, b"PEER_B")
    ctl_port, mixed_port, dns_listen = listener_ports(2, dns=True)
    config = root / "tun-dns-live.kdl"

    def write_cfg(upstream_port: int) -> None:
        config.write_text(f'''schema-version 1
role "client"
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
  listen host="127.0.0.1" port={dns_listen}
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
    with subprocess.Popen(["stdbuf", "-oL", binary, "run", "--config", str(config)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as proxy:
        try:
            seen = set()
            deadline = time.monotonic() + 8
            while len(seen) < 2 and time.monotonic() < deadline:
                assert select.select([proxy.stdout], [], [], 2)[0]
                text = proxy.stdout.readline().decode("utf-8", errors="replace")
                if "Mixed listening" in text:
                    seen.add("mixed")
                if "TUN listening on nx-dns-live" in text:
                    seen.add("tun")
            assert len(seen) == 2, f"startup incomplete: {seen}"
            idx0 = ipv4_only_index("nx-dns-live")
            ip("route", "add", dns_vip + "/32", "dev", "nx-dns-live", "src", "10.92.0.1")

            assert dns_query_a(dns_vip, 53, "live.test") == ip_a
            assert dns_query_a("127.0.0.1", dns_listen, "live.test") == ip_a
            with socks5_connect_domain(mixed_port, "live.test", common_port) as s:
                assert exact(s, 6) == b"PEER_A"

            write_cfg(dns_b.port)
            result = asyncio.run(http_post_reload(ctl_port))
            assert result["state"] == "succeeded", result
            assert ipv4_only_index("nx-dns-live") == idx0, "TUN device was recreated on live DNS swap"

            assert dns_query_a(dns_vip, 53, "live.test") == ip_b
            assert dns_query_a("127.0.0.1", dns_listen, "live.test") == ip_b
            with socks5_connect_domain(mixed_port, "live.test", common_port) as s:
                assert exact(s, 6) == b"PEER_B"
        finally:
            proxy.terminate()
            _, errors = proxy.communicate(timeout=5)
            sa.set(); srv_a.close()
            sb.set(); srv_b.close()
            assert proxy.returncode == 0, errors
    print("PASS test 2: routed TUN live DNS server swap succeeded without TUN teardown")


def test_strict_route_loopback_coexistence(binary: str, root: Path) -> None:
    def validate_kdl(name: str, text: str) -> subprocess.CompletedProcess:
        p = root / name
        p.write_text(text)
        return subprocess.run([binary, "check", "--config", str(p)], capture_output=True, text=True)

    good = validate_kdl("strict-good.kdl", '''schema-version 1
role "client"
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

    bad_any = validate_kdl("strict-bad-any.kdl", '''schema-version 1
role "client"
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

    bad_two_tun = validate_kdl("strict-bad-two-tun.kdl", '''schema-version 1
role "client"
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

    wait_for_parent = "import sys; print('ready', flush=True); sys.stdin.read()"
    with process(["unshare", "-n", sys.executable, "-c", wait_for_parent], stdin=subprocess.PIPE) as peer_ns:
        assert line(peer_ns) == b"ready\n"
        prefix = ("nsenter", "-t", str(peer_ns.pid), "-n")
        assert os.readlink(f"/proc/{peer_ns.pid}/ns/net") != os.readlink("/proc/self/ns/net")
        ip("link", "add", "nxphys", "type", "veth", "peer", "name", "nxpeer")
        ip("link", "set", "nxpeer", "netns", str(peer_ns.pid))
        ip("link", "set", "nxphys", "up")
        ip("link", "set", "lo", "up", prefix=prefix)
        ip("link", "set", "nxpeer", "up", prefix=prefix)
        ip("address", "add", "192.0.2.1/24", "dev", "nxphys")
        ip("address", "add", "192.0.2.2/24", "dev", "nxpeer", prefix=prefix)

        mixed_port, ctl_port = listener_ports(2)
        cfg = root / "strict-coexist.kdl"
        base_cfg = f'''schema-version 1
role "client"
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
            with process(["stdbuf", "-oL", binary, "run", "--config", str(cfg)], bufsize=0) as nexus:
                seen = set()
                for _ in range(4):
                    out = line(nexus).decode("utf-8", errors="replace")
                    if "Mixed listening on 127.0.0.1:" in out:
                        seen.add("mixed")
                    if "TUN listening on nx-strict-mix" in out:
                        seen.add("tun")
                    if len(seen) == 2:
                        break
                assert len(seen) == 2, f"coexisting strict-route startup failed: {seen}"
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
        elif case == "dns":
            with DnsPeer() as first, DnsPeer() as second:
                test_live_dns_swap(binary, root, first, second)
        elif case == "strict":
            test_strict_route_loopback_coexistence(binary, root)
        else:
            raise ValueError(case)


if __name__ == "__main__":
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    if "NEXUS_TEST_PARENT_NETNS" in os.environ:
        run_subtest(binary, sys.argv[2])
    else:
        for case in sys.argv[2:] or ("inline", "dns", "strict"):
            isolated_network(__file__, binary, case, timeout=45)
