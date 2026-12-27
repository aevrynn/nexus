"""Isolated routed TUN tests for UDP forwarding, source filtering and ICMP rejection."""
import asyncio
import select
import socket
import struct
import subprocess
import sys
import uuid

from e2e_harness import free_port, ip, line, nexus_process, process
from quic_loopback import echo, generate_self_signed, quic_pair, socks5_connect


async def check_quic_xudp(binary, root):
    """Only QUIC identified by its ClientHello may pass, including later application packets."""
    cert, key = generate_self_signed(root)
    user = root / "tunnel-user"
    user.write_text(str(uuid.uuid4()) + "\n")
    port = free_port()
    server, client = root / "vless.kdl", root / "tun-vless.kdl"
    server.write_text(f'''schema-version 1
role "server"
inbounds {{
  inbound "vless" type="vless" {{
    listen host="127.0.0.1" port={port}
    authentication {{ user "tester" uuid-file="{user}"; }}
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
  }}
}}
outbounds {{ outbound "direct" type="direct" {{ routing-mark 42; }}; }}
routing {{ final "direct"; }}
''')
    (root / "sniffed.kdl").write_text(
        'schema-version 2\nkind "predicate"\nrule type="domain" value="localhost"\n')
    client.write_text(f'''schema-version 1
role "client"
inbounds {{
  inbound "tun" type="tun" {{
    interface-name "nx-e2e2"
    inet4-address "10.88.0.1/24"
    mtu 1420
    socket-mark 42
  }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "tunnel" type="vless" {{
    server host="127.0.0.1" port={port}
    authentication {{ uuid-file "{user}"; }}
    tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
  }}
}}
routing {{
  rulesets {{ site format="kdl" path="sniffed.kdl"; }}
  rules unknown="skip" udp=#true {{
    - action="sniff"
    - action="route" rule-set="site" domain-source="sniffed" outbound="tunnel"
    - action="reject"
  }}
  final "direct"
}}
''')
    with nexus_process(binary, server), nexus_process(binary, client, ready=b"TUN listening on nx-e2e2"):
        route = subprocess.check_output(["ip", "route", "get", "10.88.0.2"], text=True)
        if "dev nx-e2e2" not in route:
            raise RuntimeError(f"QUIC traffic missed the test TUN: {route}")
        async with (
            asyncio.timeout(12),
            await asyncio.start_server(echo, "127.0.0.1", 0) as target,
            quic_pair(binary, root, cert, key, "hysteria2", server_host="10.88.0.2") as pair,
        ):
            reader, writer = await asyncio.open_connection("127.0.0.1", pair[2])
            try:
                await socks5_connect(reader, writer, target.sockets[0].getsockname()[1])
                for payload in (b"first", bytes(range(256)) * 256, b"last"):
                    writer.write(payload)
                    await writer.drain()
                    if await reader.readexactly(len(payload)) != payload:
                        raise RuntimeError("QUIC application data changed in the tunnel")
            finally:
                writer.close()
                await writer.wait_closed()
    print("E2E QUIC through TUN, sniffed-domain routing and default VLESS XUDP passed")


def check_udp_policy(nexus_bin, root, prefix, baseline):
    ip("address", "add", "192.0.2.3/24", "dev", "nxpeer", prefix=prefix)
    ip("-6", "address", "add", "2001:db8:1::3/64", "dev", "nxpeer", "nodad", prefix=prefix)
    reply_peer = """import socket
import threading

def sockets(family, host, other):
    result = [socket.socket(family, socket.SOCK_DGRAM) for _ in range(3)]
    for endpoint, address in zip(result, (host, host, other)):
        endpoint.bind((address, 0))
    return result

def serve(sockets):
    first, *alternates = sockets
    while True:
        data, address = first.recvfrom(4096)
        if len(data) > 1500:
            assert data == b'fragment' * 250
            first.sendto(b'reassembled', address)
            continue
        assert data == b'filter'
        for sender, name in zip(sockets, (b'original', b'other-port', b'other-address')):
            sender.sendto(name, address)

v4 = sockets(socket.AF_INET, '192.0.2.2', '192.0.2.3')
v6 = sockets(socket.AF_INET6, '2001:db8:1::2', '2001:db8:1::3')
print(v4[0].getsockname()[1], v6[0].getsockname()[1], flush=True)
thread = threading.Thread(target=serve, args=(v4,), daemon=True)
thread.start()
serve(v6)
"""
    (root / "udp-reject.kdl").write_text(
        'schema-version 2\nkind "predicate"\n'
        'rule type="ip-cidr" value="198.51.100.85/32"\n'
        'rule type="ip-cidr" value="2001:db8:3::85/128"\n')
    routing = '''routing {
    rulesets { "reject" path="udp-reject.kdl" format="kdl"; }
    rules sniff-timeout-ms=60 unknown="skip" udp=#true {
        - action="reject" rule-set="reject"
        - action="route" outbound="direct"
    }
    final "direct"
}
'''
    config = root / "udp-policy.kdl"
    with process([*prefix, sys.executable, "-c", reply_peer]) as peer:
        port4, port6 = map(int, line(peer).split())
        for mode, expected in (
            ("address-port-dependent", {b"original"}),
            ("address-dependent", {b"original", b"other-port"}),
            ("endpoint-independent", {b"original", b"other-port", b"other-address"}),
        ):
            settings = f'strict-route #true\n    udp-filtering "{mode}"\n    udp-reject "icmp"'
            config.write_text(baseline[:baseline.index("routing {")].replace("strict-route #true", settings) + routing)
            with nexus_process(nexus_bin, config, ready=b"TUN listening on nx-strict"):
                for family, address, port in (
                    (socket.AF_INET, "192.0.2.2", port4),
                    (socket.AF_INET6, "2001:db8:1::2", port6),
                ):
                    with socket.socket(family, socket.SOCK_DGRAM) as client:
                        client.settimeout(.4)
                        client.sendto(b"filter", (address, port))
                        received = set()
                        while True:
                            try:
                                received.add(client.recv(256))
                            except TimeoutError:
                                break
                    assert received == expected, (mode, family, received)

                if mode == "address-port-dependent":
                    check_udp_rejection()
                    for family, address, port, level, option in (
                        (socket.AF_INET, "192.0.2.2", port4, socket.IPPROTO_IP, 10),
                        (socket.AF_INET6, "2001:db8:1::2", port6, socket.IPPROTO_IPV6, 23),
                    ):
                        with socket.socket(family, socket.SOCK_DGRAM) as client:
                            client.setsockopt(level, option, 0)
                            client.settimeout(3)
                            client.sendto(b"fragment" * 250, (address, port))
                            assert client.recv(256) == b"reassembled", family
    print("TUN UDP reply filtering and ICMP rejection passed for both families")


def check_udp_rejection():
    for family, destination, level, option, origin, kind, code in (
        (socket.AF_INET, "198.51.100.85", socket.IPPROTO_IP, 11, 2, 3, 13),
        (socket.AF_INET6, "2001:db8:3::85", socket.IPPROTO_IPV6, 25, 3, 1, 1),
    ):
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.setsockopt(level, option, 1)
            client.connect((destination, 9999))
            client.send(b"administratively blocked")
            errors = select.poll()
            errors.register(client, select.POLLERR)
            assert errors.poll(2500), family
            _, controls, _, _ = client.recvmsg(256, 256, socket.MSG_ERRQUEUE)
            extended = [data for group, field, data in controls if (group, field) == (level, option)]
            assert len(extended) == 1, controls
            assert struct.unpack_from("=IBBBB", extended[0])[1:4] == (origin, kind, code), controls
