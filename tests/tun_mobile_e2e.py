#!/usr/bin/env python3
"""Exercise the Android TUN descriptor and direct UDP binding contract on loopback."""

import ipaddress
import os
import select
import socket
import struct
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from e2e_harness import DnsPeer, dns_request, enter_test_network, ip, isolated_network, listener_ports, process

MARK = 42
NAME = "mobile.test"


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def packet(source, target, source_port, port, payload):
    length = len(payload) + 8
    udp = struct.pack("!4H", source_port, port, length, 0) + payload
    # The high length and protocol padding words in the IPv6 pseudo-header are zero.
    check = checksum(source + target + struct.pack("!HH", 17, length) + udp)
    udp = udp[:6] + struct.pack("!H", check or 65535) + payload
    if len(target) == 16:
        return struct.pack("!IHBB", 6 << 28, length, 17, 64) + source + target + udp
    header = struct.pack("!BBHHHBBH", 0x45, 0, length + 20, 1, 0x4000, 64, 17, 0) + source + target
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + udp


def local_listener(stack, path):
    server = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
    server.bind(str(path))
    server.listen(4)
    server.settimeout(6)
    return server


def hand_over_tun(server, device):
    with server.accept()[0] as peer:
        peer.settimeout(3)
        assert peer.recv(1) == b"\x01"
        assert socket.send_fds(peer, [b"\x00"], [device.fileno()]) == 1


@contextmanager
def pending_binding(server):
    # Like ProtectSocketServer, acknowledge only after the host has the socket.
    with server.accept()[0] as peer:
        peer.settimeout(3)
        data, fds, flags, _ = socket.recv_fds(peer, 1, 1)
        with ExitStack() as stack:
            for fd in fds:
                stack.callback(os.close, fd)
            assert data == b"\x01" and not (flags & socket.MSG_CTRUNC) and len(fds) == 1
            with socket.socket(fileno=os.dup(fds[0])) as sock:
                assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_DGRAM
                assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == MARK
        yield peer


def exercise(tun, protect, echo, destination, bound, source_port):
    ipv6 = echo.family == socket.AF_INET6
    source = ipaddress.ip_address("fd98::2" if ipv6 else "10.98.0.2").packed
    target = socket.inet_pton(echo.family, destination)
    port = echo.getsockname()[1]
    # Hold one first send, queue its successor and let an unrelated flow
    # reach the host before the original request is acknowledged.
    tun.send(packet(source, target, source_port, port, b"first"))
    with pending_binding(protect) as first:
        tun.send(packet(source, target, source_port, port, b"second"))
        tun.send(packet(source, target, source_port - 1, port, b"denied"))
        with pending_binding(protect):
            # Queue a retry before denying this flow with EOF. Both flows
            # must remain silent until their own successful protection.
            tun.send(packet(source, target, source_port - 1, port, b"retry"))
            assert not select.select([echo], [], [], 0)[0]
        first.sendall(b"\x00")
    first_data, first_peer = echo.recvfrom(2048)
    second_data, second_peer = echo.recvfrom(2048)
    assert (first_data, second_data) == (b"first", b"second")
    assert first_peer == second_peer and first_peer[0] == bound
    # Retry on exactly the denied tuple. It needs a new protection handshake.
    with pending_binding(protect) as retry:
        retry.sendall(b"\x00")
    assert echo.recvfrom(2048)[0] == b"retry"
    # An immediate reply can land in the same batch as the aliased send. Reuse
    # the flow across clock ticks and number the messages to catch stale replies.
    large = bytes(range(256)) * 5
    for index in range(256):
        payload = bytes([index]) + (large if index % 2 else b"nexus")
        tun.send(packet(source, target, source_port, port, payload))
        data, peer = echo.recvfrom(2048)
        assert data == payload and peer[0] == bound, (destination, peer, index)
        echo.sendto(data[::-1], peer)
        try:
            reply = tun.recv(2048)
        except TimeoutError as error:
            raise AssertionError(f"missing TUN reply from {destination} for datagram {index}") from error
        if ipv6:
            assert reply[6] == 17 and reply[8:40] == target + source
        else:
            assert reply[9] == 17 and reply[12:20] == target + source and not checksum(reply[:20])
        udp = reply[40:] if ipv6 else reply[20:]
        assert struct.unpack_from("!3H", udp) == (port, source_port, len(udp))
        assert not checksum(target + source + struct.pack("!HH", 17, len(udp)) + udp)
        assert udp[8:] == payload[::-1]


def run(binary, version):
    ipv6 = version == 6
    address = "fd98::1/64" if ipv6 else "10.98.0.1/30"
    bound = "fd98:1::2" if ipv6 else "127.0.0.2"
    loopback = "::1" if ipv6 else "127.0.0.1"
    pool = "fd15:4231::/96" if ipv6 else "198.18.0.0/16"
    kind = 28 if ipv6 else 1
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        root = Path(work)
        handoff = local_listener(stack, root / "tun.sock")
        protect = local_listener(stack, root / "protect.sock")
        host, device = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        stack.enter_context(host)
        stack.enter_context(device)
        host.settimeout(6)
        echo = stack.enter_context(socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM))
        echo.bind((loopback, 0))
        echo.settimeout(6)
        dns = stack.enter_context(DnsPeer())
        dns_port, = listener_ports(0, tcp_udp=True)
        config = root / "mobile.kdl"
        config.write_text(f'''
log {{ privacy "verbose"; }}
workers 1
state {{ directory "{root / 'state'}"; }}
dns {{
    listen host="127.0.0.1" port={dns_port}
    servers {{ udp "local" host="127.0.0.1" port={dns.port}; }}
    final "local"
    strategy "ipv{version}_only"
    fake-ip server="local" ipv4-pool="198.18.0.0/16" ipv6-pool="fd15:4231::/96"
}}
inbounds {{
    tun "vpn" {{
        inet{version}-address "{address}"
        udp-mapping "address-port-dependent"
        mtu 1500
        socket-mark {MARK}
    }}
}}
outbounds {{
    direct "direct" {{
        protect-path "{root / 'protect.sock'}"
        inet{version}-bind-address "{bound}"
    }}
}}
routing {{ final "direct"; }}
''', encoding="utf-8")
        env = dict(os.environ, NEXUS_TUN_FD_SOCK=str(root / "tun.sock"))
        with process([binary, "run", "-c", str(config)], env=env) as child:
            hand_over_tun(handoff, device)
            device.close()
            exercise(host, protect, echo, loopback, bound, 29001)
            code, alias = dns_request(dns_port, NAME, kind=kind)
            assert code == 0 and ipaddress.ip_address(alias) in ipaddress.ip_network(pool)
            exercise(host, protect, echo, alias, bound, 29003)
            assert (NAME, kind) in dns.queries
            source = ipaddress.ip_address("fd98::2" if ipv6 else "10.98.0.2").packed
            target = socket.inet_pton(echo.family, loopback)
            host.send(packet(source, target, 29005, echo.getsockname()[1], b"shutdown"))
            with pending_binding(protect):
                child.terminate()
                assert child.wait(timeout=5) == 0
    print(f"PASS Android TUN descriptor, IPv{version} direct and FakeIP UDP socket policy, clean shutdown")


if __name__ == "__main__":
    path = str(Path(sys.argv[1]).resolve(strict=True))
    if len(sys.argv) > 2 and sys.argv[2] == "--child":
        enter_test_network()
        run(path, 4)
        ip("-6", "addr", "add", "fd98:1::2/128", "dev", "lo", "nodad")
        run(path, 6)
    else:
        isolated_network(__file__, path, "--child", timeout=40)
