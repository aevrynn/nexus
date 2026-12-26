"""DNS peers and policy assertions for the isolated strict-route TUN fixture."""
import asyncio
import os
import socket
import struct
import subprocess
import sys
from pathlib import Path

from e2e_harness import dns_request, exact, free_port, ip, line, nexus_process, process, wire_name


def check_strict_dns(nexus_bin, root, prefix, config):
    peer = """import sys
from e2e_harness import DnsPeer
with DnsPeer(host="192.0.2.2") as ipv4, DnsPeer(ipv6=True, host="2001:db8:1::2") as ipv6:
    print(ipv4.port, ipv6.port)
    sys.stdin.buffer.read(1)
"""
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent))
    with process([*prefix, sys.executable, "-u", "-c", peer], stdin=subprocess.PIPE, env=env) as upstream:
        udp_port, tcp_port = map(int, line(upstream).split())
        listen = free_port()
        (root / "strict-dns-targets.kdl").write_text(
            'schema-version 2\nkind "predicate"\n'
            'rule type="ip-cidr" value="198.51.100.85/32"\n'
            'rule type="ip-cidr" value="2001:db8:3::85/128"\n')
        dns = root / "strict-dns.kdl"
        dns.write_text(config[:config.index("routing {")] + f'''dns {{
    listen host="127.0.0.1" port={listen}
    servers {{
        server "v4" type="udp" host="192.0.2.2" port={udp_port}
        server "v6" type="tcp" host="2001:db8:1::2" port={tcp_port}
    }}
    rules {{
        - query-type="AAAA" server="v6"
    }}
    final "v4"
}}
routing {{
    rulesets {{ "dns-targets" path="strict-dns-targets.kdl" format="kdl"; }}
    rules sniff-timeout-ms=60 unknown="skip" udp=#true {{
        - action="hijack-dns" rule-set="dns-targets"
        - action="reject"
    }}
    final "direct"
}}
''')
        with nexus_process(nexus_bin, dns, ready=b"TUN listening on nx-strict"):
            assert dns_request(listen, "bypass.test") == (0, "127.0.0.1")
            assert dns_request(listen, "bypass.test", socket.SOCK_STREAM, kind=28) == (0, "::1")
            for family, target, qtype, answer in (
                (socket.AF_INET, "198.51.100.85", 1, "127.0.0.1"),
                (socket.AF_INET6, "2001:db8:3::85", 28, "::1"),
            ):
                question = wire_name("intercept.test") + struct.pack("!HH", qtype, 1)
                request = struct.pack("!6H", 0x6123, 0x0100, 1, 0, 0, 0) + question
                with socket.socket(family, socket.SOCK_DGRAM) as client:
                    client.settimeout(3)
                    client.sendto(request, (target, 53))
                    response, source = client.recvfrom(4096)
                assert source[:2] == (target, 53), source
                address = socket.inet_pton(family, answer)
                assert response[:2] == request[:2] and response.endswith(address), response.hex()
    print("TUN strict-route DNS interception and physical bypass passed for both families")


def check_kernel_bypass(nexus_bin, root, baseline):
    config = root / "strict-excluded.kdl"
    excluded = '''strict-route #true
    route-exclude "192.0.2.0/24"
    route-exclude "2001:db8:1::/64"
    route-exclude "198.51.100.85/32"
'''
    text = baseline.replace("strict-route #true", excluded)
    text = text.replace('routing { final "direct"; }', '''routing {
    rules sniff-timeout-ms=60 unknown="skip" udp=#true { - action="reject"; }
    final "direct"
}
''')
    config.write_text(text)
    with nexus_process(nexus_bin, config, ready=b"TUN listening on nx-strict"):
        for family, switch, target, captured in (
            (socket.AF_INET, "-4", "192.0.2.2", "198.51.100.86"),
            (socket.AF_INET6, "-6", "2001:db8:1::2", "2001:db8:3::85"),
        ):
            assert "dev nxphysical" in ip(switch, "route", "get", target)
            assert "dev nx-strict" in ip(switch, "route", "get", captured)
            with socket.socket(family, socket.SOCK_STREAM) as client:
                client.settimeout(3)
                client.connect((target, 18080))
                client.sendall(b"kernel bypass")
                assert exact(client, len(b"kernel bypass"))==b"kernel bypass"
        guard = subprocess.run(["ip", "-4", "route", "get", "198.51.100.85"], capture_output=True, text=True, timeout=3)
        assert guard.returncode and "unreachable" in guard.stderr.lower(), guard
    print("TUN pre-match kernel exclusions and unreachable guard passed")


async def check_metric_replacement(nexus_bin, config):
    def defaults(action, metric):
        ip("-4", "route", action, "default", "via", "192.0.2.2", "dev", "nxphysical",
           "proto", "dhcp", "src", "192.0.2.1", "metric", str(metric))
        ip("-6", "route", action, "default", "via", "2001:db8:1::2", "dev", "nxphysical",
           "proto", "ra", "metric", str(metric))

    defaults("add", 300)
    private = config.with_name("metric.kdl")
    private.write_text(config.read_text().replace('log { privacy "verbose"; }', ''))
    proc = await asyncio.create_subprocess_exec(nexus_bin, "run", "--config", private,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        assert b"TUN listening on nx-strict" in await asyncio.wait_for(proc.stdout.readline(), 10)
        children = list(Path(f"/proc/{proc.pid}/task").glob("*/children"))
        if children:
            owners = [Path("/proc") / pid for path in children for pid in path.read_text().split()]
            assert any((p / "comm").read_text().strip() == "nexus-tun" and
                       (p / "cmdline").read_bytes().startswith(b"nexus-tun\0") for p in owners)
        reader, writer = await asyncio.wait_for(asyncio.open_connection("192.0.2.2", 18080), 5)
        try:
            for previous, new in ((300, 20300), (20300, 300)):
                defaults("add", new)
                defaults("del", previous)
                # A drift notification from the owner would terminate the proxy.
                try:
                    await asyncio.wait_for(proc.wait(), 0.5)
                except asyncio.TimeoutError:
                    pass
                else:
                    raise AssertionError(await proc.stderr.read())
                writer.write(b"metric")
                await writer.drain()
                assert await asyncio.wait_for(reader.readexactly(6), 5) == b"metric"
        finally:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 5)
        defaults("del", 300)
        _, output = await asyncio.wait_for(proc.communicate(), 5)
        assert proc.returncode and b"TUN strict-route policy changed" in output, output
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    print("Strict TUN preserves live TCP across IPv4/IPv6 metric changes and detects route loss")


def check_crash_recovery(nexus_bin, config):
    def rules():
        return [ip(family, "rule", "show") for family in ("-4", "-6")]

    original = rules()
    reverse_path = Path("/proc/sys/net/ipv4/conf/nxphysical/rp_filter")
    original_reverse_path = reverse_path.read_text()
    command = [nexus_bin, "run", "--config", config]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as nexus:
        try:
            assert b"TUN listening on nx-strict" in line(nexus)
            assert original != rules()
        finally:
            if nexus.poll() is None:
                nexus.kill()
            # The network owner inherits the pipes. EOF follows its rollback after SIGKILL.
            nexus.communicate(timeout=8)
        link = subprocess.run(["ip", "link", "show", "nx-strict"], capture_output=True, timeout=2)
        assert link.returncode != 0 and rules() == original
        assert reverse_path.read_text() == original_reverse_path
    with process(command) as nexus:
        assert b"TUN listening on nx-strict" in line(nexus)
    assert rules() == original and reverse_path.read_text() == original_reverse_path
    print("TUN strict-route cleanup and restart after proxy SIGKILL passed")
