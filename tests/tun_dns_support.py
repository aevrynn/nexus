"""DNS peers, forwarded replies and recovery in an isolated strict-route network."""
import asyncio
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from e2e_harness import (dns_request, exact, free_port, ip, line, nexus_process, peer_network,
                         process, reload_signal, wire_name)


def return_rules(family, *, detached=False):
    """Inspect both members of the bypass pair without depending on a fixed priority."""
    rules = ip(family, "rule", "show").splitlines()
    incoming = [row for row in rules if "iif nx-strict" in row]
    assert len(incoming) == 2, rules
    lookup, guard = incoming
    assert "lookup 60001" in lookup and "unreachable" in guard, incoming
    assert all(("detached" in row) == detached for row in incoming), incoming
    priority = int(lookup.split(":")[0])
    assert int(guard.split(":")[0]) == priority + 1, incoming
    return str(priority)


def check_forwarded_replies(binary, config, parent_namespace):
    """Route a separate downstream client through Nexus to the existing upstream peer."""
    current = os.readlink("/proc/self/ns/net")
    if not parent_namespace or current == parent_namespace:
        raise RuntimeError("forwarding requires the isolated gateway namespace")

    # The upstream namespace has no route to the downstream addresses. A
    # successful echo requires the gateway's own physical outbound socket.
    paths = (
        ("-4", "203.0.113.1", "203.0.113.2", 24, "192.0.2.2", "198.18.2.20"),
        ("-6", "2001:db8:4::1", "2001:db8:4::2", 64, "2001:db8:1::2", "2001:db8:5::20"),
    )
    mac = "02:00:00:00:09:02"
    forwarding = [Path("/proc/sys/net/ipv4/ip_forward"), Path("/proc/sys/net/ipv6/conf/all/forwarding")]
    saved = [(path, path.read_text()) for path in forwarding]
    rules = [ip(family, "rule", "show") for family, *_ in paths]
    client = """import socket, sys
with socket.create_connection((sys.argv[1], 18080), timeout=4) as conn:
    assert conn.getsockname()[0] == sys.argv[2]
    for size in (17, 8192):
        payload = bytes(i % 251 for i in range(size))
        conn.sendall(payload)
        result = bytearray()
        while len(result) < size:
            chunk = conn.recv(size - len(result))
            assert chunk
            result.extend(chunk)
        assert result == payload
    conn.shutdown(socket.SHUT_WR)
    assert conn.recv(1) == b""
"""

    def counters():
        # /proc/net/dev follows the calling task's namespace, including under
        # unshare -n without a new mount namespace.
        for row in Path("/proc/net/dev").read_text().splitlines():
            name, _, data = row.partition(":")
            if name.strip() == "nx-strict":
                fields = data.split()
                return int(fields[0]), int(fields[8])
        raise AssertionError("missing TUN device")

    with peer_network() as (downstream, prefix):
        ip("link", "add", "nxdown", "type", "veth", "peer", "name", "nxclient")
        try:
            ip("link", "set", "nxclient", "netns", str(downstream))
            ip("link", "set", "nxclient", "address", mac, prefix=prefix)
            ip("link", "set", "dev", "nxdown", "addrgenmode", "none")
            ip("link", "set", "nxclient", "up", prefix=prefix)
            ip("link", "set", "nxdown", "up")
            for path, value in saved:
                if value.strip() != "1":
                    path.write_text("1")
            for family, local, source, bits, target, _ in paths:
                flags = ("nodad",) if family == "-6" else ()
                ip(family, "address", "add", f"{local}/{bits}", "dev", "nxdown", *flags)
                ip(family, "address", "add", f"{source}/{bits}", "dev", "nxclient", *flags, prefix=prefix)
                ip(family, "route", "add", target, "via", local, "dev", "nxclient", prefix=prefix)

            candidate = config.with_name("forwarded.kdl")
            # MAC exclusions affect nftables only. The route still sends
            # these TCP flows through the userspace stack, even with REDIRECT.
            for extra in ("", f'auto-redirect #true; exclude-mac-address "{mac}"'):
                candidate.write_text(config.read_text().replace("strict-route #true", "strict-route #true\n      " + extra))
                with nexus_process(binary, candidate, ready=b"TUN listening on nx-strict"):
                    for family, _, source, _, target, missing in paths:
                        return_rules(family)
                        request = ip(family, "route", "get", target, "from", source, "iif", "nxdown")
                        reply = ip(family, "route", "get", source, "from", target, "iif", "nx-strict")
                        assert "dev nx-strict" in request and "dev nxdown" in reply, (request, reply)
                        assert "dev nxphysical" in ip(family, "route", "get", target, "mark", "0x6e780001")
                        miss = subprocess.run(["ip", family, "route", "get", missing, "from", target, "iif", "nx-strict"],
                                              capture_output=True, timeout=3)
                        assert miss.returncode and any(error in miss.stderr.lower()
                                                       for error in (b"unreachable", b"no route")), miss
                        rx, tx = counters()
                        subprocess.run([*prefix, sys.executable, "-c", client, target, source], check=True, timeout=8)
                        after_rx, after_tx = counters()
                        assert after_rx >= rx + 8192 and after_tx >= tx + 8192, (family, extra, rx, tx, after_rx, after_tx)
                assert [ip(family, "rule", "show") for family, *_ in paths] == rules
        finally:
            try:
                ip("link", "del", "nxdown")
            finally:
                for path, value in saved:
                    if path.read_text() != value:
                        path.write_text(value)
    print("Forwarded dual-stack TCP replies bypass their TUN with and without automatic redirection")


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
            ''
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
        - query-type="AAAA" to="v6"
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
    exclude-interface "nx-strict"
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
            # An explicit exclusion of this TUN must not duplicate its pair.
            return_rules(switch)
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
        for path in Path(f"/proc/{proc.pid}/task").glob("*/children"):
            assert not path.read_text().strip(), "TUN must run in the serving process"
        reader, writer = await asyncio.wait_for(asyncio.open_connection("192.0.2.2", 18080), 5)
        try:
            for previous, new in ((300, 20300), (20300, 300)):
                defaults("add", new)
                defaults("del", previous)
                # A real policy change would terminate the proxy.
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

    runtime = config.parent / "service-runtime"
    runtime.mkdir(mode=0o700)
    invocation = os.urandom(16).hex()
    env = dict(os.environ, RUNTIME_DIRECTORY=str(runtime), INVOCATION_ID=invocation)
    record = runtime / f"tun-{invocation}.lease"

    def cleanup(expect_success=True, **extra):
        result = subprocess.run([nexus_bin, "--cleanup-tun"], env={**env, **extra},
                                capture_output=True, timeout=10)
        assert (result.returncode == 0) == expect_success, result

    def routes():
        # Include system tables and independent routes, excluding per-destination cache entries.
        return [sorted(ip(family, "route", "show", "table", "all").splitlines()) for family in ("-4", "-6")]

    original = rules()
    baseline = routes()
    reverse_path = Path("/proc/sys/net/ipv4/conf/nxphysical/rp_filter")
    original_reverse_path = reverse_path.read_text()
    # Force a strict per-interface value in this isolated namespace when permitted.
    try:
        reverse_path.write_text("1")
    except OSError:
        pass
    saved_filter = reverse_path.read_text()
    dynamic = config.with_name("recover.kdl")
    exclusions = config.with_name("recover-excluded.kdl")

    def exclude(prefix):
        exclusions.write_text(f'rule type="ip-cidr" value="{prefix}"\n')

    exclude("198.51.100.0/24")
    text = config.read_text().replace("strict-route #true", """strict-route #true
      route-exclude-address-set "excluded"
      route-exclude "2001:db8:3::/64" """)
    dynamic.write_text(text.replace('routing { final "direct"; }', """routing {
    rulesets { "excluded" path="recover-excluded.kdl" format="kdl"; }
    final "direct"
}"""))
    command = [nexus_bin, "run", "--config", dynamic]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, bufsize=0) as nexus:
        try:
            try:
                assert b"TUN listening on nx-strict" in line(nexus)
            except RuntimeError as exc:
                if nexus.poll() is None:
                    raise
                raise AssertionError(nexus.stderr.read()) from exc
            assert original != rules()
            priorities = {family: return_rules(family) for family in ("-4", "-6")}
            if max(int(Path("/proc/sys/net/ipv4/conf/all/rp_filter").read_text()), int(saved_filter)) == 1:
                assert int(reverse_path.read_text()) == 2
            assert record.is_file() and record.stat().st_mode & 0o777 == 0o600
            cleanup(False)
            assert original != rules() and record.exists()
            assert "198.51.100.0/24" in ip("-4", "route", "show", "table", "60002")
            exclude("203.0.113.0/24")
            reload_signal(nexus)
            updated = ip("-4", "route", "show", "table", "60002")
            assert "203.0.113.0/24" in updated and "198.51.100.0/24" not in updated, updated
            for family, priority in priorities.items():
                assert return_rules(family) == priority
        finally:
            if nexus.poll() is None:
                nexus.kill()
            nexus.communicate(timeout=8)
    # A pending io_uring read can hold the last device reference after
    # SIGKILL. Wait for the actual link deletion before checking the dump.
    deadline = time.monotonic() + 3
    while "nx-strict" in dict(socket.if_nameindex()).values():
        if time.monotonic() >= deadline:
            raise AssertionError("TUN survived SIGKILL")
        time.sleep(0.025)
    for family, priority in priorities.items():
        assert return_rules(family, detached=True) == priority
    cleanup(INVOCATION_ID=os.urandom(16).hex())
    assert rules() != original and record.exists()
    contents = record.read_bytes()
    record.write_bytes(contents[:-1])
    cleanup(False)
    assert rules() != original and record.exists()
    record.write_bytes(contents)
    # Never delete an ambiguous rule or claim recovery succeeded with one left behind.
    conflict = ("priority", "10000", "lookup", "main")
    ip("-4", "rule", "add", *conflict)
    other = ("priority", priorities["-6"], "lookup", "main")
    ip("-6", "rule", "add", *other)
    cleanup(False)
    assert record.exists() and ip("-4", "rule", "show").count("10000:") == 2
    conflicting = [row for row in ip("-6", "rule", "show").splitlines()
                   if row.startswith(priorities["-6"] + ":")]
    assert len(conflicting) == 2 and any("lookup main" in row for row in conflicting), conflicting
    assert any("nx-strict" in row and "detached" in row for row in conflicting), conflicting
    ip("-6", "rule", "del", *other)
    ip("-4", "rule", "del", *conflict)
    # Preserve rules added independently after a crash, even in our priority range.
    ip("-4", "rule", "add", "priority", "10100", "lookup", "main")
    previous = ("throw", "198.51.100.0/24", "table", "60002", "metric", "1023", "proto", "static")
    ip("-4", "route", "add", *previous)
    cleanup()
    cleanup()
    assert all("iif nx-strict" not in listing for listing in rules())
    surviving = ip("-4", "route", "show", "table", "60002")
    assert "198.51.100.0/24" in surviving and "203.0.113.0/24" not in surviving, surviving
    ip("-4", "route", "del", *previous)
    assert not record.exists() and "10100:" in ip("-4", "rule", "show")
    ip("-4", "rule", "del", "priority", "10100", "lookup", "main")
    assert rules() == original and reverse_path.read_text() == saved_filter
    assert routes() == baseline, "crash recovery changed host routes"
    for sig in (signal.SIGTERM, signal.SIGINT):
        with process(command, env=env) as nexus:
            assert b"TUN listening on nx-strict" in line(nexus)
            assert routes() != baseline and record.exists()
            nexus.send_signal(sig)
            assert nexus.wait(timeout=8) == 0, f"unclean stop on {sig.name}"
        assert not record.exists() and rules() == original and reverse_path.read_text() == saved_filter
        assert routes() == baseline, f"route changes survived {sig.name}"
        cleanup()
        assert routes() == baseline and rules() == original
    print("TUN SIGTERM and SIGINT restore the original dual-stack routes and policy")
    if original_reverse_path != saved_filter:
        reverse_path.write_text(original_reverse_path)
    print("TUN single-process service cleanup, ownership checks and restart after SIGKILL passed")
