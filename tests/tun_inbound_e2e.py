#!/usr/bin/env python3
"""End-to-end TUN inbound test in an isolated Linux network namespace."""
import argparse
import asyncio
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from e2e_harness import (echo_pair, enter_test_network, exact, free_port, ip, isolated_network,
                         line, nexus_process, peer_network, process, tools_binary, wait_for_control_logs)
from tun_dns_support import (check_crash_recovery, check_forwarded_replies, check_kernel_bypass,
                             check_metric_replacement, check_strict_dns)
from tun_resolved_support import check_resolved_restart
from tun_udp_policy_support import check_quic_xudp, check_udp_policy


def tcp_echo_check(family, host, port, payload):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect((host, port))
        s.sendall(payload)
        got = bytearray()
        while len(got) < len(payload):
            c = s.recv(len(payload) - len(got))
            if not c:
                raise RuntimeError("unexpected EOF on TUN TCP")
            got.extend(c)
        if bytes(got) != payload:
            raise RuntimeError("TUN TCP echo mismatch")


def udp_echo_check(family, host, port, payload):
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(payload, (host, port))
        rx, _ = s.recvfrom(65535)
        if rx != payload:
            raise RuntimeError(f"TUN UDP echo mismatch: {rx!r}")

def check_group_probe(binary, root, prefix):
    address = "192.0.2.2"
    command = [*prefix, "ip", "addr", "show", "dev", "nxpeer"]
    assert address in subprocess.check_output(command, text=True)
    relay = f"""import http.server

class Probe(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        assert self.path == "/health"
        self.send_response(204)
        self.end_headers()
        print("probe", flush=True)

    def log_message(self, *_):
        pass

with http.server.ThreadingHTTPServer(({address!r}, 0), Probe) as server:
    print(server.server_port, flush=True)
    server.serve_forever()
"""
    config, control = root / "tun-group.kdl", root / "tun-group.sock"
    with process([*prefix, sys.executable, "-c", relay], bufsize=0) as sample:
        port = int(line(sample))
        config.write_text(f'''
control socket="{control}"
inbounds {{
  inbound "input" type="tun" {{
    interface-name "nx-strict"
    inet4-address "198.51.100.1/32"
    inet6-address "2001:db8:2::1/128"
    auto-route #true
    strict-route #true
  }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "blocked" type="block"
  outbound "backup" type="fallback" {{
      member "direct"
      member "blocked"
      probe-url "http://{address}:{port}/health"
      probe-interval-ms 500
      probe-timeout-ms 1700
  }}
  outbound "manual" type="selector" {{ member "backup"; }}
}}
routing {{ final "manual"; }}
''')
        with nexus_process(binary, config, ready=b"TUN listening on nx-strict"):
            # Wait for the real health probe. Group state can lag the first HTTP response.
            for _ in range(3):
                assert line(sample) == b"probe\n"
                result = subprocess.run([tools_binary(binary), "control", control, "group-health", "backup"],
                                        capture_output=True, text=True, timeout=4)
                if result.returncode == 0 and "member=direct state=up" in result.stdout:
                    break
            else:
                raise AssertionError(result)
    print("Outbound group probe uses routed TUN's marked socket and executor")


def run_strict_route(nexus_bin, parent_namespace):
    with tempfile.TemporaryDirectory(prefix="nexus-tun-strict-") as tmp, peer_network() as (peer_pid, prefix):
        ip("link", "add", "nxphysical", "type", "veth", "peer", "name", "nxpeer")
        ip("link", "set", "nxpeer", "netns", str(peer_pid))
        ip("link", "set", "nxphysical", "up")
        ip("link", "set", "nxpeer", "up", prefix=prefix)
        ip("address", "add", "192.0.2.1/24", "dev", "nxphysical")
        ip("address", "add", "192.0.2.2/24", "dev", "nxpeer", prefix=prefix)
        ip("-6", "address", "add", "2001:db8:1::1/64", "dev", "nxphysical", "nodad")
        ip("-6", "address", "add", "2001:db8:1::2/64", "dev", "nxpeer", "nodad", prefix=prefix)
        config = Path(tmp) / "strict.kdl"
        config.write_text('''
log { privacy "verbose"; }
inbounds {
  inbound "tun" type="tun" {
      interface-name "nx-strict"
      inet4-address "198.51.100.1/32"
      inet6-address "2001:db8:2::1/128"
      auto-route #true
      strict-route #true
  }
}
outbounds {
  outbound "direct" type="direct"
}
routing { final "direct"; }
''')
        def rules():
            return [ip(family, "rule", "show") for family in ("-4", "-6")]

        saved_rules = rules()
        echo = Path(__file__).with_name("e2e_harness.py")
        with process([*prefix, sys.executable, echo, "--echo"], stdin=subprocess.PIPE) as target:
            if line(target) != b"ready\n":
                raise RuntimeError("strict-route echo peer did not start")
            cli = [nexus_bin, "run", "--config", config]
            with nexus_process(nexus_bin, config, ready=b"TUN listening on nx-strict"):
                for af, family, address, unreachable in (
                    (socket.AF_INET, "-4", "192.0.2.2", "198.51.100.85"),
                    (socket.AF_INET6, "-6", "2001:db8:1::2", "2001:db8:3::85"),
                ):
                    if "dev nx-strict" not in ip(family, "route", "get", address):
                        raise RuntimeError(f"strict-route bypassed capture for {address}")
                    if "dev nxphysical" not in ip(family, "route", "get", address, "mark", "0x6e780001"):
                        raise RuntimeError(f"strict-route bypass missed physical link for {address}")
                    failed = subprocess.run(["ip", family, "route", "get", unreachable, "mark", "0x6e780001"],
                                            capture_output=True, text=True, timeout=3)
                    if not failed.returncode or "unreachable" not in failed.stderr.lower():
                        raise RuntimeError("unroutable marked packet was not blocked")
                    tcp_echo_check(af, address, 18080, b"strict-tcp")
                    udp_echo_check(af, address, 18080, b"strict-udp")
            if rules() != saved_rules or subprocess.run(["ip", "link", "show", "nx-strict"],
                                                        capture_output=True).returncode == 0:
                raise RuntimeError("strict-route left policy rules or the TUN device")

            root = Path(tmp)
            check_strict_dns(nexus_bin, root, prefix, config.read_text())
            if rules() != saved_rules:
                raise RuntimeError("strict-route DNS left policy rules")
            check_udp_policy(nexus_bin, root, prefix, config.read_text())
            check_kernel_bypass(nexus_bin, root, config.read_text())
            assert rules()==saved_rules
            check_crash_recovery(nexus_bin, config)
            check_forwarded_replies(nexus_bin, config, parent_namespace)
            check_group_probe(nexus_bin, root, prefix)
            key = root / "ss.key"
            key.write_text(base64.b64encode(os.urandom(16)).decode() + "\n")
            key.chmod(0o600)
            server = root / "ss.json"
            server.write_text(json.dumps({
                "log": {"level": "info"},
                "inbounds": [{"type": "shadowsocks", "listen": "192.0.2.2", "listen_port": 18082,
                              "method": "2022-blake3-aes-128-gcm", "password": key.read_text().strip()}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"final": "direct"},
            }))
            proxy = root / "proxy.kdl"
            proxy.write_text(config.read_text().replace(
                '''outbounds {
  outbound "direct" type="direct"
}
routing { final "direct"; }''',
                f'''outbounds {{
  outbound "direct" type="direct"
  outbound "ss" type="shadowsocks" {{
      server host="192.0.2.2" port=18082
      method "2022-blake3-aes-128-gcm"
      key-file "{key}"
      udp-over-tcp "v2"
  }}
}}
routing {{ final "ss"; }}'''))
            sing_box = shutil.which("sing-box")
            if not sing_box:
                raise RuntimeError("sing-box binary not found in PATH")
            with process([*prefix, sing_box, "run", "-c", server], stderr=subprocess.STDOUT, bufsize=0) as peer:
                startup = []
                for _ in range(16):
                    entry = line(peer)
                    startup.append(entry)
                    if b"sing-box started" in entry:
                        break
                    if b"FATAL" in entry:
                        raise RuntimeError(entry)
                else:
                    raise RuntimeError(f"sing-box did not announce startup: {startup!r}")
                with nexus_process(nexus_bin, proxy, ready=b"TUN listening on nx-strict"):
                    tcp_echo_check(socket.AF_INET, "192.0.2.2", 18080, b"strict-proxy-tcp")
                    udp_echo_check(socket.AF_INET6, "2001:db8:1::2", 18080, b"strict-proxy-udp")

            ip("-4", "rule", "add", "priority", "10000", "lookup", "main")
            conflict_rules = rules()
            failed = subprocess.run(cli, capture_output=True, text=True, timeout=10)
            if not failed.returncode or "TUN strict-route installation failed" not in failed.stderr:
                raise RuntimeError(f"strict-route conflict was not rejected: {failed.stderr}")
            if rules() != conflict_rules or subprocess.run(["ip", "link", "show", "nx-strict"],
                                                            capture_output=True).returncode == 0:
                raise RuntimeError("strict-route conflict changed existing policy or left the TUN device")
            ip("-4", "rule", "del", "priority", "10000", "lookup", "main")
            asyncio.run(check_metric_replacement(nexus_bin, config))
            assert rules() == saved_rules
            changed = subprocess.Popen(cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                assert b"TUN listening on nx-strict" in line(changed)
                ip("-4", "route", "add", "203.0.113.0/24", "dev", "nxphysical")
                _, output = changed.communicate(timeout=5)
                if not changed.returncode or b"TUN strict-route policy changed" not in output:
                    raise RuntimeError(f"strict-route drift did not stop the host: {output}")
            finally:
                if changed.poll() is None:
                    changed.terminate()
                    changed.wait(timeout=5)
            if rules() != saved_rules or "203.0.113.0/24" not in ip("-4", "route", "show", "dev", "nxphysical"):
                raise RuntimeError("strict-route cleanup did not preserve the external change")
    print("Strict TUN dual-stack TCP/UDP, direct and SS UoT bypass, unreachable guard, conflict, drift and cleanup passed")


def run_netns_inner(nexus_bin, ordered=False, native_ss=False):
    for cmd in (
        ["ip", "addr", "add", "10.88.0.2/32", "dev", "lo"],
        ["ip", "addr", "add", "10.88.0.3/32", "dev", "lo"],
        ["ip", "-6", "addr", "add", "fd88::2/128", "dev", "lo", "nodad", "noprefixroute"],
        ["ip", "-6", "addr", "add", "fd88::3/128", "dev", "lo", "nodad", "noprefixroute"],
        ["ip", "route", "add", "local", "10.88.0.2/32", "dev", "lo", "table", "100", "src", "10.88.0.3"],
        ["ip", "-6", "route", "add", "local", "fd88::2/128", "dev", "lo", "table", "100", "src", "fd88::3"],
        ["ip", "rule", "del", "priority", "0"],
        ["ip", "rule", "add", "priority", "1", "fwmark", "42", "lookup", "100"],
        ["ip", "rule", "add", "priority", "2", "to", "10.88.0.2/32", "table", "main"],
        ["ip", "rule", "add", "priority", "3", "lookup", "local"],
        ["ip", "-6", "rule", "del", "priority", "0"],
        ["ip", "-6", "rule", "add", "priority", "1", "fwmark", "42", "lookup", "100"],
        ["ip", "-6", "rule", "add", "priority", "2", "to", "fd88::2/128", "table", "main"],
        ["ip", "-6", "rule", "add", "priority", "3", "lookup", "local"],
    ):
        subprocess.run(cmd, check=True)

    with (tempfile.TemporaryDirectory(prefix="nexus-tun-e2e-") as tmp,
          echo_pair("10.88.0.2") as (tcp4_port, udp4_port),
          echo_pair("fd88::2", socket.AF_INET6) as (tcp6_port, udp6_port)):
        root = Path(tmp)
        key_f = root / "ss.key"
        key_f.write_text(base64.b64encode(os.urandom(16)).decode() + "\n")
        os.chmod(key_f, 0o600)

        # 1. TUN -> direct TCP/UDP (IPv4 + IPv6) + block CIDR rule
        block_rule = root / "block.kdl"
        block_rule.write_text('rule type="ip-cidr" value="10.88.0.99/32"\n')
        (root / "ingress.kdl").write_text(
            'rule type="source-interface" value="nx-e2e0"\n')
        (root / "all.kdl").write_text('rule type="ip-cidr" value="0.0.0.0/0"\nrule type="ip-cidr" value="::/0"\n')
        cfg_direct = root / "tun_direct.kdl"
        ingress = '''rules {
        - rule-set="blk" to="block"
        - rule-set="ingress" to="direct"
        - rule-set="all" to="block"
    }'''
        extra_sets = '        all format="kdl" path="all.kdl"'
        if ordered:
            (root / "payload.kdl").write_text('rule type="protocol" value="ssh"\nrule type="protocol" value="stun"\n')
            extra_sets = '        payload format="kdl" path="payload.kdl"'
            ingress = '''rules sniff-timeout-ms=60 unknown="skip" udp=#true {
        - action="reject" rule-set="blk"
        - action="bypass"
        - action="route-options" rule-set="ingress" connect-timeout-ms=2000
        - action="sniff"
        - action="reject" rule-set="payload"
        - action="bypass" rule-set="ingress" to="direct" connect-timeout-ms=3000
        - action="reject"
    }'''
        diag_control = root / "tun-reset.sock"
        cfg_direct.write_text(f'''
control socket="{diag_control}"
inbounds {{
  inbound "tun-in" type="tun" {{
      interface-name "nx-e2e0"
      inet4-address "10.88.0.1/24"
      inet6-address "fd88::1/64"
      mtu 1420
      auto-route #true
      socket-mark 42
  }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "block" type="block"
}}
routing {{
    rulesets {{
        blk format="kdl" path="block.kdl"
        ingress format="kdl" path="ingress.kdl"
{extra_sets}
    }}
    {ingress}
    final "direct"
}}
''')
        with nexus_process(nexus_bin, cfg_direct, ready=b"TUN listening on nx-e2e0"):
            for family, target in (("-4", "10.88.0.2"), ("-6", "fd88::2")):
                unmarked = subprocess.check_output(["ip", family, "route", "get", target], text=True)
                marked = subprocess.check_output(["ip", family, "route", "get", target, "mark", "42"], text=True)
                if "dev nx-e2e0" not in unmarked or "dev lo" not in marked:
                    raise RuntimeError(f"unexpected TUN/bypass route for {target}: {unmarked} {marked}")
            for family, target in (("-4", "198.51.100.1"), ("-6", "2001:db8::1")):
                route = subprocess.check_output(["ip", family, "route", "get", target], text=True)
                if "dev nx-e2e0" not in route:
                    raise RuntimeError(f"automatic route missed {target}: {route}")
            tcp_echo_check(socket.AF_INET, "10.88.0.2", tcp4_port, b"tun-v4-tcp-" * 64)
            udp_echo_check(socket.AF_INET, "10.88.0.2", udp4_port, b"tun-v4-udp-ok")
            tcp_echo_check(socket.AF_INET6, "fd88::2", tcp6_port, b"tun-v6-tcp-" * 64)
            udp_echo_check(socket.AF_INET6, "fd88::2", udp6_port, b"tun-v6-udp-ok")
            if ordered:
                stun = bytes.fromhex("000100002112a4420102030405060708090a0b0c")
                for family, host, tcp_port, udp_port in (
                        (socket.AF_INET, "10.88.0.2", tcp4_port, udp4_port),
                        (socket.AF_INET6, "fd88::2", tcp6_port, udp6_port)):
                    with socket.socket(family, socket.SOCK_STREAM) as client:
                        client.settimeout(2)
                        client.connect((host, tcp_port))
                        client.sendall(b"SSH-2.")
                        client.sendall(b"0-dropbear\r\n")
                        try:
                            response = client.recv(64)
                        except ConnectionResetError:
                            response = b""
                        if response:
                            raise RuntimeError(f"ordered TUN forwarded rejected SSH data: {response!r}")
                    with socket.socket(family, socket.SOCK_DGRAM) as client:
                        client.settimeout(.3)
                        client.sendto(stun, (host, udp_port))
                        try:
                            raise RuntimeError(f"ordered TUN forwarded STUN: {client.recv(64)!r}")
                        except TimeoutError:
                            pass
                        client.sendto(stun[:-1], (host, udp_port))
                        client.settimeout(2)
                        if client.recv(64) != stun[:-1]:
                            raise RuntimeError("ordered TUN did not recover on ordinary UDP")
            # A local peer accepts the request and closes without sending a response.
            with socket.socket() as silent, socket.socket() as client:
                silent.bind(("10.88.0.2", 0))
                silent.listen()
                silent.settimeout(4)
                client.settimeout(4)
                port = silent.getsockname()[1]
                client.connect(silent.getsockname())
                request = b"GET / HTTP/1.1\r\nHost: silent.test\r\n\r\n"
                client.sendall(request)
                with silent.accept()[0] as peer:
                    peer.settimeout(4)
                    assert exact(peer, len(request)) == request
                    rows = subprocess.check_output([tools_binary(nexus_bin), "control", diag_control,
                                                    "connections", "0"], text=True, timeout=5)
                    assert any(f"destination-port={port} " in row and "upload-only=1" in row
                               for row in rows.splitlines()), rows
                    client.shutdown(socket.SHUT_WR)
                assert not client.recv(64)
            lines = wait_for_control_logs(nexus_bin, diag_control, "tun", f"destination-port={port} outbound-index=")
            assert "event=126" in lines and "path=tun " in lines, lines

            def rejections():
                report = subprocess.check_output(
                    [tools_binary(nexus_bin), "control", diag_control, "diagnostics"], text=True, timeout=5)
                fields = dict(field.split("=", 1) for field in report.split() if "=" in field)
                return int(fields["tun-tcp-reject-resets"])

            before = rejections()
            # Blocked IPv4 target: user-space TCP engine accepts 3-way handshake and resets on route block
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as bs:
                    bs.settimeout(1.5)
                    bs.connect(("10.88.0.99", 80))
                    bs.sendall(b"blocked")
                    rx = bs.recv(64)
                    if rx:
                        raise RuntimeError(f"blocked target unexpectedly replied: {rx!r}")
            except OSError:
                pass
            if rejections() != before + 1:
                raise RuntimeError("expected one local TUN reset due to routing policy")
            search = "ip-version=4 route-rule=1 " if ordered else "TCP setup failed: reason=reject"
            lines = wait_for_control_logs(nexus_bin, diag_control, "tun", search)
            fields = ("event=124", "path=tun ", "reason=reject", "name=<redacted>")
            if not any(all(field in row for field in fields) for row in lines.splitlines()):
                raise RuntimeError(f"missing redacted TUN setup failure: {lines}")
        if subprocess.run(["ip", "link", "show", "nx-e2e0"], capture_output=True).returncode == 0:
            raise RuntimeError("nx-e2e0 remained after nxd exit")
        for family in ("-4", "-6"):
            routes = subprocess.check_output(["ip", family, "route", "show", "table", "main"], text=True)
            if "nx-e2e0" in routes:
                raise RuntimeError(f"{family} TUN routes survived shutdown: {routes}")
        print("E2E TUN -> direct IPv4/IPv6 TCP+UDP + block rule + clean teardown passed")

        # 2. TUN -> SS-2022 outbound -> SS-2022 Server (with socket-mark 42)
        ss_port = free_port()
        cfg_srv = root / "ss_srv.kdl"
        cfg_srv.write_text(f'''
inbounds {{
  inbound "ss-in" type="shadowsocks" {{
      listen host="127.0.0.1" port={ss_port}
      method "2022-blake3-aes-128-gcm"
      key-file "{key_f}"
  }}
}}
outbounds {{
  outbound "direct" type="direct" {{
      routing-mark 42
  }}
}}
routing {{ final "direct"; }}
''')
        cfg_tun_ss = root / "tun_ss.kdl"
        udp_mode = 'udp-mode "native"' if native_ss else 'udp-over-tcp "v2"'
        cfg_tun_ss.write_text(f'''
inbounds {{
  inbound "tun-in" type="tun" {{
      interface-name "nx-e2e1"
      inet4-address "10.88.0.1/24"
      inet6-address "fd88::1/64"
      mtu 1420
      socket-mark 42
  }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "ss" type="shadowsocks" {{
      server host="127.0.0.1" port={ss_port}
      method "2022-blake3-aes-128-gcm"
      key-file "{key_f}"
      {udp_mode}
  }}
}}
routing {{ final "ss"; }}
''')
        if ordered:
            text = cfg_tun_ss.read_text()
            cfg_tun_ss.write_text(text.replace('routing { final "ss"; }', '''routing {
    rules sniff-timeout-ms=60 unknown="skip" udp=#true {
      - action="route-options" connect-timeout-ms=2000
      - action="bypass" to="ss"
    }
    final "ss"
}'''))
        with (nexus_process(nexus_bin, cfg_srv, ready=b"shadowsocks listening on "),
              nexus_process(nexus_bin, cfg_tun_ss, ready=b"TUN listening on nx-e2e1")):
            tcp_echo_check(socket.AF_INET, "10.88.0.2", tcp4_port, b"tun-ss-v4-tcp-" * 32)
            udp_echo_check(socket.AF_INET, "10.88.0.2", udp4_port, b"tun-ss-v4-udp")
            tcp_echo_check(socket.AF_INET6, "fd88::2", tcp6_port, b"tun-ss-v6-tcp-" * 32)
            udp_echo_check(socket.AF_INET6, "fd88::2", udp6_port, b"tun-ss-v6-udp")
        print(f"E2E TUN -> SS-2022 {'native UDP' if native_ss else 'UoT'} outbound IPv4/IPv6 TCP+UDP passed")
        if not (ordered or native_ss):
            asyncio.run(check_quic_xudp(nexus_bin, root))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("nexus_bin", metavar="nxd")
    parser.add_argument("--ordered", action="store_true")
    parser.add_argument("--native-ss", action="store_true")
    parser.add_argument("--strict-inner", action="store_true", help=argparse.SUPPRESS)
    options = parser.parse_args()
    binary = str(Path(options.nexus_bin).resolve(strict=True))
    if "NEXUS_TEST_PARENT_NETNS" in os.environ:
        parent_namespace = os.environ["NEXUS_TEST_PARENT_NETNS"]
        enter_test_network()
        if options.strict_inner:
            run_strict_route(binary, parent_namespace)
        else:
            run_netns_inner(binary, ordered=options.ordered, native_ss=options.native_ss)
    else:
        isolated_network(__file__, *sys.argv[1:], timeout=60)
        if not (options.ordered or options.native_ss or options.strict_inner):
            isolated_network(__file__, binary, "--strict-inner", timeout=45)
            check_resolved_restart(binary)
