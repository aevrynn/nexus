#!/usr/bin/env python3
"""DNS, routing and CLI integration tests:
1. Zero implicit DNS assertion during traffic rule matching
2. Passive dns.reverse-mapping routing + HTTPS(65)/SVCB(64) empty NOERROR
3. Managed remote rule-set + ETag 304 + atomic background hot-swap + offline cache
4. -D working root + -C config dir (.bak ignored, duplicate tag reports both files)
5. FakeIP exclusion for bootstrap DNS, resolver chains, policy views and cached answers
6. Truncated UDP answers retry over TCP through the same VLESS detour
7. Sniffed DNS candidates select a route without replacing a route-only IP target
"""
import argparse
import http.server
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

from dns_detour_support import test_detour_tcp_retry
from e2e_harness import (DnsPeer, SocksRejected, dns_request, exact, free_port, http_peer, listener_ports, make_cert,
                         nexus_process, socks5_connect, tcp_echo, tcp_responder, wire_name)


def build_dns_query(txid: int, domain: str, qtype: int) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + wire_name(domain) + struct.pack("!HH", qtype, 1)


def dns_udp_exchange(port: int, pkt: bytes) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3.0)
        s.sendto(pkt, ("127.0.0.1", port))
        return s.recvfrom(4096)[0]


def expect_blocked(port, host, dst_port):
    try:
        with socks5_connect(port, host, dst_port):
            raise AssertionError(f"{host} should have been blocked")
    except SocksRejected:
        pass


def test_bootstrap_fakeip(nexus_bin: Path, root: Path):
    contacts = []

    class BootstrapPeer(DnsPeer):
        def reply(self, packet):
            response = super().reply(packet)
            name, kind = self.queries[-1]
            if name == "bootstrap.test" and kind == 28:
                # AAAA SERVFAIL must not discard a valid IPv4 bootstrap endpoint.
                return response[:2] + b"\x81\x82" + response[4:]
            if name != "padding.test":
                return response
            # The payload fits the client's UDP limit once transport padding is removed.
            options = struct.pack("!HHH", 15, 2, 0) + struct.pack("!HH", 12, 600) + bytes(600)
            opt = struct.pack("!BHHIH", 0, 41, 1232, 0x8000, len(options)) + options
            return response[:10] + b"\0\1" + response[12:] + opt

    def proxy(conn):
        request = bytearray()
        while b"\r\n\r\n" not in request:
            request += exact(conn, 1)
            assert len(request) < 4096
        assert request.startswith(b"CONNECT ")
        contacts.append(request.split()[1])
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\nok")

    with (tcp_responder(proxy) as port, BootstrapPeer(a_names={"proxy.test", "dns.test", "mixed.test", "bootstrap.test", "padding.test"}) as resolver,
          DnsPeer(a_names={"chained.test"}) as nested):
        for protected in (False, True):
            # A reachable loopback address must still be rejected if it belongs to our pool.
            pool = "127.0.0.0/30" if protected else "127.0.0.4/30"
            reserved = "127.0.0.2" if protected else "127.0.0.5"
            state = root / f"bootstrap-{protected}"
            state.mkdir(mode=0o700)
            socks, dns = listener_ports(1, tcp_udp=True)
            cfg = root / "bootstrap.kdl"
            cfg.write_text(f'''
workers 1
state {{ directory "{state}"; }}
inbounds {{ socks5 "socks" {{ listen "127.0.0.1:{socks}"; authentication "none"; }}; }}
outbounds {{
    direct
    outbound "plain" type="http-connect" {{ server host="proxy.test" port={port}; domain-resolver "spy"; }}
    outbound "via-view" type="http-connect" {{ server host="mixed.test" port={port}; domain-resolver "dial"; }}
    outbound "via-dns" type="http-connect" {{ server host="chained.test" port={port}; domain-resolver "chain"; }}
}}
dns {{
    listen host="127.0.0.1" port={dns}
    servers {{
        udp "spy" host="127.0.0.1" port={resolver.port}
        udp "chain" host="dns.test" port={nested.port} domain-resolver="spy"
        udp "synth" host="127.0.0.1" port={resolver.port}
        server "padded" type="tcp" host="127.0.0.1" port={resolver.port}
        udp "partial" host="bootstrap.test" port={nested.port} domain-resolver="spy"
    }}
    fake-ip server="synth" ipv4-pool="{pool}" ipv6-pool="fd15:4231::/96"
    view "dial" final="spy"
    rules {{
        - domain="four.test" query-type="AAAA" action="predefined" rcode="NOERROR"
        - domain="four.test" to="synth" speculative=#true
        - domain="six.test" query-type="A" action="predefined" rcode="NOERROR"
        - domain="six.test" to="synth"
        - domain="padding.test" to="padded"
        - domain="chained.test" to="partial"
        - domain "mixed.test" query-type="A" action="predefined" rcode="NOERROR" {{
            record section="answer" name="@" type="A" ttl=60 address="{reserved}"
            record section="answer" name="@" type="A" ttl=60 address="127.0.0.1"
        }}
    }}
    final "spy"
}}
routing {{ rules {{ - port 445 to="via-view"; - port 444 to="via-dns"; - port 443 to="plain"; - final "direct"; }}; }}
''')
            resolver.queries.clear()
            nested.queries.clear()
            contacts.clear()
            with nexus_process(nexus_bin, cfg):
                for name, blocked in (("four.test", 28), ("six.test", 1)):
                    reply = dns_udp_exchange(dns, build_dns_query(0x4000 + blocked, name, blocked))
                    _, flags, _, answers, _, _ = struct.unpack_from("!6H", reply)
                    assert flags & 15 == 0 and answers == 0, (name, flags, answers)
                assert not any(name in ("four.test", "six.test") for name, _ in resolver.queries)
                for txid in (0x4100, 0x4101):
                    query = build_dns_query(txid, "padding.test", 1)
                    query = query[:10] + b"\0\1" + query[12:] + struct.pack("!BHHIH", 0, 41, 512, 0x8000, 0)
                    reply = dns_udp_exchange(dns, query)
                    rid, flags, _, answers, _, extra = struct.unpack_from("!6H", reply)
                    assert rid == txid and not flags & 0x020f and answers == extra == 1
                    assert reply.endswith(struct.pack("!BHHIHHHH", 0, 41, 1232, 0x8000, 6, 15, 2, 0))
                assert resolver.queries.count(("padding.test", 1)) == 1, resolver.queries
                if not protected:
                    reply = dns_udp_exchange(dns, build_dns_query(0x4102, "chained.test", 1))
                    assert struct.unpack_from("!H", reply, 6)[0] == 1
                    assert ("bootstrap.test", 1) in resolver.queries and ("bootstrap.test", 28) in resolver.queries
                    nested.queries.clear()
                for target in (445, 444, 443, 443):
                    if protected:
                        expect_blocked(socks, "127.0.0.42", target)
                    else:
                        with socks5_connect(socks, "127.0.0.42", target) as conn:
                            assert exact(conn, 2) == b"ok"
            # The second request for the same proxy uses its cached address.
            assert resolver.queries.count(("proxy.test", 1)) == 1 and ("dns.test", 1) in resolver.queries, resolver.queries
            assert bool(nested.queries) == (not protected), nested.queries
            assert len(contacts) == (0 if protected else 4), contacts
    print("FakeIP bootstrap isolation PASSED", flush=True)


def test_sniffed_route_only(nexus_bin: Path, root: Path):
    request = b"GET / HTTP/1.1\r\nHost: sniff.test\r\n\r\n"
    contacts = []

    def proxy(conn):
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            header += exact(conn, 1)
            assert len(header) < 4096
        assert header.startswith(b"CONNECT "), header
        contacts.append(header.split()[1])
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        # The sniffed bytes must precede the next client write exactly once.
        assert exact(conn, len(request) + 1) == request + b"!"
        conn.sendall(b"ok")

    with tcp_responder(proxy) as port, DnsPeer(a_names={"sniff.test"}) as dns:
        socks = free_port()
        cfg = root / "sniff-route-only.kdl"
        cfg.write_text(f'''
workers 1
inbounds {{ socks5 "socks" {{ listen "127.0.0.1:{socks}"; authentication "none"; }}; }}
outbounds {{
    direct
    outbound "via" type="http-connect" {{ server host="127.0.0.1" port={port}; }}
}}
dns {{
    reverse-mapping #true
    servers {{ udp "spy" host="127.0.0.1" port={dns.port}; }}
    final "spy"
}}
routing {{
    rules sniff-timeout-ms=1000 unknown="skip" udp=#false {{
        - action="sniff" sniffer="http" override-destination=#true {{ port 444; }}
        - action="sniff" sniffer="http"
        - action="resolve" strategy="ipv4-only" route-only=#true
        - action="route" to="via" override-port=8443 {{ ip-cidr "127.0.0.1/32"; }}
        - action="reject"
    }}
    final "direct"
}}
''')
        with nexus_process(nexus_bin, cfg):
            for dst_port, authority in ((443, b"192.0.2.42:8443"), (444, b"sniff.test:8443")):
                with socket.create_connection(("127.0.0.1", socks), timeout=5) as conn:
                    conn.sendall(b"\x05\x01\x00")
                    assert exact(conn, 2) == b"\x05\x00"
                    target = socket.inet_aton("192.0.2.42") + struct.pack("!H", dst_port)
                    conn.sendall(b"\x05\x01\x00\x01" + target + request)
                    assert exact(conn, 10)[:4] == b"\x05\x00\x00\x01"
                    conn.sendall(b"!")
                    assert exact(conn, 2) == b"ok"
                    assert contacts[-1] == authority, contacts
        assert len(contacts) == 2 and ("sniff.test", 1) in dns.queries, (contacts, dns.queries)


def test_zero_implicit_dns_and_reverse_mapping(nexus_bin: Path, root: Path):
    spy = DnsPeer(a_names={"vip.reverse.test"})
    socks_port, dns_port = listener_ports(1, tcp_udp=True)
    cfg_path = root / "reverse.kdl"
    cfg_path.write_text(f'''
inbounds {{
  inbound "socks" type="socks5" {{
      listen host="127.0.0.1" port={socks_port}
      authentication "none"
  }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "block" type="block"
}}
dns {{
    listen host="127.0.0.1" port={dns_port}
    reverse-mapping #true
    servers {{
        server "spy" type="udp" host="127.0.0.1" port={spy.port}
    }}
    rules {{
        - ip-match-ptr=#true action="reject" rcode="NXDOMAIN" {{
            ip-cidr "192.0.2.0/24"
        }}
        - domain-suffix="in-addr.arpa" action="predefined" rcode="NOERROR"
        - domain-suffix="reverse.test" query-type="HTTPS" action="predefined" rcode="NOERROR"
        - domain-suffix="reverse.test" query-type="SVCB" action="predefined" rcode="NOERROR"
    }}
    final "spy"
}}
routing {{
    rulesets {{
        geoip-like {{
            ip-cidr "10.0.0.0/8"
        }}
        vip-domains {{
            domain "vip.reverse.test"
        }}
        blocked-explicit {{
            domain "never-dns.test"
        }}
    }}
    rules sniff-timeout-ms=500 unknown="skip" udp=#false {{
        - action="route" rule-set="geoip-like" to="block"
        - action="route" rule-set="blocked-explicit" to="block"
        - action="route" rule-set="vip-domains" domain-source="reverse" to="block"
    }}
    final "direct"
}}
''')
    with spy:
        with tcp_echo() as echo_port, nexus_process(nexus_bin, cfg_path):
            # 1. Zero implicit DNS: domain target traverses ip-cidr rule BEFORE explicit domain block rule.
            # Must be rejected by blocked-explicit with ZERO DNS queries sent to spy!
            before = len(spy.queries)
            expect_blocked(socks_port, "never-dns.test", echo_port)
            assert len(spy.queries) == before, f"Implicit DNS query leaked during route matching: {spy.queries}"

            # 2. HTTPS (65) and SVCB (64) return instant empty NOERROR with zero upstream DNS queries!
            for qtype in (65, 64):
                reply = dns_udp_exchange(dns_port, build_dns_query(0x4200 + qtype, "vip.reverse.test", qtype))
                flags, qd, an = struct.unpack("!HHH", reply[2:8])
                assert (flags & 0x000F) == 0 and an == 0, f"expected empty NOERROR for qtype={qtype}"
            assert len(spy.queries) == before, f"predefined HTTPS/SVCB leaked to upstream: {spy.queries}"

            # Only PTR for the selected prefix uses the address rule. Neither
            # its positive nor its negative cases should need a DNS response.
            for host, kind, rcode in (("8.2.0.192.in-addr.arpa", 12, 3),
                                      ("8.2.0.192.in-addr.arpa", 1, 0),
                                      ("8.3.0.192.in-addr.arpa", 12, 0)):
                reply = dns_udp_exchange(dns_port, build_dns_query(0x4300 + kind, host, kind))
                flags, _, answers = struct.unpack("!HHH", reply[2:8])
                assert (flags & 15, answers) == (rcode, 0), (host, kind, flags, answers)
            assert len(spy.queries) == before, spy.queries

            # 3. Before DNS A query, numeric 127.0.0.1:<echo> is NOT in reverse cache -> direct succeeds!
            with socks5_connect(socks_port, "127.0.0.1", echo_port) as conn:
                conn.sendall(b"before-rev")
                assert exact(conn, 10) == b"before-rev"

            # 4. Perform real DNS A query for vip.reverse.test -> passively records 127.0.0.1 -> vip.reverse.test
            reply = dns_udp_exchange(dns_port, build_dns_query(0x4301, "vip.reverse.test", 1))
            flags, qd, an = struct.unpack("!HHH", reply[2:8])
            assert (flags & 0x000F) == 0 and an == 1
            assert len(spy.queries) == before + 1

            # 5. Now numeric 127.0.0.1:<echo> matches domain-source="reverse" rule-set "vip-domains" -> BLOCKED!
            # And STILL emits zero additional DNS queries!
            expect_blocked(socks_port, "127.0.0.1", echo_port)
            assert len(spy.queries) == before + 1, "reverse lookup unexpectedly emitted DNS traffic!"
        print("Zero implicit DNS + HTTPS/SVCB predefined NOERROR + passive reverse-mapping PASSED", flush=True)


def test_remote_ruleset_etag_hotswap_and_offline_cache(nexus_bin: Path, root: Path):
    cert, key = make_cert(root)
    state = {"etag": '"v1"', "body": b'domain "blocked-v1.test"\n', "confirmed": None}
    changed = threading.Condition()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            with changed:
                inm = self.headers.get("If-None-Match")
                if inm == state["etag"]:
                    state["confirmed"] = inm
                    changed.notify_all()
                    self.send_response(304)
                    self.send_header("ETag", state["etag"])
                    self.end_headers()
                    return
                body = state["body"]
                etag = state["etag"]
            self.send_response(200)
            self.send_header("ETag", etag)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    spy = DnsPeer(a_names={"localhost", "blocked-v1.test", "blocked-v2.test"})
    cache_dir = root / "cache"
    cache_dir.mkdir(mode=0o700)
    socks_port = free_port()
    cfg_path = root / "remote.kdl"
    with spy, tcp_echo() as echo_port:
        def check_rules(blocked, allowed, payload):
            expect_blocked(socks_port, blocked, echo_port)
            with socks5_connect(socks_port, allowed, echo_port) as conn:
                conn.sendall(payload)
                assert exact(conn, len(payload)) == payload

        with http_peer(Handler, ctx) as http_port:
            cfg_path.write_text(f'''
log {{
    level "debug"
    privacy "verbose"
}}
state {{
    cache-directory "{cache_dir}"
}}
inbounds {{
  inbound "socks" type="socks5" {{
      listen host="127.0.0.1" port={socks_port}
      authentication "none"
  }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "block" type="block"
}}
dns {{
    servers {{
        server "spy" type="udp" host="127.0.0.1" port={spy.port}
    }}
    final "spy"
}}
http-clients {{
    default "direct-http"
    direct-http {{
        outbound "direct"
        domain-resolver "spy"
        ca-file "{cert}"
        protocol "http/1.1"
    }}
}}
routing {{
    rulesets {{
        dyn url="https://127.0.0.1:{http_port}/rules.kdl" format="kdl" update-interval-ms=1000
    }}
    rules sniff-timeout-ms=500 unknown="skip" udp=#false {{
        - action="route" rule-set="dyn" to="block"
    }}
    final "direct"
}}
''')
            with nexus_process(nexus_bin, cfg_path):
                check_rules("blocked-v1.test", "blocked-v2.test", b"ok-v1")
                # A conditional request for the new ETag follows the successful refresh.
                with changed:
                    assert changed.wait_for(lambda: state["confirmed"] == '"v1"', 5), state
                    state["etag"] = '"v2"'
                    state["body"] = b'domain "blocked-v2.test"\n'
                    assert changed.wait_for(lambda: state["confirmed"] == '"v2"', 6), state
                check_rules("blocked-v2.test", "blocked-v1.test", b"ok-v2")

        # The server is now closed. Only the persisted v2 cache is available.
        with nexus_process(nexus_bin, cfg_path):
            check_rules("blocked-v2.test", "blocked-v1.test", b"offline")
    print("Remote rule-set + ETag 304 + atomic hot-swap + offline cache fallback PASSED", flush=True)


def test_working_dir_and_config_dir_cli(nexus_bin: Path, root: Path):
    wd = root / "state-wd"
    cfgd = root / "conf.d"
    wd.mkdir()
    cfgd.mkdir()
    (wd / "rel-rules.kdl").write_text('domain "rel.example"\n')
    (cfgd / "00-base.kdl").write_text('')
    (cfgd / "10-main.kdl").write_text('''inbounds {
  inbound "socks" type="socks5" {
      listen host="127.0.0.1" port=18080
      authentication "none"
  }
}
outbounds {
  outbound "direct" type="direct"
  outbound "block" type="block"
}
routing {
    rulesets { local path="rel-rules.kdl" format="kdl"; }
    rules { - rule-set="local" to="block"; }
    final "direct"
}
''')
    (cfgd / "10-main.kdl.bak").write_text("CORRUPT BACKUP IGNORED {{{")
    res = subprocess.run([str(nexus_bin), "-D", str(wd), "check", "-C", str(cfgd)],
                         capture_output=True, text=True)
    assert res.returncode == 0 and "configuration valid" in res.stdout, f"check failed: {res.stdout} {res.stderr}"
    (cfgd / "20-dup.kdl").write_text('inbounds { inbound "socks" type="socks5" { listen host="127.0.0.1" port=18081; authentication "none"; }; }\n')
    dup = subprocess.run([str(nexus_bin), "-D", str(wd), "check", "-C", str(cfgd)],
                         capture_output=True, text=True)
    assert dup.returncode != 0 and "20-dup.kdl" in dup.stderr and "10-main.kdl" in dup.stderr, dup.stderr
    print("-D working root + -C config dir (.bak ignored & duplicate diagnostics) PASSED", flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary", type=Path)
    args = p.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="nexus-reverse-ruleset-e2e-") as d:
        root = Path(d)
        test_zero_implicit_dns_and_reverse_mapping(binary, root)
        test_sniffed_route_only(binary, root)
        test_detour_tcp_retry(binary, root, build_dns_query)
        test_bootstrap_fakeip(binary, root)
        test_remote_ruleset_etag_hotswap_and_offline_cache(binary, root)
        test_working_dir_and_config_dir_cli(binary, root)
    print(f"DNS AND RULE-SET INTEGRATION TESTS PASSED [{binary.name}]", flush=True)


if __name__ == "__main__":
    main()
