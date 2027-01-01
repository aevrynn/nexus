"""Loopback DERP relay and Tailscale control peer for the independently built Linux SDK."""
import base64
from contextlib import contextmanager, ExitStack
import ctypes as ct
from ctypes.util import find_library
import hashlib
import hmac
import json
import os
from pathlib import Path
import select
import socket
import time
import ssl
import struct
import sys
from tempfile import TemporaryDirectory

from e2e_harness import dns_request, exact, listener_ports, make_cert, nexus_process

HOST = "127.0.0.1"
SODIUM = ct.CDLL(find_library("sodium") or "libsodium.so.23")
assert SODIUM.sodium_init() >= 0


def call(function, size, *args):
    out = ct.create_string_buffer(size)
    if function(out, *args) != 0:
        raise ValueError(function.__name__)
    return out.raw


def keypair():
    secret = os.urandom(32)
    return call(SODIUM.crypto_scalarmult_base, 32, secret), secret


def read(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise EOFError(f"expected {size}, got {len(data)}")
    return data


def derp_frame(kind, data):
    return struct.pack("!BI", kind, len(data)) + data


class Peer:
    """A raw DERP or masked WebSocket peer, as in acme_derp_e2e_unit.cpp."""

    def __init__(self, stack, ctx, port, ws=False):
        self.ws = ws
        raw = stack.enter_context(socket.create_connection((HOST, port), timeout=5))
        self.sock = stack.enter_context(ctx.wrap_socket(raw, server_hostname="localhost"))
        self.stream = stack.enter_context(self.sock.makefile("rb"))
        upgrade = ("websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                   "Sec-WebSocket-Version: 13") if ws else "DERP"
        self.sock.sendall(f"GET /derp HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: {upgrade}\r\n\r\n".encode())
        assert self.stream.readline().startswith(b"HTTP/1.1 101 ")
        while (line := self.stream.readline()) != b"\r\n":
            assert line
        key = self.receive(1)
        assert len(key) == 40 and key[:8] == b"DERP\xf0\x9f\x94\x91"
        self.public, secret = keypair()
        nonce, info = os.urandom(24), b'{"version":2}'
        box = call(SODIUM.crypto_box_easy, len(info)+16, info, ct.c_ulonglong(len(info)), nonce, key[8:], secret)
        self.send(2, self.public + nonce + box)
        reply = self.receive(3)
        assert len(reply) > 40
        opened = call(SODIUM.crypto_box_open_easy, len(reply)-40, reply[24:], ct.c_ulonglong(len(reply)-24),
                      reply[:24], key[8:], secret)
        assert json.loads(opened)["version"] == 2

    def send(self, kind, body):
        wire = derp_frame(kind, body)
        if self.ws:
            mask = os.urandom(4)
            header = bytes([0x82, 0x80 | len(wire)]) if len(wire) < 126 else struct.pack("!BBH", 0x82, 254, len(wire))
            wire = header + mask + bytes(x ^ mask[i % 4] for i, x in enumerate(wire))
        self.sock.sendall(wire)

    def receive(self, expected):
        if self.ws:
            first, size = read(self.stream, 2)
            assert first == 0x82 and size < 127
            if size == 126:
                size = int.from_bytes(read(self.stream, 2), "big")
        kind, count = struct.unpack("!BI", read(self.stream, 5))
        assert kind == expected and count <= 65536 + 32, (kind, expected, count)
        if self.ws:
            assert size == count + 5
        return read(self.stream, count)


def verify_derp(core, root, cert, key, ctx):
    socks, port = listener_ports(2)
    cfg = root / "derp.kdl"
    cfg.write_text(f'''workers 1
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={socks}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
libraries {{ - "mesh-relay" module="derp"; }}
services {{
    mesh-relay "edge" {{
        options {{
            derp-server listen-host="{HOST}" listen-port={port} cert-file="{cert}" key-file="{key}" stun-enabled=#false
        }}
    }}
}}
''')
    with nexus_process(core, cfg), ExitStack() as stack:
        left = Peer(stack, ctx, port)
        verify_tailscale(core, root, cert, key, left, port, ctx)


def relay_packets(ctx, left, port):
    with ExitStack() as stack:
        right = Peer(stack, ctx, port, ws=True)
        for sender, target in ((left, right), (right, left)):
            msg = os.urandom(1024)
            sender.send(4, target.public + msg)
            assert target.receive(5) == sender.public + msg
            sender.send(0x12, msg[:8])
            assert sender.receive(0x13) == msg[:8]
    assert left.receive(8) == right.public + b"\x01"


def verify(core: Path):
    with TemporaryDirectory(prefix="sdk-mesh-") as tmp:
        root = Path(tmp)
        cert, key = make_cert(root)
        ctx = ssl.create_default_context(cafile=cert)
        ctx.set_alpn_protocols(["http/1.1"])
        verify_derp(core, root, cert, key, ctx)


def aead(key, data, aad=b"", counter=0, *, open_record=False):
    nonce = counter.to_bytes(12, "big")
    inputs = (data, ct.c_ulonglong(len(data)), aad, ct.c_ulonglong(len(aad)))
    if open_record:
        return call(SODIUM.crypto_aead_chacha20poly1305_ietf_decrypt, len(data)-16, None, None,
                    *inputs, nonce, key)
    return call(SODIUM.crypto_aead_chacha20poly1305_ietf_encrypt, len(data)+16, None,
                *inputs, None, nonce, key)


def expand(chain, data):
    key = hmac.new(chain, data, hashlib.blake2s).digest()
    first = hmac.new(key, b"\x01", hashlib.blake2s).digest()
    return first, hmac.new(key, first + b"\x02", hashlib.blake2s).digest()


def respond(init, public, secret):
    """Server side TS2021 Noise IK with disposable test keys."""
    assert len(init) == 101 and init[2:5] == b"\x01\x00\x60"
    version = int.from_bytes(init[:2], "big")
    remote = init[5:37]
    digest = chain = hashlib.blake2s(b"Noise_IK_25519_ChaChaPoly_BLAKE2s").digest()

    def mix(data):
        nonlocal digest
        digest = hashlib.blake2s(digest + data).digest()

    def derive(local, peer):
        nonlocal chain
        chain, key = expand(chain, call(SODIUM.crypto_scalarmult, 32, local, peer))
        return key

    mix(f"Tailscale Control Protocol v{version}".encode())
    mix(public)
    mix(remote)
    machine = aead(derive(secret, remote), init[37:85], digest, open_record=True)
    mix(init[37:85])
    assert aead(derive(secret, machine), init[85:], digest, open_record=True) == b""
    mix(init[85:])
    ephemeral, private = keypair()
    mix(ephemeral)
    derive(private, remote)
    tag = aead(derive(private, machine), b"", digest)
    return b"\x02\x00\x30" + ephemeral + tag, *expand(chain, b"")


def frame(kind, flags, stream=0, body=b""):
    return len(body).to_bytes(3, "big") + struct.pack("!BBI", kind, flags, stream) + body


class Channel:
    """Only the HTTP/2 exchanges needed by tailscale_zero_pin_mock_servers.hpp."""

    def __init__(self, sock, reader, rx, tx):
        self.sock, self.reader, self.rx, self.tx = sock, reader, rx, tx
        self.sent = self.received = 0
        self.pending = bytearray()

    def send(self, payload):
        wire = aead(self.tx, payload, counter=self.sent)
        self.sent += 1
        self.sock.sendall(struct.pack("!BH", 4, len(wire)) + wire)

    def take(self, size):
        while len(self.pending) < size:
            kind, length = struct.unpack("!BH", read(self.reader, 3))
            assert kind == 4 and 16 <= length <= 4093
            self.pending.extend(aead(self.rx, read(self.reader, length), counter=self.received, open_record=True))
            self.received += 1
        data = bytes(self.pending[:size])
        del self.pending[:size]
        return data

    def register(self):
        self.send(frame(4, 0))
        assert self.take(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        node = None
        requests = {}
        for _ in range(64):
            size = int.from_bytes(self.take(3), "big")
            kind, flags, stream = struct.unpack("!BBI", self.take(6))
            assert size <= 16384
            data = self.take(size)
            if kind == 4 and not flags & 1:
                self.send(frame(4, 1))
            if kind != 0:
                continue
            requests.setdefault(stream, bytearray()).extend(data)
            if not flags & 1:
                continue
            req = json.loads(requests.pop(stream))
            ok = frame(1, 4, stream, b"\x88")  # HPACK :status 200
            if "Auth" in req:
                assert req["Auth"]["AuthKey"] == "tskey-auth-sdk"
                node = req["NodeKey"]
                self.send(ok + frame(0, 1, stream, b'{"MachineAuthorized":true,"NodeKeyExpired":false}'))
            elif req.get("Stream"):
                assert node and node == req["NodeKey"] and node.startswith("nodekey:")
                self.stream = stream
                return node
            else:
                self.send(frame(1, 5, stream, b"\x88"))
        raise RuntimeError("missing map request")

    def deliver(self, body):
        data = struct.pack("<I", len(body)) + body
        self.send(frame(1, 4, self.stream, b"\x88") + frame(0, 0, self.stream, data))


def network_map(identity, node, peer, derp):
    def entry(identity, name, key):
        return {"ID": identity, "Name": f"{name}.tailnet-a.ts.net.", "Key": key, "HomeDERP": 901,
                "Addresses": [f"100.64.10.{identity}/32", f"fd7a:115c:a1e0::10:{identity}/128"],
                "MachineAuthorized": True}

    region = {"RegionID": 901, "RegionCode": "loc", "RegionName": "Local",
              "Nodes": [{"Name": "901a", "RegionID": 901, "CertName": "localhost", "IPv4": HOST,
                         "DERPPort": derp, "STUNPort": 0}]}
    return json.dumps({"MapSessionHandle": "sess-a", "Seq": 1, "Node": entry(identity, f"ts-{identity}", node),
                       "Peers": [entry(3-identity, f"ts-{3-identity}", peer)],
                       "DERPMap": {"Regions": {"901": region}}, "Domain": "tailnet-a.ts.net",
                       "DNSConfig": {"Proxied": True, "Domains": ["tailnet-a.ts.net"]},
                       "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [
                           {"IP": "*", "Ports": {"First": 10000, "Last": 10000}}]}]}).encode()


@contextmanager
def request(listener, ctx, method):
    sock, _ = listener.accept()
    with sock:
        sock.settimeout(5)
        with ctx.wrap_socket(sock, server_side=True) as tls, tls.makefile("rb") as reader:
            assert reader.readline().startswith(method)
            headers = {}
            while (line := reader.readline()) != b"\r\n":
                name, value = line.split(b":", 1)
                headers[name.lower()] = value.strip()
            yield tls, reader, headers


@contextmanager
def endpoint(core, root, cert, ctx, public, secret, identity):
    root.mkdir(mode=0o700)
    auth, state, cfg = root / "auth", root / "state", root / "ts.kdl"
    auth.write_text("tskey-auth-sdk\n")
    auth.chmod(0o600)
    state.mkdir(mode=0o700)
    with socket.create_server((HOST, 0)) as listener:
        listener.settimeout(6)
        ctrl = listener.getsockname()[1]
        socks, dns = listener_ports(1, tcp_udp=True)
        fields = f"""
    control-url "https://localhost:{ctrl}"
    control-address host="{HOST}" port={ctrl}
    control-server-name "localhost"
    discover-paths #false
"""
        # Run the same wire protocol through a native endpoint and a
        # separately declared library with the public mesh transport.
        library, kind = "", "tailscale"
        if identity == 2:
            image = json.dumps(str(core.with_name("nxd-tailscale.so")))
            library, kind = f'libraries {{ - "external" path={image}; }}', "external"
            fields = f'transport "mesh"\n    options {{ {fields} }}'
        cfg.write_text(f'''workers 1
{library}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={socks}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
endpoints {{ {kind} "ts-a" {{
    {fields}
    ca-file "{cert}"
    auth-key-file "{auth}"
    state-dir "{state}"
    hostname "ts-{identity}"
    ephemeral #true
}} }}
dns {{
    listen host="{HOST}" port={dns}
    servers {{ tailscale "mesh" endpoint="ts-a" accept-default-resolvers=#true accept-search-domain=#true; }}
    final "mesh"
}}
routing {{ final "ts-a"; }}
''')
        with nexus_process(core, cfg) as proc:
            with request(listener, ctx, b"GET /key") as (tls, _, _):
                body = json.dumps({"publicKey": "mkey:" + public.hex()}).encode()
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                            + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            with request(listener, ctx, b"POST /ts2021") as (tls, reader, headers):
                init = base64.b64decode(headers[b"x-tailscale-handshake"])
                reply, rx, tx = respond(init, public, secret)
                tls.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n"
                            b"Upgrade: tailscale-control-protocol\r\n\r\n" + reply)
                channel = Channel(tls, reader, rx, tx)
                yield channel, channel.register(), proc, socks, dns


def association(stack, socks, target):
    ctrl = stack.enter_context(socket.create_connection((HOST, socks), timeout=5))
    udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    udp.settimeout(8)
    ctrl.sendall(b"\x05\x01\x00")
    assert exact(ctrl, 2) == b"\x05\x00"
    ctrl.sendall(b"\x05\x03\x00\x01" + bytes(6))
    reply = exact(ctrl, 10)
    assert reply[:4] == b"\x05\x00\x00\x01"
    udp.connect((HOST, int.from_bytes(reply[8:], "big")))
    # Both single-worker endpoints assign their first UDP flow L3PortPool::kBegin.
    return udp, b"\x00\x00\x00\x01" + socket.inet_aton(target) + struct.pack("!H", 10000)


def verify_tailscale(core, root, cert, key, peer, derp, peer_ctx):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["http/1.1"])
    public, secret = keypair()
    with ExitStack() as stack:
        hosts = [stack.enter_context(endpoint(core, root / str(i), cert, ctx, public, secret, i)) for i in (1, 2)]
        assert hosts[0][1] != hosts[1][1]
        for i, (channel, node, *_) in enumerate(hosts):
            channel.deliver(network_map(i + 1, node, hosts[1 - i][1], derp))
        users = []
        for i, (_, _, proc, socks, dns) in enumerate(hosts):
            # The host reports a published lease on stderr using the endpoint
            # tag. The peer's node name is checked independently through DNS.
            deadline = time.monotonic() + 10
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([proc.stderr], [], [], left)[0]:
                    raise TimeoutError(f"endpoint {i+1} did not publish its mesh lease")
                message = proc.stderr.readline()
                if not message:
                    raise RuntimeError(f"endpoint {i+1} exited before publishing its lease")
                if b"Mesh endpoint ts-a ready on userspace port " in message:
                    break
            target = f"100.64.10.{2 - i}"
            assert dns_request(dns, f"ts-{2 - i}.tailnet-a.ts.net") == (0, target)
            users.append(association(stack, socks, target))
        relay_packets(peer_ctx, peer, derp)
        print("SDK DERP: TLS, authenticated raw and WebSocket peers, relay, ping and disconnect passed")
        # Both endpoints have a pending outbound when the peer initiates.
        # An early packet can precede the receiving SOCKS mapping. Retry on
        # readiness timeout, well before the first handshake retransmission.
        waiting = dict(users)
        deadline = time.monotonic() + 4
        payload = os.urandom(1024)
        while waiting:
            for udp, header in users:
                udp.send(header + payload)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"{len(waiting)} concurrent first sends still waiting for a peer")
            ready, _, _ = select.select(list(waiting), [], [], min(0.25, remaining))
            for udp in ready:
                assert udp.recv(2048) == waiting.pop(udp) + payload
        print("SDK Tailscale: control, registration, map, MagicDNS and bidirectional UDP over DERP passed")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(strict=True))
