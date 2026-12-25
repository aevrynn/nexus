"""Shared loopback / netns / DNS / reload test harness for Nexus E2E suites."""
import argparse
import contextlib
import errno
import http.server
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path


def ip(*args, prefix=()):
    return subprocess.check_output([*prefix, "ip", *args], text=True, timeout=3)


def isolated_network(*args, timeout=None):
    env = dict(os.environ, NEXUS_TEST_PARENT_NETNS=os.readlink("/proc/self/ns/net"))
    # A root runner already owns the network namespace. Remapping root into a
    # child user namespace loses access to the runner's private checkout.
    flags = "-n" if os.geteuid() == 0 else "-Urn"
    subprocess.run(["unshare", flags, "--", sys.executable, *args], env=env, check=True, timeout=timeout)


def enter_test_network():
    parent = os.environ.pop("NEXUS_TEST_PARENT_NETNS", None)
    if not parent or parent == os.readlink("/proc/self/ns/net"):
        raise RuntimeError("test requires an isolated network namespace")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected a fresh loopback network")
    ip("link", "set", "lo", "up")


@contextlib.contextmanager
def peer_network():
    waiter = "import sys; print('ready', flush=True); sys.stdin.read()"
    with process(["unshare", "-n", sys.executable, "-c", waiter], stdin=subprocess.PIPE) as peer:
        if line(peer) != b"ready\n" or os.readlink(f"/proc/{peer.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
            raise RuntimeError("peer network namespace was not isolated")
        prefix = ("nsenter", "-t", str(peer.pid), "-n")
        ip("link", "set", "lo", "up", prefix=prefix)
        yield peer.pid, prefix


def eventually(predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise RuntimeError("state did not converge")


@contextlib.contextmanager
def process(args, **kwargs):
    child = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
        try:
            out, err = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            out, err = child.communicate(timeout=3)
            raise RuntimeError(f"child failed to drain: {args[0]}, {out!r}, {err!r}")
        if child.returncode not in (0, -15):
            raise RuntimeError(f"child exit {child.returncode}: {out!r}, {err!r}")


def line(child):
    if not select.select([child.stdout], [], [], 10)[0]:
        raise RuntimeError("child startup deadline")
    value = child.stdout.readline()
    if not value:
        raise RuntimeError("child exited before ready")
    return value


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


reserve = free_port


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise RuntimeError(f"unexpected EOF after {len(result)}/{size} bytes")
        result.extend(chunk)
    return bytes(result)


def question(packet):
    pos, labels = 12, []
    while packet[pos]:
        size = packet[pos]
        labels.append(packet[pos + 1:pos + size + 1].decode("ascii"))
        pos += size + 1
    pos += 1
    return ".".join(labels).lower(), int.from_bytes(packet[pos:pos + 2], "big"), pos + 4


def wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def dns_request(port, name, transport=socket.SOCK_DGRAM, identifier=0x1234, kind=1):
    query = struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + wire_name(name) + struct.pack("!HH", kind, 1)
    if transport == socket.SOCK_STREAM:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
            client.sendall(struct.pack("!H", len(query)) + query)
            wire = exact(client, int.from_bytes(exact(client, 2), "big"))
    else:
        with socket.socket(socket.AF_INET, transport) as client:
            client.settimeout(3)
            client.sendto(query, ("127.0.0.1", port))
            wire = client.recv(1024)
    reply_id, flags, questions, answers = struct.unpack_from("!4H", wire)
    assert (reply_id, questions) == (identifier, 1)
    family, width = (socket.AF_INET, 4) if kind == 1 else (socket.AF_INET6, 16)
    return flags & 15, socket.inet_ntop(family, wire[-width:]) if answers else None


def bind_same_port(endpoints, port=0, ipv6_only=False):
    for attempt in range(16):
        selected = port
        with contextlib.ExitStack() as pending:
            sockets = []
            try:
                for family, kind, host in endpoints:
                    sock = pending.enter_context(socket.socket(family, kind))
                    if ipv6_only and family == socket.AF_INET6:
                        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    sock.bind((host, selected))
                    selected = sock.getsockname()[1]
                    sockets.append(sock)
            except OSError as error:
                if port or error.errno != errno.EADDRINUSE or attempt == 15:
                    raise
            else:
                pending.pop_all()
                return selected, sockets


def listener_ports(tcp, *, dns=False):
    """Reserve distinct TCP listeners and optionally a final port for both DNS transports."""
    stream = (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1")
    datagram = (socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1")
    with contextlib.ExitStack() as pending:
        ports = []
        for index in range(tcp + int(dns)):
            port, sockets = bind_same_port((stream, datagram) if index == tcp else (stream,))
            for sock in sockets:
                pending.enter_context(sock)
            ports.append(port)
        return ports


class DnsPeer:
    def __init__(self, ipv6=False, host=None, port=0):
        self.ipv6, self.stop, self.seen, self.errors = ipv6, threading.Event(), [], []
        self.family = socket.AF_INET6 if ipv6 else socket.AF_INET
        self.host = host or ("::1" if ipv6 else "127.0.0.1")
        self.aliases, self.no_data, self.drop, self.gates, self.delays = {}, set(), set(), {}, {}
        self.ipv4_answer = "127.0.0.1"
        self.port, (self.udp, self.tcp) = bind_same_port((
            (self.family, socket.SOCK_DGRAM, self.host), (self.family, socket.SOCK_STREAM, self.host),
        ), port)
        self.tcp.listen(32)
        self.udp.settimeout(0.1)
        self.tcp.settimeout(0.1)
        self.threads = [threading.Thread(target=self.serve_udp), threading.Thread(target=self.serve_tcp)]

    def reply(self, packet, transport):
        name, kind, end = question(packet)
        self.seen.append((name, kind, transport))
        if delay := self.delays.get((name, kind)):
            time.sleep(delay)
        if gate := self.gates.get((name, kind)):
            if not gate.wait(4):
                raise RuntimeError("DNS test gate timed out")
        mode = name.split(".")[0]
        if (name, kind) in self.drop or (mode == "pending" and kind == 28):
            return None
        if mode == "coalesce":
            time.sleep(0.1)
        nx = mode == "nx" or (mode == "conflict" and kind == 28)
        nodata = (name, kind) in self.no_data or (name == "upstream.test" and kind == 28) or (mode == "no-a" and kind == 1) or \
            (mode == "no-b" and kind == 28) or (mode == "conflict" and kind == 1)
        code = 3 if nx else 5 if mode == "refused" else 2 if mode == "servfail" and kind == 28 else 0
        records, authority = b"", b""
        if nodata or nx:
            authority = b"\xc0\x0c\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x18\xc0\x0c\xc0\x0c" + bytes(16) + struct.pack("!I", 60)
        elif code == 0:
            terminal = ("a.test" if kind == 1 else "b.test") if mode == "mismatch" else \
                "canonical.test" if mode == "alias" else self.aliases.get(name, name)
            owner = b"\xc0\x0c"
            if terminal != name:
                cname = wire_name(terminal)
                records += owner + b"\x00\x05\x00\x01\x00\x00\x00\x3c" + struct.pack("!H", len(cname)) + cname
                owner = cname
            count = (40 if kind == 1 else 25) if mode == "many" else (33 if kind == 1 else 31) if mode == "limit" else 1
            address = socket.inet_pton(socket.AF_INET if kind == 1 else socket.AF_INET6, self.ipv4_answer if kind == 1 else "::1")
            record = owner + struct.pack("!HHIH", kind, 1, 60, len(address)) + address
            records += record * count
        count = 0 if nodata or code else (1 + (terminal != name) if mode not in ("many", "limit") else count)
        return packet[:2] + struct.pack("!HHHHH", 0x8180 | code, 1, count, int(bool(authority)), 0) + packet[12:end] + records + authority

    def serve_udp(self):
        try:
            while not self.stop.is_set():
                try:
                    packet, peer = self.udp.recvfrom(4096)
                except TimeoutError:
                    continue
                response = self.reply(packet, "udp")
                if response is not None:
                    self.udp.sendto(response, peer)
        except Exception as error:
            self.errors.append(error)

    def serve_tcp(self):
        try:
            while not self.stop.is_set():
                try:
                    peer, _ = self.tcp.accept()
                except TimeoutError:
                    continue
                with peer:
                    peer.settimeout(3)
                    packet = exact(peer, int.from_bytes(exact(peer, 2), "big"))
                    response = self.reply(packet, "tcp")
                    if response is None:
                        self.stop.wait(5)
                    else:
                        peer.sendall(struct.pack("!H", len(response)) + response)
        except Exception as error:
            self.errors.append(error)

    def count(self, name, kind):
        return sum(item[:2] == (name, kind) for item in self.seen)

    def __enter__(self):
        for thread in self.threads:
            thread.start()
        return self

    def __exit__(self, kind, *_):
        self.stop.set()
        for thread in self.threads:
            thread.join(6)
        self.udp.close()
        self.tcp.close()
        if kind is None and self.errors:
            raise self.errors[0]


class Echo:
    def __init__(self):
        self.stop, self.errors, self.threads = threading.Event(), [], []
        self.accepted, self.received = [], []
        self.port, self.sockets = bind_same_port([
            (family, kind, host)
            for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)
        ], ipv6_only=True)
        for sock in self.sockets:
            sock.settimeout(0.1)
            if sock.type == socket.SOCK_STREAM:
                sock.listen(64)
            self.threads.append(threading.Thread(target=self.serve, args=(sock, sock.type)))

    def serve(self, sock, kind):
        try:
            while not self.stop.is_set():
                try:
                    if kind == socket.SOCK_DGRAM:
                        data, peer = sock.recvfrom(65535)
                        self.received.append(data)
                        sock.sendto(data, peer)
                    else:
                        peer, _ = sock.accept()
                        self.accepted.append(sock.family)
                        with peer:
                            peer.settimeout(3)
                            data = peer.recv(4096)
                            if data:
                                peer.sendall(data)
                except TimeoutError:
                    continue
        except Exception as error:
            self.errors.append(error)

    def __enter__(self):
        for thread in self.threads:
            thread.start()
        return self

    def __exit__(self, kind, *_):
        self.stop.set()
        for thread in self.threads:
            thread.join(4)
        for sock in self.sockets:
            sock.close()
        if kind is None and self.errors:
            raise self.errors[0]


@contextlib.contextmanager
def nexus_process(binary, config, listeners=1):
    proc = subprocess.Popen(["stdbuf", "-oL", binary, "run", "--config", config],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        for _ in range(listeners):
            if not select.select([proc.stdout], [], [], 5)[0] or b"listening" not in proc.stdout.readline():
                raise RuntimeError("Nexus listener did not start")
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        _, diagnostics = proc.communicate(timeout=5)
        if proc.returncode:
            raise RuntimeError(f"Nexus exit {proc.returncode}: {diagnostics!r}")


def reload_signal(proc, failure=None):
    proc.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 8
    diagnostics = []
    while time.monotonic() < deadline:
        if not select.select([proc.stderr], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        raw = proc.stderr.readline()
        if not raw:
            break
        diagnostics.append(raw)
        _, _, message = raw.partition(b" generation=")
        if message:
            _, _, raw = message.partition(b" ")
        if raw == b"traffic rules reloaded\n" and failure is None:
            return
        if raw.startswith(b"listeners reloaded generation=") and failure is None:
            return int(raw.removeprefix(b"listeners reloaded generation="))
        if raw.startswith(b"traffic rule reload failed:") and failure is not None and failure in raw:
            return
        if raw.startswith((b"traffic rules reloaded", b"listeners reloaded", b"traffic rule reload failed:")):
            break
    raise AssertionError(f"unexpected reload result: {diagnostics!r}")


class Probe(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        assert self.path == "/health"
        status = self.server.reply
        if status is None:
            self.server.asked.set()
            self.server.release.wait(2)
            status = 204
        self.send_response(status)
        self.end_headers()

    def log_message(self, *_):
        pass


def check_group_probe(binary, root, prefix):
    address = "192.0.2.2"
    command = [*prefix, "ip", "addr", "show", "dev", "nxpeer"]
    assert address in subprocess.check_output(command, text=True)
    relay = f"""import http.server, sys
sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})
from e2e_harness import Probe
with http.server.ThreadingHTTPServer(({address!r}, 0), Probe) as server:
    server.reply = 204
    print(server.server_port, flush=True)
    server.serve_forever()
"""
    config, control = root / "tun-group.kdl", root / "tun-group.sock"
    with process([*prefix, "python3", "-c", relay]) as sample:
        port = int(line(sample))
        config.write_text(f'''schema-version 1
role "client"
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
        with process(["stdbuf", "-oL", binary, "run", "--config", config]) as nexus:
            assert b"TUN listening on nx-strict" in line(nexus)
            def checked():
                result = subprocess.run([binary, "control", control, "group-health", "backup"],
                                        capture_output=True, text=True, timeout=4)
                return result.returncode == 0 and "member=direct state=up" in result.stdout
            eventually(checked)
    print("Outbound group probe uses routed TUN's marked socket and executor")


def run_echo_server():
    sockets = []
    workers = []
    connections = []
    stopping = threading.Event()

    def reply_tcp(client):
        with client:
            client.settimeout(0.25)
            while not stopping.is_set():
                try:
                    data = client.recv(4096)
                    if not data:
                        return
                    client.sendall(data)
                except TimeoutError:
                    continue
                except (BrokenPipeError, ConnectionResetError):
                    return

    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        for port in (18080, 18081):
            sock = socket.socket(socket.AF_INET6, kind)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            sock.bind(("::", port))
            sock.settimeout(0.1)
            if kind == socket.SOCK_STREAM:
                sock.listen(4)
            sockets.append(sock)

            def reply(sock=sock, kind=kind):
                while not stopping.is_set():
                    try:
                        if kind == socket.SOCK_DGRAM:
                            data, remote = sock.recvfrom(4096)
                            sock.sendto(data, remote)
                        else:
                            client, _ = sock.accept()
                            conn = threading.Thread(target=reply_tcp, args=(client,))
                            connections.append(conn)
                            conn.start()
                    except TimeoutError:
                        continue

            worker = threading.Thread(target=reply)
            worker.start()
            workers.append(worker)
    try:
        os.write(sys.stdout.fileno(), b"ready\n")
        sys.stdin.buffer.read(1)
    finally:
        stopping.set()
        for worker in workers:
            worker.join()
        for conn in connections:
            conn.join()
        for sock in sockets:
            sock.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Shared E2E helper")
    parser.add_argument("--echo", action="store_true")
    if parser.parse_args().echo:
        run_echo_server()
