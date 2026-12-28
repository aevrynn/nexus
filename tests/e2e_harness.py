"""Shared loopback / netns / DNS / reload test harness for Nexus E2E suites."""
import argparse
import asyncio
import concurrent.futures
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


@contextlib.contextmanager
def process(args, **kwargs):
    kwargs.setdefault("stderr", subprocess.PIPE)
    child = subprocess.Popen(args, stdout=subprocess.PIPE, **kwargs)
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


def core_binary(path=None):
    """Prefer the requested binary over any local build or stale artifact."""
    if chosen := path or os.environ.get("NEXUS_BIN"):
        return Path(chosen).resolve(strict=True)
    target = Path(__file__).resolve().parents[1] / "target"
    binary = max(target.glob("**/bin/nxd"), key=lambda p: p.stat().st_mtime_ns, default=None)
    if binary is None:
        raise FileNotFoundError("No built core found. Set NEXUS_BIN to the binary to test.")
    return binary


def tools_binary(core: str | Path) -> str:
    """Use the requested management binary or the combined development CLI."""
    return os.environ.get("NEXUS_TOOLS_BIN") or os.fspath(core)


def wait_for_control_logs(core, control, domain, search, count=1, timeout=5):
    """Let the writer publish events even when the observed packet arrived first."""
    args = [tools_binary(core), "control", control, "logs", "--domain", domain,
            "--search", search, "--follow"]
    deadline = time.monotonic() + timeout
    data = bytearray()
    with process(args, bufsize=0) as child:
        while data.count(b"\n") < count:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([child.stdout], [], [], left)[0]:
                raise RuntimeError(f"timed out waiting for {domain} logs: {data!r}")
            chunk = os.read(child.stdout.fileno(), 65536)
            if not chunk:
                raise RuntimeError(f"log follower exited: {data!r}")
            data.extend(chunk)
    return data.decode()


def free_port(udp=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def loopback_worker(run):
    """Signal shutdown over a socket and propagate worker failures to the test."""
    reader, writer = socket.socketpair()
    with reader, writer, concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        worker = pool.submit(run, reader)
        try:
            yield
        finally:
            writer.close()
            worker.result()


@contextlib.contextmanager
def serve_local(sockets, handle):
    def serve(stop):
        while True:
            ready, _, _ = select.select([stop, *sockets], [], [])
            if stop in ready:
                return
            for sock in ready:
                handle(sock)

    with contextlib.ExitStack() as stack:
        for sock in sockets:
            stack.enter_context(sock)
        for sock in sockets:
            if sock.type == socket.SOCK_STREAM:
                sock.listen(32)
        with loopback_worker(serve):
            yield


@contextlib.contextmanager
def tcp_responder(handle):
    """Run one bounded request at a time and report handler failures on exit."""
    def accept(listener):
        with listener.accept()[0] as client:
            client.settimeout(5)
            handle(client)

    listener = socket.create_server(("127.0.0.1", 0))
    with serve_local([listener], accept):
        yield listener.getsockname()[1]


@contextlib.contextmanager
def http_peer(handler, tls=None):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        if tls is not None:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        with serve_local([server.socket], lambda _: server.handle_request()):
            yield server.server_port


@contextlib.contextmanager
def udp_responders(*, host="127.0.0.1", family=socket.AF_INET, **handlers):
    def handle(sock):
        data, addr = sock.recvfrom(65535)
        reply = handlers[sockets[sock]](data, addr)
        if reply is not None:
            sock.sendto(reply, addr)

    with contextlib.ExitStack() as pending:
        sockets = {}
        for name in handlers:
            sock = pending.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            sock.bind((host, 0))
            sockets[sock] = name
        with serve_local(sockets, handle):
            pending.pop_all()
            yield {name: sock.getsockname()[1] for sock, name in sockets.items()}


def ntp_reply(packet, _peer, *, offset_ms=0):
    if len(packet) < 48 or packet[0] & 7 != 3:
        return None
    response = bytearray(48)
    response[0:2] = bytes((0x24, 2))  # NTPv4 server, stratum 2
    response[24:32] = packet[40:48]
    now = time.time_ns() + offset_ms * 1_000_000
    # Both receive and transmit timestamps are required in a server reply.
    for pos, ns in ((32, now), (40, now + 1_000_000)):
        seconds, fraction = divmod(ns, 1_000_000_000)
        struct.pack_into("!II", response, pos, (seconds + 2208988800) & 0xffffffff, (fraction << 32) // 1_000_000_000)
    return bytes(response)


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise RuntimeError(f"unexpected EOF after {len(result)}/{size} bytes")
        result.extend(chunk)
    return bytes(result)


def make_cert(root: Path):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-days", "1",
    ], check=True, capture_output=True)
    key.chmod(0o600)
    return cert, key


class SocksRejected(RuntimeError):
    pass


def socks5_connect(socks_port: int, host: str, dst_port: int) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
    try:
        s.sendall(b"\x05\x01\x00")
        assert exact(s, 2) == b"\x05\x00"
        try:
            addr = b"\x01" + socket.inet_aton(host)
        except OSError:
            raw = host.encode("ascii")
            addr = bytes([3, len(raw)]) + raw
        s.sendall(b"\x05\x01\x00" + addr + dst_port.to_bytes(2, "big"))
        hdr = exact(s, 4)
        assert hdr[0] == 5 and hdr[2] == 0, hdr
        if hdr[1] != 0:
            raise SocksRejected(f"SOCKS5 rejected: rep={hdr[1]}")
        if hdr[3] == 1:
            exact(s, 6)
        elif hdr[3] == 4:
            exact(s, 18)
        elif hdr[3] == 3:
            n = exact(s, 1)[0]
            exact(s, n + 2)
        else:
            raise AssertionError(f"Invalid SOCKS5 address type: {hdr[3]}")
        return s
    except Exception:
        s.close()
        raise


def socks5_udp_echo(proxy_port, dst_port, payload, *, bind_client=False):
    with (socket.create_connection(("127.0.0.1", proxy_port), timeout=6) as ctrl,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client):
        client.settimeout(6)
        if bind_client:
            client.bind(("127.0.0.1", 0))
        ctrl.sendall(b"\x05\x01\x00")
        assert exact(ctrl, 2) == b"\x05\x00"
        host, port = client.getsockname()
        ctrl.sendall(b"\x05\x03\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port))
        reply = exact(ctrl, 10)
        assert reply[:4] == b"\x05\x00\x00\x01", reply
        target = b"\x00\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", dst_port)
        client.sendto(target + payload, ("127.0.0.1", int.from_bytes(reply[8:], "big")))
        response = client.recv(65535)
        assert response[:10] == target, response[:10]
        return response[10:]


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


def listener_ports(tcp, *, tcp_udp=False):
    """Reserve distinct TCP listeners and optionally a final port for both TCP and UDP."""
    stream = (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1")
    datagram = (socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1")
    with contextlib.ExitStack() as pending:
        ports = []
        for index in range(tcp + int(tcp_udp)):
            port, sockets = bind_same_port((stream, datagram) if index == tcp else (stream,))
            for sock in sockets:
                pending.enter_context(sock)
            ports.append(port)
        return ports


class DnsPeer:
    """Loopback or isolated-network DNS peer for TUN and reverse mapping tests."""
    def __init__(self, ipv6=False, host=None, port=0, a_names=None):
        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        host = host or ("::1" if ipv6 else "127.0.0.1")
        self.a_names = a_names
        self.queries = []
        self.no_data = set()
        self.ipv4_answer = "127.0.0.1"
        self.port, sockets = bind_same_port([
            (family, kind, host) for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM)
        ], port)
        self.server = serve_local(sockets, self.handle)

    def reply(self, packet):
        name, kind, end = question(packet)
        self.queries.append((name, kind))
        nx = self.a_names is not None and name not in self.a_names
        if nx or (self.a_names is not None and kind != 1) or kind not in (1, 28) or (name, kind) in self.no_data:
            header = struct.pack("!HHHHH", 0x8183 if nx else 0x8180, 1, 0, 1, 0)
            record = b"\xc0\x0c\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x18\xc0\x0c\xc0\x0c" + bytes(16) + struct.pack("!I", 60)
        else:
            header = struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            address = socket.inet_aton(self.ipv4_answer) if kind == 1 else socket.inet_pton(socket.AF_INET6, "::1")
            record = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(address)) + address
        return packet[:2] + header + packet[12:end] + record

    def handle(self, sock):
        if sock.type == socket.SOCK_DGRAM:
            packet, peer = sock.recvfrom(4096)
            sock.sendto(self.reply(packet), peer)
        else:
            with sock.accept()[0] as peer:
                peer.settimeout(3)
                packet = exact(peer, int.from_bytes(exact(peer, 2), "big"))
                response = self.reply(packet)
                peer.sendall(struct.pack("!H", len(response)) + response)

    def __enter__(self):
        self.server.__enter__()
        return self

    def __exit__(self, *exc):
        return self.server.__exit__(*exc)


@contextlib.contextmanager
def tcp_echo(host="127.0.0.1", family=socket.AF_INET):
    from quic_loopback import echo

    async def serve(listener, stop):
        stop.setblocking(False)
        async with await asyncio.start_server(echo, sock=listener):
            await asyncio.get_running_loop().sock_recv(stop, 1)

    with socket.create_server((host, 0), family=family) as listener:
        with loopback_worker(lambda stop: asyncio.run(serve(listener, stop))):
            yield listener.getsockname()[1]


@contextlib.contextmanager
def echo_pair(host="127.0.0.1", family=socket.AF_INET):
    with (tcp_echo(host, family) as tcp,
          udp_responders(host=host, family=family, echo=lambda data, addr: data) as udp):
        yield tcp, udp["echo"]


@contextlib.contextmanager
def nexus_process(binary, config, *, ready=b"listening"):
    with process([binary, "run", "--config", config], bufsize=0) as proc:
        expected = (ready,) if isinstance(ready, bytes) else ready
        listeners = [line(proc) for _ in expected]
        if any(not any(marker in item for item in listeners) for marker in expected):
            raise RuntimeError(f"Unexpected listeners for {config}: {listeners!r}")
        yield proc
    if proc.returncode:
        raise RuntimeError(f"Nexus exit {proc.returncode} for {config}")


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


async def run_echo_server():
    from quic_loopback import echo

    class UdpEcho(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            self.transport.sendto(data, addr)

    loop = asyncio.get_running_loop()
    stopped = asyncio.Event()
    async with contextlib.AsyncExitStack() as stack:
        for port in (18080, 18081):
            tcp = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
            await stack.enter_async_context(await asyncio.start_server(echo, sock=tcp))
            udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                udp.bind(("::", port))
                transport, _ = await loop.create_datagram_endpoint(UdpEcho, sock=udp)
            except BaseException:
                udp.close()
                raise
            stack.callback(transport.close)
        loop.add_reader(sys.stdin, stopped.set)
        stack.callback(loop.remove_reader, sys.stdin)
        os.write(sys.stdout.fileno(), b"ready\n")
        await stopped.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Shared E2E helper")
    parser.add_argument("--echo", action="store_true")
    if parser.parse_args().echo:
        asyncio.run(run_echo_server())
