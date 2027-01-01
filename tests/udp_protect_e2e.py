#!/usr/bin/env python3
"""Linux loopback coverage for protected SOCKS5 UDP, HTTP/3, DoQ and DoH3 sockets."""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from e2e_harness import DnsPeer, dns_request, exact, listener_ports, make_cert, nexus_process, wire_name

HOST = "127.0.0.1"
SOURCE = "127.0.0.2"


@contextmanager
def protection_request(bridge, upstream, *, dual_stack=False):
    ready = select.select([bridge, upstream], [], [], 3)[0]
    assert ready == [bridge], f"expected protection request before any UDP packet, got {ready}"
    with bridge.accept()[0] as control, ExitStack() as descriptors:
        control.settimeout(2)
        data, fds, flags, _ = socket.recv_fds(control, 1, 1)
        for fd in fds:
            descriptors.callback(os.close, fd)
        assert data == b"\x01" and len(fds) == 1 and not flags & socket.MSG_CTRUNC
        with socket.socket(fileno=os.dup(fds[0])) as protected:
            assert protected.type == socket.SOCK_DGRAM
            local = protected.getsockname()
            if dual_stack:
                assert protected.family == socket.AF_INET6 and local[0] == f"::ffff:{SOURCE}", local
                local = SOURCE, local[1]
            else:
                assert protected.family == socket.AF_INET
            assert local[0] == SOURCE and local[1], local
            yield control, local


def quiet(upstream, timeout=0):
    assert not select.select([upstream], [], [], timeout)[0], "unprotected UDP packet escaped"


def respond(control, local, upstream, mode):
    quiet(upstream)
    if mode == "timeout":
        # Hold the channel open until the client abandons the request.
        assert control.recv(1) == b"", "protect-path timeout did not close the control socket"
    elif mode == "deny":
        control.sendall(b"\x01")
    else:
        control.sendall(b"\x00")
        packet, source = upstream.recvfrom(65535)
        assert source == local, (source, local)
        assert len(packet) >= 1200 and packet[0] & 0xc0 == 0xc0, packet[:8]
        return
    quiet(upstream)


def config(path, socks):
    return f'''workers 1
shutdown-grace-ms 200
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={socks}; authentication "none"; }} }}
outbounds {{
    direct "direct" {{
        inet4-bind-address "{SOURCE}"
        protect-path "{path}"
        connect-timeout-ms 600
    }}
}}
routing {{ final "direct"; }}
'''


def fetch(tools, cfg, cert, bridge, upstream, mode):
    target = f"https://{HOST}:{upstream.getsockname()[1]}/"
    args = [tools, "tools", "fetch", target, "--config", cfg, "--http", "3", "--ca-file", cert,
            "--timeout-ms", "600", "--json"]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            with protection_request(bridge, upstream) as (control, local):
                if mode == "delayed":
                    quiet(upstream, 0.025)
                respond(control, local, upstream, mode)
            out, err = child.communicate(timeout=3)
            # A silent loopback peer receives Initial packets but cannot
            # finish a QUIC handshake. All four requests must fail cleanly.
            assert child.returncode == 1, (child.returncode, out, err)
            result = json.loads(out)
            assert not result["ok"] and result["error"], result
            assert ("handshake" in result["error"]) == (mode in ("ack", "delayed")), result
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()


def dns(core, cfg, cert, bridge, upstream, mode, kind, port):
    with DnsPeer() as plain, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as query:
        with cfg.open("a") as f:
            f.write(f'''dns {{
    listen host="{HOST}" port={port}
    servers {{
        server "secure" type="{kind}" host="{HOST}" port={upstream.getsockname()[1]} server-name="localhost" ca-file="{cert}" detour="direct"
        udp "plain" host="{HOST}" port={plain.port}
    }}
    rules {{ - domain-suffix "progress.test" to="plain"; }}
    final "secure"
}}
''')
        with nexus_process(core, cfg):
            query.settimeout(3)
            request = struct.pack("!6H", 41, 0x100, 1, 0, 0, 0) + wire_name("secure.test") + struct.pack("!2H", 1, 1)
            query.sendto(request, (HOST, port))
            with protection_request(bridge, upstream) as (control, local):
                if mode == "delayed":
                    # A second DNS request must complete on the same
                    # executor while the first one still owns the channel.
                    assert dns_request(port, "progress.test") == (0, HOST)
                    assert plain.queries == [("progress.test", 1)], plain.queries
                    assert not select.select([control, query], [], [], 0)[0], "first query already finished"
                respond(control, local, upstream, mode)
            answer = query.recv(4096)
            ident, flags = struct.unpack_from("!HH", answer)
            assert ident == 41 and flags & 0x8000 and flags & 15 == 2, (ident, flags)
            assert ("secure.test", 1) not in plain.queries, plain.queries


def socks_associate(port):
    control = socket.create_connection((HOST, port), timeout=2)
    try:
        control.sendall(b"\x05\x01\x00")
        assert exact(control, 2) == b"\x05\x00"
        control.sendall(b"\x05\x03\x00\x01" + bytes(6))
        reply = exact(control, 10)
        assert reply[:4] == b"\x05\x00\x00\x01", reply
        return control, (socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], "big"))
    except BaseException:
        control.close()
        raise


def socks_udp(core, cfg, path):
    port = listener_ports(1)[0]
    cfg.write_text(config(path, port))
    with (socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as bridge,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client):
        bridge.bind(str(path))
        bridge.listen()
        upstream.bind((HOST, 0))
        upstream.settimeout(2)
        client.settimeout(2)
        header = b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", upstream.getsockname()[1])
        with nexus_process(core, cfg):
            owner, relay = socks_associate(port)
            with owner:
                for mode in ("deny", "timeout", "ack"):
                    client.sendto(header + mode.encode(), relay)
                    with protection_request(bridge, upstream, dual_stack=True) as (control, local):
                        quiet(upstream)
                        if mode == "deny":
                            control.sendall(b"\x01")
                        elif mode == "timeout":
                            assert control.recv(1) == b""
                        else:
                            # A second association must progress on the same
                            # worker while protection of this one is pending.
                            second, _ = socks_associate(port)
                            second.close()
                            quiet(upstream)
                            control.sendall(b"\x00")
                for payload in (b"ack", b"reused"):
                    if payload == b"reused":
                        client.sendto(header + payload, relay)
                    data, source = upstream.recvfrom(65535)
                    assert (data, source) == (payload, local)
                    upstream.sendto(data, source)
                    assert client.recv(65535) == header + data
                    assert not select.select([bridge], [], [], 0)[0], "acknowledged socket was not reused"
            owner, relay = socks_associate(port)
            with owner:
                client.sendto(header + b"cancel", relay)
                with protection_request(bridge, upstream, dual_stack=True) as (control, _):
                    owner.close()
                    assert control.recv(1) == b""
                    quiet(upstream)
    print("PASS SOCKS5 UDP denial, timeout, same-association retry, socket reuse and cancellation")


def main(core):
    tools = Path(os.environ.get("NEXUS_TOOLS_BIN", core.with_name("nxc"))).resolve(strict=True)
    with TemporaryDirectory(prefix="nx-udp-") as tmp:
        root = Path(tmp)
        cert, _ = make_cert(root)
        cfg = root / "config.kdl"
        socks_udp(core, cfg, root / "socks.sock")
        for kind in ("quic", "https3", "fetch"):
            for mode in ("deny", "timeout", "ack", "delayed"):
                path = root / f"{kind}-{mode}.sock"
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as bridge, \
                     socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                    bridge.bind(str(path))
                    bridge.listen()
                    bridge.settimeout(3)
                    upstream.bind((HOST, 0))
                    upstream.settimeout(2)
                    socks, dns_port = listener_ports(1, tcp_udp=True)
                    cfg.write_text(config(path, socks))
                    if kind == "fetch":
                        fetch(tools, cfg, cert, bridge, upstream, mode)
                    else:
                        dns(core, cfg, cert, bridge, upstream, mode, kind, dns_port)
                    if mode in ("deny", "timeout"):
                        quiet(upstream)
                    assert not select.select([bridge], [], [], 0)[0], "unexpected second protection attempt"
            print(f"PASS {kind}: protected UDP binding, denial, timeout and delayed ACK")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
