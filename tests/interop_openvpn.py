"""OpenVPN 2.6+ against Nexus in a fresh Linux network namespace.

Run python3 tests/interop_openvpn.py /path/to/nxd with iproute2, iputils-ping,
OpenVPN, OpenSSL, unshare and /dev/net/tun available. No external peers.
"""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

from e2e_harness import (enter_test_network, exact, ip, isolated_network,
                         listener_ports, nexus_process, process, socks5_connect)
from sdk_vpn import config


GATEWAY = "10.70.0.1"
NETWORK = ipaddress.ip_network("10.70.0.0/24")
TUN = "tun0"


class InteropFailure(RuntimeError):
    """Only controlled diagnostics may be printed by the runner."""


@contextlib.contextmanager
def stage(name):
    try:
        yield
    except InteropFailure:
        raise
    except Exception as exc:
        # Process errors can contain the full peer transcript, including credentials.
        raise InteropFailure(f"{name} ({type(exc).__name__})") from None


def credentials(root):
    """A one-day private CA and separate server and client identities."""
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=6, cwd=root)

    new_key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-new", "-x509", *new_key, "-subj", "/CN=OpenVPN test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-days", "1",
            "-out", "ca.crt", "-keyout", "ca.key")
    for name, cn in (("server", "localhost"), ("client", "test-client")):
        openssl("req", "-new", *new_key, "-subj", f"/CN={cn}",
                "-keyout", f"{name}.key", "-out", f"{name}.csr")
        ext = ("basicConstraints=critical,CA:FALSE\n"
               "keyUsage=critical,digitalSignature,keyEncipherment\n"
               f"extendedKeyUsage={name}Auth\nsubjectAltName=DNS:{cn}\n")
        (root / f"{name}.ext").write_text(ext)
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt",
                "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
                "-extfile", f"{name}.ext", "-out", f"{name}.crt")
    password = secrets.token_hex(16)
    (root / "password").write_text(password)
    (root / "auth").write_text(f"alice\n{password}\n")
    (root / "static.key").write_text("-----BEGIN OpenVPN Static key V1-----\n"
                                    + "".join(secrets.token_hex(16) + "\n" for _ in range(16))
                                    + "-----END OpenVPN Static key V1-----\n")


def protection(mode, server, server_direction):
    direction = server_direction if server else 1 - server_direction
    args = ["--" + mode, "static.key"]
    native = f'tls-auth-mode "{mode}"'
    if mode == "tls-auth":
        args.append(str(direction))
        native += f"\n    key-direction {1 - direction}"
    return args, native


@contextlib.contextmanager
def openvpn(root, args):
    """Wait for the real peer to configure its TUN, ignoring other log content."""
    marker = b"Initialization Sequence Completed"
    with stage("OpenVPN process"), process(["openvpn", *args], cwd=root,
                                          stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT) as peer:
        deadline = time.monotonic() + 12
        pending = b""
        while marker not in pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([peer.stdout], [], [], remaining)[0]:
                raise InteropFailure("OpenVPN initialization deadline exceeded")
            data = os.read(peer.stdout.fileno(), 16384)
            if not data:
                raise InteropFailure("OpenVPN exited before initialization")
            pending = pending[-len(marker):] + data
        yield
        if peer.poll() is not None:
            raise InteropFailure("OpenVPN exited before test teardown")


def counters():
    stats = json.loads(ip("-j", "-s", "link", "show", "dev", TUN))[0]["stats64"]
    return stats["rx"]["packets"], stats["tx"]["packets"]


def round_trip(before):
    after = counters()
    if any(end <= start for start, end in zip(before, after)):
        raise InteropFailure("missing bidirectional TUN traffic")


def system_client(core, root, port, socks, kdl, args):
    server = config(root, "gateway", socks, f"""
openvpn-server "gateway" {{
    listen host="127.0.0.1" port={port}
    address "{GATEWAY}/24"
    {kdl}
    tls {{
        certificate-file "{root}/server.crt"
        private-key-file "{root}/server.key"
        client-ca-file "{root}/ca.crt"
        verify-client-certificate "require"
    }}
    users {{ user "alice" password-file="{root}/password"; }}
}}
""", "direct")
    args.extend(["--client", "--remote", "127.0.0.1", str(port), "--nobind",
                 "--connect-retry-max", "1", "--auth-user-pass", "auth",
                 "--auth-nocache", "--remote-cert-tls", "server",
                 "--verify-x509-name", "localhost", "name", "--route-nopull"])
    with nexus_process(core, server), openvpn(root, args), stage("ICMP through OpenVPN client"):
        route = json.loads(ip("-j", "route", "get", GATEWAY))[0]
        if route["dev"] != TUN or route["prefsrc"] != "10.70.0.2":
            raise InteropFailure("unexpected OpenVPN client lease or gateway route")
        before = counters()
        subprocess.run(["ping", "-4", "-n", "-I", TUN, "-c", "2", "-i", "0.2",
                        "-w", "4", "-s", "1200", GATEWAY], check=True, timeout=6,
                       stdout=subprocess.DEVNULL)
        round_trip(before)


def system_server(core, root, port, socks, kdl, args):
    client = config(root, "client", socks, f"""
openvpn-client "vpn" {{
    server host="127.0.0.1" port={port}
    {kdl}
    tls {{
        server-name "localhost"
        ca-file "{root}/ca.crt"
        verify #true
        client-cert-file "{root}/client.crt"
        client-key-file "{root}/client.key"
    }}
    connect-timeout-ms 5000
}}
""")
    args.extend(["--server", str(NETWORK.network_address), str(NETWORK.netmask),
                 "--dh", "none", "--local", "127.0.0.1", "--port", str(port),
                 "--remote-cert-tls", "client", "--verify-x509-name", "test-client", "name"])
    with (openvpn(root, args), socket.create_server((GATEWAY, 0)) as echo,
          stage("Nexus client process"), nexus_process(core, client), stage("TCP through Nexus client")):
        echo.settimeout(5)
        before = counters()
        with socks5_connect(socks, GATEWAY, echo.getsockname()[1]) as proxy, echo.accept()[0] as remote:
            remote.settimeout(5)
            # A direct connection to this local socket would use the gateway
            # as its source. Only the encrypted tunnel owns the remote lease.
            source = ipaddress.ip_address(remote.getpeername()[0])
            if source not in NETWORK or source in (NETWORK.network_address, NETWORK.broadcast_address,
                                                   ipaddress.ip_address(GATEWAY)):
                raise InteropFailure("TCP peer has no tunnel lease")
            request, response = secrets.token_bytes(2048), secrets.token_bytes(3072)
            proxy.sendall(request)
            if exact(remote, len(request)) != request:
                raise InteropFailure("request payload mismatch")
            remote.sendall(response)
            if exact(proxy, len(response)) != response:
                raise InteropFailure("response payload mismatch")
        round_trip(before)


def suite(core):
    enter_test_network()
    os.umask(0o077)
    version = subprocess.check_output(["openvpn", "--version"], text=True, timeout=5).splitlines()[0]
    print(version, flush=True)
    help_text = subprocess.run(["openvpn", "--help"], capture_output=True, text=True, timeout=5).stdout
    common = ["--dev", TUN, "--disable-dco", "--topology", "subnet", "--tun-mtu", "1400",
              "--ca", "ca.crt", "--auth", "SHA256", "--tls-version-min", "1.3", "--verb", "3"]
    if "--dns-updown" in help_text:
        common.extend(["--dns-updown", "disable"])
    with tempfile.TemporaryDirectory(prefix="nexus-interop-openvpn-") as tmp:
        root = Path(tmp)
        credentials(root)
        for server in (False, True):
            role = "server" if server else "client"
            run = system_server if server else system_client
            for transport in ("udp", "tcp"):
                protocol = "udp4" if transport == "udp" else "tcp4-" + role
                direction = 0 if transport == "tcp" else 1
                cipher = "AES-128-GCM" if transport == "tcp" else "AES-256-GCM"
                for mode in ("tls-auth", "tls-crypt"):
                    peer, native = protection(mode, server, direction)
                    kdl = f"""
    transport "{transport}"
    data-ciphers "{cipher.lower()}"
    static-key-file "{root}/static.key"
    {native}
"""
                    args = [*common, "--proto", protocol, "--cert", f"{role}.crt", "--key", f"{role}.key",
                            "--data-ciphers", cipher, *peer]
                    socks, port = listener_ports(1, tcp_udp=True)
                    label = f"OpenVPN {role} <-> Nexus {transport} {mode} {cipher}"
                    try:
                        with stage("Nexus setup or teardown"):
                            run(core, root, port, socks, kdl, args)
                    except InteropFailure as exc:
                        raise SystemExit(f"FAIL {label}, {exc}") from None
                    detail = "TCP request/reply" if server else f"ping {GATEWAY}"
                    print(f"PASS {label}, mTLS, {detail}", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    core = Path(sys.argv[1]).resolve(strict=True)
    if "NEXUS_TEST_PARENT_NETNS" in os.environ:
        suite(core)
    else:
        isolated_network(__file__, str(core), timeout=180)
