"""Normal OpenConnect logins and CSTP data through a local ocserv.

Run python3 tests/interop_openconnect.py /path/to/nxd on Linux with
ocserv (including ocpasswd), OpenSSL, util-linux, iproute2 and /dev/net/tun.
An ordinary account needs user namespaces, newuidmap/newgidmap and assigned
sub-UID/GID ranges for unshare --map-auto. A privileged CI runner needs
permission to create network, PID and mount namespaces. All test traffic
stays inside a fresh namespace. A temporary CA, identities, password and
runtime files are removed by the parent even if the child times out.
"""
import contextlib
import grp
import ipaddress
import json
import os
from pathlib import Path
import pwd
import secrets
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

sys.dont_write_bytecode = True

from e2e_harness import enter_test_network, exact, ip, listener_ports, nexus_process, socks5_connect
from interop_openvpn import InteropFailure, credentials, stage
from linux_module_loader import mapped_modules
from sdk_vpn import config

NETWORK = ipaddress.ip_network("10.77.0.0/24")
TARGET = "10.88.0.1"


def check(ok, message):
    if not ok:
        raise InteropFailure(message)


def setup(root, auth, port):
    # The unprivileged peer worker can reach the relative socket in its
    # working directory. Credentials stay in the private parent directory.
    (root / "ipc").mkdir()
    (root / "ipc").chmod(0o711)
    group = grp.getgrgid(pwd.getpwnam("nobody").pw_gid).gr_name
    credentials(root)
    env = os.environ.copy()
    # An extracted ocserv installation may be used without installing packages.
    if value := env.get("NEXUS_OCSERV_PREFIX"):
        prefix = Path(value).resolve(strict=True)
        env["PATH"] = f'{prefix}/sbin:{prefix}/bin:{env["PATH"]}'
        env["LD_LIBRARY_PATH"] = str(prefix / "lib/x86_64-linux-gnu")
    version = sp.check_output(["ocserv", "--version"], env=env, stderr=sp.STDOUT, text=True, timeout=5).splitlines()[0]
    print(version, flush=True)
    if auth == "plain":
        password = (root / "password").read_bytes()
        sp.run(["ocpasswd", "-c", root / "passwd", "alice"],
               input=(password + b"\n") * 2, capture_output=True, check=True, env=env, timeout=5)
        method = f"plain[passwd={root}/passwd]"
    else:
        method = "certificate"
    conf = root / "ocserv.conf"
    conf.write_text(f"""
auth = "{method}"
cert-user-oid = 2.5.4.3
listen-host = 127.0.0.1
tcp-port = {port}
udp-port = 0
run-as-user = nobody
run-as-group = {group}
isolate-workers = true
socket-file = ocserv
pid-file = {root}/pid
occtl-socket-file = {root}/ctl
use-occtl = false
use-utmp = false
server-cert = {root}/server.crt
server-key = {root}/server.key
ca-cert = {root}/ca.crt
tls-priorities = "NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-TLS1.0:-VERS-TLS1.1"
max-clients = 4
max-same-clients = 2
keepalive = 60
dpd = 30
device = vpns
predictable-ips = true
ipv4-network = {NETWORK.network_address}
ipv4-netmask = {NETWORK.netmask}
ping-leases = false
route = {TARGET}/32
cisco-client-compat = true
""")
    return env, conf


@contextlib.contextmanager
def peer(root, auth, port):
    env, conf = setup(root, auth, port)
    cmd = ["ocserv", "-f", "--log-stderr", "--no-chdir", "-c", conf]
    server = sp.Popen(cmd, cwd=root / "ipc", env=env, start_new_session=True,
                      stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        until = time.monotonic() + 6
        while True:
            check(server.poll() is None, "ocserv exited before listening")
            lines = Path("/proc/net/tcp").read_text().splitlines()[1:]
            if any(row[1] == f"0100007F:{port:04X}" and row[3] == "0A" for row in map(str.split, lines)):
                break
            check(time.monotonic() < until, "ocserv startup deadline")
            time.sleep(0.02)
        yield
        check(server.poll() is None, "ocserv exited before test teardown")
    finally:
        if server.poll() is None:
            server.terminate()
        try:
            server.wait(timeout=5)
        except sp.TimeoutExpired:
            os.killpg(server.pid, signal.SIGKILL)
            server.wait(timeout=2)
            raise InteropFailure("ocserv shutdown deadline") from None


def counters(device):
    stats = json.loads(ip("-j", "-s", "link", "show", "dev", device))[0]["stats64"]
    return stats["rx"]["packets"], stats["tx"]["packets"]


def packets(device, before):
    delta = tuple(now - then for now, then in zip(counters(device), before))
    check(min(delta) > 0, "missing bidirectional TUN traffic")
    return delta


def tunnel(source):
    lease = ipaddress.ip_address(source)
    check(lease in NETWORK and lease not in (NETWORK.network_address, NETWORK.broadcast_address),
          "no ocserv lease at echo socket")
    route = json.loads(ip("-j", "route", "get", source))[0]
    check(route["dev"].startswith("vpns"), "client IP is not routed through ocserv TUN")
    return route["dev"]


def tcp(socks):
    with socket.create_server((TARGET, 0)) as echo:
        echo.settimeout(5)
        with socks5_connect(socks, TARGET, echo.getsockname()[1]) as proxy, echo.accept()[0] as remote:
            remote.settimeout(5)
            source = remote.getpeername()[0]
            device = tunnel(source)
            before = counters(device)
            request, response = secrets.token_bytes(2048), secrets.token_bytes(3072)
            proxy.sendall(request)
            check(exact(remote, len(request)) == request, "TCP request mismatch")
            remote.sendall(response)
            check(exact(proxy, len(response)) == response, "TCP response mismatch")
            return source, device, packets(device, before)


def udp(socks, source, device):
    def sock():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        return s

    with (socket.create_connection(("127.0.0.1", socks), timeout=5) as control,
          sock() as client, sock() as echo):
        client.bind(("127.0.0.1", 0))
        echo.bind((TARGET, 0))
        control.sendall(b"\x05\x01\x00")
        check(exact(control, 2) == b"\x05\x00", "SOCKS negotiation failed")
        control.sendall(b"\x05\x03\x00\x01\x7f\x00\x00\x01" + client.getsockname()[1].to_bytes(2, "big"))
        reply = exact(control, 10)
        check(reply[:4] == b"\x05\x00\x00\x01", "SOCKS UDP associate failed")
        header = b"\x00\x00\x00\x01" + socket.inet_aton(TARGET) + echo.getsockname()[1].to_bytes(2, "big")
        request, response = secrets.token_bytes(768), secrets.token_bytes(1024)
        before = counters(device)
        client.sendto(header + request, ("127.0.0.1", int.from_bytes(reply[8:], "big")))
        received, addr = echo.recvfrom(65535)
        check(addr[0] == source and received == request, "UDP lease or request mismatch")
        echo.sendto(response, addr)
        check(client.recv(65535) == header + response, "UDP response mismatch")
        return packets(device, before)


def run(core, root, auth):
    port, socks = listener_ports(1, tcp_udp=True)
    credentials_kdl = tls_kdl = ""
    if auth == "plain":
        credentials_kdl = f'authentication username="alice" password-file="{root}/password"'
    else:
        tls_kdl = f'client-cert-file "{root}/client.crt"; client-key-file "{root}/client.key";'
    client = config(root, "client", socks, f"""
openconnect "vpn" {{
    server host="127.0.0.1" port={port}
    tls {{ server-name "localhost"; ca-file "{root}/ca.crt"; verify #true; {tls_kdl} }}
    {credentials_kdl}
    dtls #false
    connect-timeout-ms 5000
}}
""")
    with (stage("ocserv setup"), peer(root, auth, port), stage("Nexus startup"),
          nexus_process(core, client) as proc):
        with stage("CSTP TCP"):
            source, device, tcp_count = tcp(socks)
        with stage("CSTP UDP"):
            udp_count = udp(socks, source, device)
        if core.with_name("nxd-openconnect.so").is_file():
            check(mapped_modules(proc.pid) == {"nxd-openconnect.so", "nxd-socks5.so"}, "unexpected loaded modules")
    print(f"PASS ocserv auth={auth} TLS verify=true CSTP lease={source} TUN={device} "
          f"TCP=2048/3072B packets={tcp_count} UDP=768/1024B packets={udp_count}", flush=True)


def isolated(core):
    # A separate PID namespace also contains the daemon's security module
    # and workers. A timeout kills the namespace init and all descendants.
    flags = ["-n"] if os.geteuid() == 0 else ["-Urn", "--map-auto"]
    flags += ["--pid", "--mount-proc", "--fork", "--kill-child"]
    for auth in ("plain", "certificate"):
        with tempfile.TemporaryDirectory(prefix="nexus-oc-") as tmp:
            env = dict(os.environ, NEXUS_TEST_PARENT_NETNS=os.readlink("/proc/self/ns/net"),
                       HOME=tmp, TMPDIR=tmp)
            if value := env.get("NEXUS_OCSERV_PREFIX"):
                env["NEXUS_OCSERV_PREFIX"] = str(Path(value).resolve(strict=True))
            command = ["unshare", *flags, "--", sys.executable, "-B", str(Path(__file__).resolve()),
                       str(core), auth]
            result = sp.run(command, cwd=tmp, env=env, timeout=45)
            if result.returncode:
                raise SystemExit(f"FAIL isolated ocserv login using {auth}")


def suite(core, auth):
    enter_test_network()
    check(os.getpid() == 1 and os.geteuid() == 0, "missing isolated PID namespace or mapped root")
    ip("addr", "add", TARGET + "/32", "dev", "lo")
    run(core, Path.cwd(), auth)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) == 2:
        isolated(Path(sys.argv[1]).resolve(strict=True))
    elif len(sys.argv) == 3 and sys.argv[2] in ("plain", "certificate"):
        try:
            suite(Path(sys.argv[1]).resolve(strict=True), sys.argv[2])
        except InteropFailure as exc:
            raise SystemExit(f"FAIL {exc}") from None
        except Exception as exc:
            raise SystemExit(f"FAIL {type(exc).__name__}") from None
    else:
        raise SystemExit(__doc__)
