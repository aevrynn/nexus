"""Exercise the Linux TUN DNS lease across actual D-Bus name-owner changes."""
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path


SERVICE = "org.freedesktop.resolve1"
MANAGER = "/org/freedesktop/resolve1"
BUS = "org.freedesktop.DBus"
SOCKET = Path("/run/dbus/system_bus_socket")
INTERFACE = "nx-resolved"
STUB = "198.51.100.1"
ANSWER = "203.0.113.77"
EMPTY = ([], [], "")
DESIRED = ([(socket.AF_INET, socket.inet_aton(STUB), 0, "")], [(".", True)], "no")
FOREIGN = ([(socket.AF_INET, socket.inet_aton("192.0.2.53"), 0, "")], [("other.test", True)], "opportunistic")

CONFIG = f'''
inbounds {{
    inbound "tun" type="tun" {{
        interface-name "{INTERFACE}"
        inet4-address "{STUB}/32"
        auto-route #true
        strict-route #true
        host-dns "resolved"
    }}
}}
outbounds {{ outbound "direct" type="direct"; }}
dns {{
    listen host="{STUB}" port=53
    servers {{ udp "unused" host="127.0.0.1" port=10053; }}
    rules {{
        - domain="resolved.test" query-type="A" action="predefined" {{
            record section="answer" name="@" type="A" ttl=1 address="{ANSWER}"
        }}
    }}
    final "unused"
}}
routing {{ final "direct"; }}
'''

INTERFACES = f"""<node>
  <interface name="{SERVICE}.Manager">
    <method name="GetLink"><arg type="i"/><arg type="o" direction="out"/></method>
    <method name="SetLinkDNSEx"><arg type="i"/><arg type="a(iayqs)"/></method>
    <method name="SetLinkDomains"><arg type="i"/><arg type="a(sb)"/></method>
    <method name="SetLinkDNSOverTLS"><arg type="i"/><arg type="s"/></method>
    <method name="FlushCaches"/>
    <property name="Domains" type="a(isb)" access="read"/>
  </interface>
  <interface name="{SERVICE}.Link">
    <property name="DNSEx" type="a(iayqs)" access="read"/>
    <property name="Domains" type="a(sb)" access="read"/>
    <property name="DNSOverTLS" type="s" access="read"/>
  </interface>
</node>"""


def _namespaces():
    return [os.readlink(f"/proc/self/ns/{name}") for name in ("user", "net", "mnt", "pid")]


def check_resolved_restart(binary):
    # Remapped root may not be able to traverse the checkout or original binary's parents.
    with tempfile.TemporaryDirectory(prefix="nx-resolved-", dir="/tmp") as tmp:
        root = Path(tmp)
        shutil.copyfile(binary, root / "nxd")
        (root / "nxd").chmod(0o700)
        socks = Path(binary).with_name("nxd-socks5.so")
        if socks.is_file():
            shutil.copyfile(socks, root / socks.name)
        shutil.copyfile(__file__, root / "runner.py")
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": tmp, "TMPDIR": tmp,
               "NEXUS_IO_BACKEND": os.environ.get("NEXUS_IO_BACKEND", "epoll")}
        # PID 1 owns both children. Killing the wrapper on timeout also tears down the namespace.
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
                        "--pid", "--fork", "--kill-child=KILL", "--mount-proc", "--",
                        "/usr/bin/python3", "-I", "-B", "runner.py", "--isolated", *_namespaces()],
                       cwd=root, env=env, check=True, timeout=40)


def _isolate(parent):
    current = _namespaces()
    if (os.getpid() != 1 or len(parent) != len(current) or
            any(old == new for old, new in zip(parent, current)) or socket.if_nameindex() != [(1, "lo")]):
        raise RuntimeError("resolved regression requires fresh user, network, mount and PID namespaces")
    for mount in Path("/proc/self/mountinfo").read_text().splitlines():
        columns = mount.split()
        if columns[4] in ("/", "/run") and any(item.startswith(("shared:", "master:"))
                                                for item in columns[6:columns.index("-")]):
            raise RuntimeError("mount propagation is not private")
    # Never create, unlink or replace any path under the host /run, even on images
    # without a system bus. The private /run vanishes with the mount namespace.
    private = Path.cwd() / "run"
    (private / "dbus").mkdir(parents=True)
    subprocess.run(["mount", "--no-mtab", "--bind", private, "/run"], check=True)
    if not private.samefile("/run"):
        raise RuntimeError("private runtime directory was not mounted")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    return private / "dbus" / SOCKET.name


@contextmanager
def _child(command, **options):
    with subprocess.Popen(command, **options) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
                    raise


@contextmanager
def _private_bus(path):
    # No service activation, host bus configuration or machine-wide policy.
    config = Path.cwd() / "bus.conf"
    config.write_text(f"""<busconfig>
  <type>system</type>
  <listen>unix:path={path}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/><allow own="*"/>
    <allow send_destination="*"/><allow receive_sender="*"/>
  </policy>
</busconfig>""")
    with _child(["dbus-daemon", "--nofork", "--nopidfile", "--print-address=1", f"--config-file={config}"],
                stdout=subprocess.PIPE, text=True) as daemon:
        address = daemon.stdout.readline().strip()
        if not address or not path.is_socket() or not path.samefile(SOCKET):
            raise RuntimeError(f"private D-Bus failed to start: {address!r}")
        yield address


class Resolver:
    """A new connection for each daemon lifetime, with an independent link snapshot."""

    def __init__(self, address, state):
        self.servers, self.domains, self.dot = state
        self.index = None
        self.link_pending = state == EMPTY
        self.delay_read = False
        self.error = None
        self.writes = []
        self.snapshots = self.verified = 0
        self.info = Gio.DBusNodeInfo.new_for_xml(INTERFACES)
        flags = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
        self.bus = Gio.DBusConnection.new_for_address_sync(address, flags, None, None)
        self.owner = self.bus.get_unique_name()
        self.bus.register_object(MANAGER, self.info.interfaces[0], self._call, self._get, None)
        if self._bus_call("RequestName", "(su)", SERVICE, 4) != 1:
            raise RuntimeError("resolve1 name was already owned")

    def _bus_call(self, method, signature, *values):
        result = self.bus.call_sync(BUS, "/org/freedesktop/DBus", BUS, method, GLib.Variant(signature, values),
                                    None, Gio.DBusCallFlags.NONE, 2000, None)
        return result.unpack()[0]

    @property
    def state(self):
        return self.servers, self.domains, self.dot

    def _call(self, connection, sender, path, interface, method, parameters, invocation):
        try:
            if method == "FlushCaches":
                invocation.return_value(None)
                return
            args = parameters.unpack()
            if args[0] != socket.if_nametoindex(INTERFACE):
                raise AssertionError(f"{method} targeted a different interface: {args}")
            if method == "GetLink":
                if self.link_pending:
                    self.link_pending = False
                    invocation.return_dbus_error(SERVICE + ".NoSuchLink", "link not imported yet")
                    return
                link_path = f"{MANAGER}/link/_{args[0]}"
                if self.index is None:
                    self.index = args[0]
                    connection.register_object(link_path, self.info.interfaces[1], self._call, self._get, None)
                invocation.return_value(GLib.Variant("(o)", (link_path,)))
                return
            self.writes.append((method, args))
            if method == "SetLinkDNSEx":
                self.servers = [(af, bytes(addr), port, name) for af, addr, port, name in args[1]]
            elif method == "SetLinkDomains":
                self.domains = args[1]
            elif method == "SetLinkDNSOverTLS":
                self.dot = args[1]
            else:
                raise AssertionError(method)
            invocation.return_value(None)
        except Exception as exc:
            self.error = exc
            invocation.return_dbus_error(BUS + ".Error.Failed", str(exc))

    def _get(self, connection, sender, path, interface, prop):
        try:
            if path == MANAGER:
                if self.snapshots and self.state == DESIRED:
                    self.verified += 1
                return GLib.Variant("a(isb)", [(self.index, name, only) for name, only in self.domains])
            if prop == "DNSEx":
                if self.delay_read:
                    self.delay_read = False
                    loop = GLib.MainLoop()
                    GLib.timeout_add(300, loop.quit)
                    loop.run()
                self.snapshots += 1
                return GLib.Variant("a(iayqs)", self.servers)
            if prop == "Domains":
                return GLib.Variant("a(sb)", self.domains)
            if prop == "DNSOverTLS":
                return GLib.Variant("s", self.dot)
            raise AssertionError(prop)
        except Exception as exc:
            self.error = exc
            return None

    def close(self):
        if not self.bus.is_closed():
            try:
                if self._bus_call("ReleaseName", "(s)", SERVICE) != 1 or self._bus_call("NameHasOwner", "(s)", SERVICE):
                    raise RuntimeError("resolve1 owner did not disappear")
            finally:
                self.bus.close_sync(None)


def _wait(proc, resolver, condition, stage, *, absent_ms=0):
    # Dispatch the real D-Bus messages and child exit in the same event loop.
    # A disappearance must span a health check without relying on sleeps.
    context = GLib.MainContext.default()
    deadline = GLib.timeout_source_new(absent_ms or 7000)
    deadline.set_callback(lambda *_: GLib.SOURCE_REMOVE)
    deadline.attach(context)
    descriptor = os.pidfd_open(proc.pid)
    watch = GLib.io_add_watch(descriptor, GLib.PRIORITY_DEFAULT, GLib.IO_IN, lambda *_: GLib.SOURCE_CONTINUE)
    try:
        while True:
            if resolver.error:
                raise resolver.error
            status = proc.poll()
            if condition() or (absent_ms and status is None and deadline.is_destroyed()):
                return
            if status is not None or deadline.is_destroyed():
                raise AssertionError(f"{stage}: exit={status}, owner={resolver.owner}, "
                                     f"reads={resolver.snapshots}, verified={resolver.verified}, writes={resolver.writes}")
            context.iteration(True)
    finally:
        GLib.source_remove(watch)
        os.close(descriptor)
        deadline.destroy()


def _check_live(proc, index):
    if proc.poll() is not None or socket.if_nametoindex(INTERFACE) != index:
        raise AssertionError("Nexus exited or replaced its TUN device")
    query = struct.pack("!6H", 0x5241, 0x0100, 1, 0, 0, 0) + b"\x08resolved\x04test\0\0\1\0\1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect((STUB, 53))
        client.send(query)
        reply = client.recv(4096)
    identifier, flags, questions, answers = struct.unpack_from("!4H", reply)
    if ((identifier, flags & 0x800f, questions, answers) != (0x5241, 0x8000, 1, 1)
            or not reply.endswith(socket.inet_aton(ANSWER))):
        raise AssertionError(f"unexpected TUN DNS response: {reply.hex()}")


def _exercise(address, scenario):
    Path("tun.kdl").write_text(CONFIG)
    log = Path("nexus.log")
    resolver = Resolver(address, EMPTY)
    try:
        with log.open("wb") as output, _child(["./nxd", "run", "--config", "tun.kdl"],
                                             stdout=output, stderr=subprocess.STDOUT) as proc:
            ready = f"TUN listening on {INTERFACE}".encode()
            _wait(proc, resolver, lambda: resolver.verified and ready in log.read_bytes(), "initial DNS lease")
            index = resolver.index
            _check_live(proc, index)
            error = b"TUN host DNS conflict"
            if scenario == "restart":
                for state, stage in ((EMPTY, "blank replacement"), (DESIRED, "same settings"), (FOREIGN, "conflict")):
                    previous = resolver.owner
                    resolver.close()
                    if state == EMPTY:
                        _wait(proc, resolver, lambda: False, "between owners", absent_ms=550)
                        _check_live(proc, index)
                    resolver = Resolver(address, state)
                    if resolver.owner == previous:
                        raise AssertionError("restart reused the previous unique bus name")
                    if state == FOREIGN:
                        break
                    _wait(proc, resolver, lambda: resolver.verified >= 2, stage)
                    if resolver.index != index or resolver.state != DESIRED:
                        raise AssertionError(f"{stage}: {resolver.state}")
                    if state == DESIRED and resolver.writes:
                        raise AssertionError("rewrote identical DNS settings")
                    _check_live(proc, index)
                expected = FOREIGN
            elif scenario == "slow-read":
                # One read exceeds the usual check budget. The same lease must
                # remain in place, and a normal stop must undo all three writes.
                resolver.writes.clear()
                verified = resolver.verified
                resolver.delay_read = True
                _wait(proc, resolver, lambda: resolver.verified >= verified + 2, scenario)
                if resolver.writes or resolver.delay_read:
                    raise AssertionError("read retry rewrote DNS settings")
                _check_live(proc, index)
                expected = EMPTY
                error = None
                proc.terminate()
            elif scenario == "same-owner":
                # A user explicitly clearing DNS must not be mistaken for a restart.
                resolver.servers, resolver.domains, resolver.dot = expected = EMPTY
                resolver.writes.clear()
            else:
                resolver.close()
                expected = DESIRED
                resolver.writes.clear()
                if scenario == "stop":
                    _wait(proc, resolver, lambda: False, "before stop", absent_ms=100)
                    proc.terminate()
                    error = None
                else:
                    error = b"TUN host DNS unavailable"
            _wait(proc, resolver, lambda: proc.returncode is not None, scenario)
            if error:
                if proc.returncode <= 0 or error not in log.read_bytes():
                    raise AssertionError(f"{scenario}: expected {error} and nonzero exit")
            elif proc.returncode:
                raise AssertionError(f"shutdown during owner change failed: {proc.returncode}")
            if scenario == "slow-read":
                writes = [method for method, _ in resolver.writes]
                if writes != ["SetLinkDomains", "SetLinkDNSEx", "SetLinkDNSOverTLS"]:
                    raise AssertionError(f"unexpected cleanup sequence: {writes}")
            elif resolver.writes:
                raise AssertionError(f"{scenario}: unexpected DNS writes: {resolver.writes}")
            if not resolver.snapshots or resolver.state != expected:
                raise AssertionError(f"{scenario}: unexpected DNS writes: {resolver.writes}")
            if log.read_bytes().count(ready) != 1 or INTERFACE in dict(socket.if_nameindex()).values():
                raise AssertionError("unexpected TUN restart or incomplete teardown")
    except Exception:
        if log.exists():
            print(log.read_text(errors="replace"), file=sys.stderr)
        raise
    finally:
        resolver.close()


if __name__ == "__main__":
    if len(sys.argv) == 2:
        check_resolved_restart(Path(sys.argv[1]).resolve(strict=True))
    elif sys.argv[1:2] == ["--isolated"]:
        private_socket = _isolate(sys.argv[2:])
        from gi.repository import Gio, GLib

        with _private_bus(private_socket) as bus_address:
            for scenario in ("restart", "slow-read", "same-owner", "stop", "timeout"):
                _exercise(bus_address, scenario)
        print("TUN survived resolved owner changes and preserved conflicting DNS settings")
    else:
        raise SystemExit("usage: tun_resolved_support.py <nxd>")
