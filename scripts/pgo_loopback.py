"""Loopback peers and process helpers for PGO training on Windows, macOS and Linux."""

import contextlib
import ctypes
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import selectors
import signal
import socket
import struct
import subprocess
import threading


def exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        if not (chunk := sock.recv(size - len(buf))):
            raise RuntimeError(f"unexpected EOF after {len(buf)}/{size} bytes")
        buf.extend(chunk)
    return bytes(buf)

def reserve_port(kind: int, *, exclude: tuple[int, ...] = (), dual: bool = False) -> int:
    for _ in range(64):
        with socket.socket(socket.AF_INET, kind) as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            if port in exclude:
                continue
            if dual:
                other = socket.SOCK_DGRAM if kind == socket.SOCK_STREAM else socket.SOCK_STREAM
                with socket.socket(socket.AF_INET, other) as paired:
                    try:
                        paired.bind(("127.0.0.1", port))
                    except OSError:
                        continue
            return port
    raise RuntimeError("failed to reserve a distinct loopback port")


def chmod_0600(path: Path) -> None:
    if os.name != "nt": path.chmod(0o600); return
    adv, k32 = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    vp, u32, ci = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int
    for fn, argt, rest in (
        (k32.GetCurrentProcess, [], vp), (k32.CloseHandle, [vp], ci), (k32.LocalFree, [vp], vp),
        (adv.OpenProcessToken, [vp, u32, ctypes.POINTER(vp)], ci),
        (adv.GetTokenInformation, [vp, u32, vp, u32, ctypes.POINTER(u32)], ci),
        (adv.ConvertSidToStringSidW, [vp, ctypes.POINTER(vp)], ci),
        (adv.ConvertStringSecurityDescriptorToSecurityDescriptorW, [ctypes.c_wchar_p, u32, ctypes.POINTER(vp), vp], ci),
        (adv.GetSecurityDescriptorDacl, [vp, ctypes.POINTER(ci), ctypes.POINTER(vp), ctypes.POINTER(ci)], ci),
        (adv.SetNamedSecurityInfoW, [ctypes.c_wchar_p, u32, u32, vp, vp, vp, vp], u32),
    ): fn.argtypes, fn.restype = argt, rest
    tok, sd, sid_ptr = vp(), vp(), vp()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)): raise ctypes.WinError(ctypes.get_last_error())
    try:
        need = u32(0); adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(need))
        if not need.value: raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_string_buffer(need.value)
        if not adv.GetTokenInformation(tok, 1, buf, need.value, ctypes.byref(need)): raise ctypes.WinError(ctypes.get_last_error())
        cur_sid = vp.from_buffer(buf).value
        if not adv.ConvertSidToStringSidW(cur_sid, ctypes.byref(sid_ptr)): raise ctypes.WinError(ctypes.get_last_error())
        sddl = f"D:P(A;;FA;;;{ctypes.wstring_at(sid_ptr.value)})"
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None): raise ctypes.WinError(ctypes.get_last_error())
        present, defaulted, dacl = ci(0), ci(0), vp()
        if not adv.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)) or not present.value or not dacl.value:
            raise OSError("failed to extract private DACL")
        # SE_FILE_OBJECT=1, OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION=0x80000005
        if err := adv.SetNamedSecurityInfoW(ctypes.create_unicode_buffer(str(path)), 1, 0x80000005, cur_sid, None, dacl, None):
            raise ctypes.WinError(err)
    finally:
        if sid_ptr.value: k32.LocalFree(sid_ptr)
        if sd.value: k32.LocalFree(sd)
        k32.CloseHandle(tok)

def stop_nexus_proc(proc: subprocess.Popen[bytes]) -> None:
    """Stop Nexus gracefully so atexit flushes LLVM .profraw on all platforms."""
    if proc.poll() is not None: return
    if os.name == "nt":
        k32 = ctypes.windll.kernel32
        k32.OpenEventW.argtypes, k32.OpenEventW.restype = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p], ctypes.c_void_p
        k32.SetEvent.argtypes, k32.CloseHandle.argtypes = [ctypes.c_void_p], [ctypes.c_void_p]
        if h := k32.OpenEventW(0x0002, 0, f"Local\\nexus-stop-{proc.pid}"):
            try: k32.SetEvent(h)
            finally: k32.CloseHandle(h)
        else: proc.terminate()
    else:
        proc.send_signal(signal.SIGTERM)
    try: proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill(); proc.wait(timeout=5)

def build_dns_query(txid: int, domain: str, qtype: int = 1) -> bytes:
    out = bytearray(struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0))
    for label in domain.split("."):
        b = label.encode("ascii"); out.append(len(b)); out.extend(b)
    return bytes(out) + b"\x00" + struct.pack("!HH", qtype, 1)


class LoopbackEchoServer:
    """Multithreaded local TCP echo, HTTP/1.1 origin, UDP echo, and mock DNS server."""

    def __init__(self) -> None:
        self._wake, self._stop = socket.socketpair()
        self._tcp, self._http = self._bind_tcp(), self._bind_tcp()
        self._download = self._bind_tcp()
        self.download_port = self._download.getsockname()[1]
        self._udp, self._dns = self._bind_udp(), self._bind_udp()
        self.tcp_port, self.http_port = self._tcp.getsockname()[1], self._http.getsockname()[1]
        self.udp_port, self.dns_port = self._udp.getsockname()[1], self._dns.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    @staticmethod
    def _bind_tcp() -> socket.socket:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        listener.setblocking(False)
        return listener

    @staticmethod
    def _bind_udp() -> socket.socket:
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.bind(("127.0.0.1", 0))
        listener.setblocking(False)
        return listener

    def __enter__(self) -> "LoopbackEchoServer":
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.sendall(b"x")
        self._thread.join()
        for sock in (self._tcp, self._http, self._download, self._udp, self._dns, self._wake, self._stop):
            sock.close()

    def _serve(self) -> None:
        with selectors.DefaultSelector() as events, ThreadPoolExecutor(max_workers=16) as handlers:
            events.register(self._wake, selectors.EVENT_READ)
            events.register(self._udp, selectors.EVENT_READ)
            events.register(self._dns, selectors.EVENT_READ)
            events.register(self._tcp, selectors.EVENT_READ, self._handle_echo)
            events.register(self._http, selectors.EVENT_READ, self._handle_http)
            events.register(self._download, selectors.EVENT_READ, self._handle_download)
            while True:
                for key, _ in events.select():
                    listener = key.fileobj
                    if listener is self._wake:
                        return
                    with contextlib.suppress(BlockingIOError, ConnectionResetError):
                        if key.data:
                            conn, _ = listener.accept()
                            handlers.submit(key.data, conn)
                        elif listener is self._udp:
                            data, peer = listener.recvfrom(65535)
                            listener.sendto(data, peer)
                        else:
                            self._serve_dns()

    @staticmethod
    def _handle_echo(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10)
            while True:
                try: data = conn.recv(65536)
                except OSError: break
                if not data: break
                conn.sendall(data)

    @staticmethod
    def _handle_download(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10)
            if exact(conn, 1) != b"D": return
            for i in range(128):
                conn.sendall(bytes([i]) * 65536)

    @staticmethod
    def _handle_http(conn: socket.socket) -> None:
        body = b"nexus-pgo-http-ok\n" * 64
        resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
        with conn:
            conn.settimeout(5)
            head = bytearray()
            while b"\r\n\r\n" not in head and len(head) < 16384:
                if not (chunk := conn.recv(4096)): return
                head.extend(chunk)
            conn.sendall(resp)

    def _serve_dns(self) -> None:
        data, peer = self._dns.recvfrom(4096)
        if len(data) < 17:
            return
        pos = 12
        while pos < len(data) and data[pos] != 0:
            pos += 1 + data[pos]
        if pos + 5 > len(data):
            return
        qend, qtype = pos + 5, struct.unpack("!H", data[pos + 1:pos + 3])[0]
        answer = struct.pack("!HHH", int(qtype == 1), 0, 0) + data[12:qend]
        if qtype == 1:
            answer += struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton("127.0.0.1"))
        self._dns.sendto(data[:2] + b"\x81\x80\x00\x01" + answer, peer)
