"""RFC 6455 client shared by the control-plane integration tests."""
import base64
import hashlib
import json
import os
import socket
import struct
from contextlib import contextmanager

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_frame(opcode: int, payload: bytes) -> bytes:
    mask = b"\x37\xfa\x21\x3d"
    hdr = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        hdr.append(0x80 | n)
    elif n <= 65535:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    return bytes(hdr) + bytes(b ^ mask[i & 3] for i, b in enumerate(payload))


def ws_recv(sock: socket.socket, buf: bytearray) -> tuple[int, bytes]:
    def need(n: int) -> None:
        while len(buf) < n:
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("ws closed")
            buf.extend(chunk)

    need(2)
    op, length, pos = buf[0] & 0x0F, buf[1] & 0x7F, 2
    if length == 126:
        need(4)
        length, pos = struct.unpack("!H", buf[2:4])[0], 4
    elif length == 127:
        need(10)
        length, pos = struct.unpack("!Q", buf[2:10])[0], 10
    need(pos + length)
    payload = bytes(buf[pos : pos + length])
    del buf[: pos + length]
    return op, payload


def ws_connect(port: int, path: str, extra: dict[str, str] | None = None) -> tuple[int, socket.socket, bytearray]:
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    s.settimeout(5.0)
    hdrs = [
        f"GET {path} HTTP/1.1", f"Host: 127.0.0.1:{port}",
        "Upgrade: websocket", "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13",
        *(f"{k}: {v}" for k, v in (extra or {}).items()),
    ]
    s.sendall(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii"))
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    end = buf.find(b"\r\n\r\n")
    lines = bytes(buf[:end]).decode("iso-8859-1").split("\r\n")
    del buf[: end + 4]
    status = int(lines[0].split()[1])
    parsed = {k.lower().strip(): v.strip() for ln in lines[1:] if ":" in ln for k, v in [ln.split(":", 1)]}
    if status == 101:
        assert parsed.get("sec-websocket-accept") == expected, (parsed, expected)
    return status, s, buf


@contextmanager
def subscribe(port: int, auth: dict[str, str], channel: str):
    status, sock, buf = ws_connect(port, "/v1/ws", auth)
    with sock:
        assert status == 101, status
        sock.settimeout(2.0)
        request = {"type": "subscribe", "channels": [channel], "interval_ms": 200}
        if channel == "logs":
            request["since"] = 0
        sock.sendall(ws_frame(1, json.dumps(request).encode()))

        def receive():
            while True:
                op, payload = ws_recv(sock, buf)
                if op == 9:
                    sock.sendall(ws_frame(10, payload))
                    continue
                assert op == 1, (op, payload[:100])
                return json.loads(payload)

        ack = receive()
        assert ack["type"] == "subscribed" and ack["channels"] == [channel], ack

        def read():
            event = receive()
            assert event["type"] == ("log" if channel == "logs" else channel), event
            return event["data"]

        yield read
