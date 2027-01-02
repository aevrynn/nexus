"""Drive the SDK-built VPN modules over loopback, without a TUN or system routes."""
import http.client
from pathlib import Path
import secrets
import socket
import ssl
import struct
import sys
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

from e2e_harness import (listener_ports, make_cert, nexus_process, socks5_udp_echo,
                         tcp_responder)
from linux_protocol_modules import mapped_modules
from tun_mobile_e2e import packet


def config(root, name, listener, endpoint, final="vpn"):
    path = root / f"{name}.kdl"
    path.write_text(f"""
workers 1
shutdown-grace-ms 200
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port={listener}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
endpoints {{ {endpoint} }}
routing {{ final "{final}"; }}
""")
    return path


def openvpn(core, root, credentials, password, mux_port, transport, mode, server_direction=None):
    (cert, key), (client_cert, client_key) = credentials
    cipher = "chacha20-poly1305" if transport == "udp" else "aes-128-gcm"
    static_key = root / "static.key"
    static_key.write_text("-----BEGIN OpenVPN Static key V1-----\n"
                          + "".join(secrets.token_hex(16) + "\n" for _ in range(16))
                          + "-----END OpenVPN Static key V1-----\n")
    static_key.chmod(0o600)

    def protocol(direction):
        local = f"key-direction {direction}" if direction is not None else ""
        return f"""
    transport "{transport}"
    static-key-file "{static_key}"
    tls-auth-mode "{mode}"
    data-ciphers "{cipher}"
    {local}
"""

    client_direction = 1 - server_direction if server_direction is not None else None
    server_port, client_port, gateway = listener_ports(2, tcp_udp=True)
    server = config(root, "server", server_port, f"""
openvpn-server "gateway" {{
    listen host="127.0.0.1" port={gateway}
    {protocol(server_direction)}
    address "127.0.0.2/30"
    tls {{
        certificate-file "{cert}"
        private-key-file "{key}"
        client-ca-file "{client_cert}"
        verify-client-certificate "require"
    }}
    users {{ user "alice" password-file="{password}"; }}
}}
""", "direct")
    client = config(root, "client", client_port, f"""
openvpn-client "vpn" {{
    server host="127.0.0.1" port={gateway}
    {protocol(client_direction)}
    tls {{
        server-name "localhost"
        ca-file "{cert}"
        verify #true
        client-cert-file "{client_cert}"
        client-key-file "{client_key}"
    }}
    authentication username="alice" password-file="{password}"
    connect-timeout-ms 4000
}}
""")
    directions = "" if server_direction is None else f" server={server_direction} client={client_direction}"
    description = f"OpenVPN {transport} {mode}{directions}"
    with nexus_process(core, server) as gateway_proc, nexus_process(core, client) as client_proc:
        # The /30 has a single lease (127.0.0.1). Route to that lease and the
        # L3 multiplexer's first UDP port so the server sends the packet back.
        body = description.encode() + bytes(range(256))
        try:
            echo = socks5_udp_echo(client_port, mux_port, body, bind_client=True)
        except TimeoutError as exc:
            raise AssertionError(f"{description} did not return the leased UDP packet") from exc
        assert echo == body, description
        for proc in (gateway_proc, client_proc):
            assert mapped_modules(proc.pid) == {"nxd-openvpn.so", "nxd-socks5.so"}
    print(f"PASS SDK {description}, mTLS, password, lease and {cipher} UDP echo")


def cstp(kind, data):
    return b"STF\x01" + struct.pack("!HBB", len(data), kind, 0) + data


def openconnect(core, root, cert, key, password):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.set_alpn_protocols(["http/1.1"])
    probe = b"sdk-check"
    body = b"OpenConnect" + bytes(range(256))
    dest = 32225
    stages = []
    mux_port = None

    def handle(client):
        nonlocal mux_port
        with tls.wrap_socket(client, server_side=True) as conn, conn.makefile("rb") as stream:
            line = stream.readline(1024)
            headers = http.client.parse_headers(stream)
            assert headers["Host"] == "localhost", headers
            if line == b"POST / HTTP/1.1\r\n":
                size = int(headers["Content-Length"])
                assert 0 < size < 16384
                request = ET.fromstring(stream.read(size))
                assert request.tag == "config-auth"
                if not stages:
                    assert request.get("type") == "init"
                    reply = (b"<config-auth><opaque><nonce>sdk-auth</nonce></opaque>"
                             b"<auth id='main'><form><input name='password'/>"
                             b"</form></auth></config-auth>")
                    framed = f"Content-Length: {len(reply)}\r\n\r\n".encode() + reply
                else:
                    assert stages == ["init"] and request.get("type") == "auth-reply"
                    assert request.findtext("opaque/nonce") == "sdk-auth"
                    assert request.findtext("auth/username") == "alice"
                    assert request.findtext("auth/password") == password.read_text()
                    chunks = (b"<config-auth type='complete'><session-token>sdk-",
                              b"token</session-token></config-auth>")
                    framed = b"Transfer-Encoding: chunked\r\n\r\n"
                    for chunk in chunks:
                        framed += f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n"
                    framed += b"0\r\n\r\n"
                stages.append(request.get("type"))
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nConnection: close\r\n" + framed)
                return

            assert line == b"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\n", line
            assert stages == ["init", "auth-reply"]
            assert headers["Cookie"] == "webvpn=sdk-token"
            assert headers["X-CSTP-Version"] == "1"
            # A DPD frame sharing the TLS record with the CONNECT response
            # must reach the decoder even if the HTTP parser reads ahead.
            conn.sendall(b"HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.91.0.2\r\n"
                         b"X-CSTP-MTU: 1360\r\nX-CSTP-Keepalive: disabled\r\n"
                         b"X-CSTP-DPD: disabled\r\n\r\n" + cstp(3, probe))
            frames = {}
            for _ in range(2):
                header = stream.read(8)
                assert header[:4] == b"STF\x01", header
                size, kind, reserved = struct.unpack("!HBB", header[4:])
                assert not reserved and kind in (0, 4) and kind not in frames
                frames[kind] = stream.read(size)
            assert frames[4] == probe
            datagram = frames[0]
            assert datagram[0] == 0x45 and datagram[9] == 17
            src, dst = datagram[12:16], datagram[16:20]
            assert src == socket.inet_aton("10.91.0.2") and dst == socket.inet_aton("127.0.0.1")
            sport, dport, length = struct.unpack_from("!3H", datagram, 20)
            assert sport and dport == dest and length == len(body) + 8 and datagram[28:] == body
            mux_port = sport
            reply = cstp(0, packet(dst, src, dport, sport, b"reply-" + body))
            conn.sendall(reply[:5])
            conn.sendall(reply[5:])
            stages.append("CSTP")
            stream.read(1)

    with tcp_responder(handle) as gateway:
        port, = listener_ports(0, tcp_udp=True)
        client = config(root, "openconnect", port, f"""
openconnect "vpn" {{
    server host="127.0.0.1" port={gateway}
    tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
    authentication username="alice" password-file="{password}"
    dtls #false
    connect-timeout-ms 4000
}}
""")
        with nexus_process(core, client) as proc:
            assert socks5_udp_echo(port, dest, body, bind_client=True) == b"reply-" + body
            assert mapped_modules(proc.pid) == {"nxd-openconnect.so", "nxd-socks5.so"}
    assert stages == ["init", "auth-reply", "CSTP"]
    print("PASS SDK OpenConnect HTTPS XML authentication, CSTP DPD and UDP echo")
    return mux_port


def verify(core: Path):
    with TemporaryDirectory(prefix="nexus-sdk-vpn-") as work:
        root = Path(work)
        server = make_cert(root)
        (root / "client").mkdir()
        client = make_cert(root / "client")
        password = root / "loopback.password"
        password.write_text("sdk-echo<&>")
        password.chmod(0o600)
        # Both fresh endpoints use the same L3 allocator. Observe its initial
        # port in the CSTP packet rather than hard-coding a private port range.
        mux_port = openconnect(core, root, *server, password)
        args = core, root, (server, client), password, mux_port
        openvpn(*args, "udp", "tls-crypt")
        openvpn(*args, "tcp", "tls-auth")
        openvpn(*args, "tcp", "tls-auth", server_direction=0)
        openvpn(*args, "udp", "tls-auth", server_direction=1)


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(strict=True))
