#!/usr/bin/env python3
"""Exercise AnyTLS, ShadowTLS, TUIC and MASQUE with the static core on loopback."""
import argparse
import os
import socket
import ssl
import tempfile
from pathlib import Path

from e2e_harness import (SocksRejected, core_binary, echo_pair, exact, free_port, listener_ports,
                         make_cert, nexus_process, reload_signal, socks5_connect, socks5_udp_echo, tcp_responder)


def anytls_users(binary, root, cert, key, echo_port):
    server_port, client_port = listener_ports(2)
    server, client = root / "anytls-server.kdl", root / "anytls-client.kdl"
    users = ("first", "second")
    for name in users:
        path = root / name
        path.touch(mode=0o600)
        path.write_text(os.urandom(24).hex())

    def configure(blocked, members=users):
        entries = " ".join(f'user "{name}" password-file="{root / name}";' for name in members)
        server.write_text(f'''schema-version 1
role "server"
inbounds {{
  inbound "secure" type="anytls" {{
    listen host="127.0.0.1" port={server_port}
    authentication {{ {entries} }}
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
  }}
}}
outbounds {{ direct; }}
routing {{ rules {{
  - action="reject" {{ auth-user "{blocked}"; }}
  - final "direct"
}}; }}
''')

    def check(name, allowed):
        # Each client starts a new AnyTLS session against the same running listener.
        client.write_text(f'''schema-version 1
role "client"
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port={client_port}; authentication "none"; }}; }}
outbounds {{
  direct
  outbound "up" type="anytls" {{
    server host="127.0.0.1" port={server_port}
    authentication {{ password-file "{root / name}"; }}
    tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
  }}
}}
routing {{ final "up"; }}
''')
        with nexus_process(binary, client):
            try:
                with socks5_connect(client_port, "127.0.0.1", echo_port) as conn:
                    conn.sendall(b"probe")
                    if allowed:
                        assert exact(conn, 5) == b"probe"
                    else:
                        assert conn.recv(1) == b"", f"{name} unexpectedly reached the target"
            except (SocksRejected, ConnectionResetError, BrokenPipeError, EOFError):
                if allowed:
                    raise

    configure("first")
    with nexus_process(binary, server) as process:
        check("second", True)
        check("first", False)
        configure("second")
        reload_signal(process)
        check("first", True)
        check("second", False)
        configure("unused", ("second",))
        reload_signal(process)
        check("second", True)
        check("first", False)
    print("AnyTLS authenticated routing, policy reload and account removal passed")


def tls13_cover(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)

    def handle(client):
        try:
            with ctx.wrap_socket(client, server_side=True) as tls:
                tls.sendall(b"COVER-TLS13-OK")
        except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
            # A proxied handshake can leave the cover connection early.
            pass

    return tcp_responder(handle)


def run_e2e(nexus_bin):
    with (tempfile.TemporaryDirectory(prefix="nexus-proto-e2e-") as tmp,
          echo_pair() as (tcp_port, udp_port)):
        root = Path(tmp)
        cert, key = make_cert(root)
        anytls_users(nexus_bin, root, cert, key, tcp_port)
        pass_f = root / "pass.txt"
        pass_f.write_text("e2e-secret\n")
        os.chmod(pass_f, 0o600)
        uuid_f = root / "uuid.txt"
        uuid_f.write_text("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f\n")
        os.chmod(uuid_f, 0o600)
        bearer_f = root / "bearer.txt"
        bearer_f.write_text("e2e-bearer-token\n")
        os.chmod(bearer_f, 0o600)

        with tls13_cover(cert, key) as cover_port:
            stls_listen_port = free_port()
            stls_srv_cfg = root / "stls_srv.kdl"
            stls_srv_cfg.write_text(f'''schema-version 1
role "server"
inbounds {{
  inbound "stls-in" type="shadowtls" {{
      listen host="127.0.0.1" port={stls_listen_port}
      handshake host="127.0.0.1" port={cover_port}
      target host="127.0.0.1" port={tcp_port}
      strict-tls13 #true
      authentication {{ user "u1" password-file="{pass_f}"; }}
  }}
}}
outbounds {{
  outbound "direct" type="direct"
}}
routing {{ final "direct"; }}
''')
            with nexus_process(nexus_bin, stls_srv_cfg):
                for fp in ("chrome", "edge", "firefox", "safari", "ios", "android"):
                    socks_port = free_port()
                    stls_cli_cfg = root / f"stls_cli_{fp}.kdl"
                    stls_cli_cfg.write_text(f'''schema-version 1
role "client"
inbounds {{
  inbound "socks" type="socks5" {{ listen host="127.0.0.1" port={socks_port}; authentication "none"; }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "stls" type="shadowtls" {{
      server host="127.0.0.1" port={stls_listen_port}
      strict-tls13 #true
      authentication {{ password-file "{pass_f}"; }}
      tls {{ server-name "localhost"; ca-file "{cert}"; fingerprint "{fp}"; verify #true; }}
  }}
}}
routing {{ final "stls"; }}
''')
                    with (nexus_process(nexus_bin, stls_cli_cfg),
                          socks5_connect(socks_port, "127.0.0.1", tcp_port) as conn):
                        msg = f"stls-e2e-{fp}".encode()
                        conn.sendall(msg)
                        assert exact(conn, len(msg)) == msg, fp

                # Plain TLS client passthrough through ShadowTLS cover fallback
                tls_ctx = ssl.create_default_context(cafile=str(cert))
                with socket.create_connection(("127.0.0.1", stls_listen_port), timeout=5) as raw_sock:
                    with tls_ctx.wrap_socket(raw_sock, server_hostname="localhost") as tls_conn:
                        banner = exact(tls_conn, len(b"COVER-TLS13-OK"))
                        if banner != b"COVER-TLS13-OK":
                            raise RuntimeError(f"ShadowTLS cover passthrough mismatch: {banner!r}")
                print("E2E ShadowTLS v3 + 6 uTLS presets + cover TLS 1.3 passthrough passed")

        # 2. TUIC v5 (server + client with uTLS firefox + TCP & UDP relay)
        tuic_listen_port = free_port(udp=True)
        tuic_srv_cfg = root / "tuic_srv.kdl"
        tuic_srv_cfg.write_text(f'''schema-version 1
role "server"
inbounds {{
  inbound "tuic-in" type="tuic" {{
      listen host="127.0.0.1" port={tuic_listen_port}
      congestion-control "bbr"
      authentication {{ user "u1" uuid-file="{uuid_f}" password-file="{pass_f}"; }}
      tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
  }}
}}
outbounds {{
  outbound "direct" type="direct"
}}
routing {{ final "direct"; }}
''')
        tuic_socks_port = free_port()
        tuic_cli_cfg = root / "tuic_cli.kdl"
        tuic_cli_cfg.write_text(f'''schema-version 1
role "client"
inbounds {{
  inbound "socks" type="socks5" {{ listen host="127.0.0.1" port={tuic_socks_port}; authentication "none"; }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "tuic-out" type="tuic" {{
      server host="127.0.0.1" port={tuic_listen_port}
      congestion-control "bbr"
      authentication {{ uuid-file "{uuid_f}"; password-file "{pass_f}"; }}
      tls {{ server-name "localhost"; ca-file "{cert}"; fingerprint "firefox"; verify #true; }}
  }}
}}
routing {{ final "tuic-out"; }}
''')
        with nexus_process(nexus_bin, tuic_srv_cfg), nexus_process(nexus_bin, tuic_cli_cfg):
            with socks5_connect(tuic_socks_port, "127.0.0.1", tcp_port) as conn:
                msg = b"tuic-tcp-e2e"
                conn.sendall(msg)
                assert exact(conn, len(msg)) == msg
            payload = b"tuic-udp-e2e"
            assert socks5_udp_echo(tuic_socks_port, udp_port, payload, bind_client=True) == payload
        print("E2E TUIC v5 + uTLS firefox (SOCKS5 TCP + UDP) passed")

        # 3. MASQUE Outbound (MASQUE server + client with uTLS safari + UDP relay)
        mq_listen_port = free_port(udp=True)
        mq_srv_cfg = root / "mq_srv.kdl"
        mq_srv_cfg.write_text(f'''schema-version 1
role "server"
inbounds {{
  inbound "masque-in" type="masque" {{
      listen host="127.0.0.1" port={mq_listen_port}
      authority "localhost"
      authentication {{ bearer-file "{bearer_f}"; }}
      tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
      allow cidr="127.0.0.0/8" first-port=1 last-port=65535
  }}
}}
outbounds {{
  outbound "direct" type="direct"
}}
routing {{ final "direct"; }}
''')
        mq_socks_port = free_port()
        mq_cli_cfg = root / "mq_cli.kdl"
        mq_cli_cfg.write_text(f'''schema-version 1
role "client"
inbounds {{
  inbound "socks" type="socks5" {{ listen host="127.0.0.1" port={mq_socks_port}; authentication "none"; }}
}}
outbounds {{
  outbound "direct" type="direct"
  outbound "mq-out" type="masque" {{
      server host="127.0.0.1" port={mq_listen_port}
      authority "localhost"
      authentication {{ bearer-file "{bearer_f}"; }}
      tls {{ server-name "localhost"; ca-file "{cert}"; fingerprint "safari"; verify #true; }}
  }}
}}
routing {{ final "mq-out"; }}
''')
        with nexus_process(nexus_bin, mq_srv_cfg), nexus_process(nexus_bin, mq_cli_cfg):
            payload = b"masque-udp-e2e"
            assert socks5_udp_echo(mq_socks_port, udp_port, payload, bind_client=True) == payload
        print("E2E MASQUE outbound + uTLS safari (SOCKS5 UDP CONNECT-UDP) passed")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("nexus_bin")
    args = ap.parse_args()
    run_e2e(core_binary(args.nexus_bin))
