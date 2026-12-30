"""Validate the optional Linux protocol modules without changing installed files."""
from pathlib import Path
import base64
import json
from core_control_e2e import http_req
import os
import socket
import subprocess

from quic_loopback import free_port
from framed_udp import check_udp

HOST = "127.0.0.1"


def verify_module_abi(binary):
    """Count only actual host dependencies, including weak private imports."""
    def symbols(path, kind):
        output = subprocess.check_output(
            ["nm", "-D", "--format=just-symbols", kind, path], text=True)
        return set(output.splitlines())

    manifest = Path(__file__).resolve().parents[1] / "packaging/linux-modules.list"
    host = symbols(binary, "--defined-only")
    public, mixed, private = [], [], []
    for line in manifest.read_text().splitlines():
        name, *entries = line.split()
        path = binary.with_name(name)
        exported = symbols(path, "--defined-only")
        assert exported == set(entries), (name, exported, entries)
        imports = symbols(path, "--undefined-only") & host
        if entries == ["nexus_protocol"]:
            assert not imports, (name, imports)
            public.append(name)
        else:
            assert any(s.startswith("nx_build_") for s in imports), name
            (mixed if "nexus_protocol" in entries else private).append(name)
        print(f"{name}: {path.stat().st_size} bytes, {len(imports)} host imports")
    print(f"Modules: {len(public)} public, {len(mixed)} mixed, {len(private)} private")


def mapped_modules(pid):
    modules = set()
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6:
            name = Path(fields[5]).name
            if name.startswith("nxd-") and name.endswith(".so"):
                modules.add(name)
    return modules


def outbound_config(kind, listener, password, user_id, cert, *, target=9):
    uuid = f'uuid-file "{user_id}";' if kind == "tuic" else ""
    return f"""
workers 1
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={listener}; authentication "none"; }} }}
outbounds {{
    direct "direct"
    outbound "remote" type="{kind}" {{
        server host="{HOST}" port={target}
        authentication {{ {uuid} password-file "{password}"; }}
        tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
    }}
}}
routing {{ final "remote"; }}
"""


async def verify_protocol_modules(binary, root, reject, running):
    verify_module_abi(binary)
    # Reuse the temporary loopback certificate for the Trojan UDP pair.
    cert, key = root / "server.crt", root / "server.key"
    secret, user_id = root / "module.password", root / "module.uuid"
    secret.write_text("loopback-fixture-password\n")
    user_id.write_text("486e2ae2-6147-4dc3-93db-31982607b7d2\n")
    secret.chmod(0o600)
    user_id.chmod(0o600)
    cfg = root / "native-modules.kdl"

    # A query cannot run library constructors or poison a later load.
    token = root / "caps.token"
    token.write_text("test-capabilities-local-token-2026")
    token.chmod(0o600)
    control_headers = {"Authorization": "Bearer " + token.read_text()}
    api_port = free_port(socket.SOCK_STREAM)
    control = f'control http-listen="{HOST}:{api_port}" bearer-token-file="{token}"\n'
    manifest = Path(__file__).resolve().parents[1] / "packaging/linux-modules.list"
    expected = {line.split()[0][4:-3] for line in manifest.read_text().splitlines()}
    def capabilities():
        status, _, body = http_req(api_port, "GET", "/v1/capabilities", control_headers)
        assert status == 200 and b"/" not in body, body
        rows = json.loads(body)["protocols"]
        assert {r["module"] for r in rows if "module" in r} == expected, rows
        return {r["type"]: r for r in rows}

    port = free_port(socket.SOCK_STREAM)
    cfg.write_text(control + f"""
workers 1
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
""")
    async with running(root / binary.name, cfg, port) as pid:
        assert capabilities()["trojan"]["state"] == "missing"
        candidate = root / "nxd-trojan.so"
        candidate.symlink_to(binary.with_name(candidate.name).resolve())
        try:
            assert capabilities()["trojan"]["state"] == "present"
            assert not mapped_modules(pid)
        finally:
            candidate.unlink()

    async def verify(program, kind, text, port):
        name = f"{program.name}-{kind}.so"
        if kind == "trojan":
            text = control + text
        await reject(root / program.name, cfg, text, name)
        async with running(program, cfg, port) as pid:
            if kind == "trojan":
                rows = capabilities()
                assert rows["trojan"]["state"] == "loaded", rows
                assert rows["snell"]["state"] == "present"
                assert rows["ssh"]["roles"] == ["outbound"]
                assert rows["openvpn-server"]["roles"] == ["endpoint"]
            loaded = mapped_modules(pid)
            assert loaded == {name}, (name, loaded)

    for kind in ("trojan", "tuic", "hysteria2"):
        port = free_port(socket.SOCK_STREAM)
        await verify(binary, kind, outbound_config(kind, port, secret, user_id, cert), port)

    for file in ("private", "peer"):
        path = root / file
        path.write_bytes(base64.b64encode(os.urandom(32)))
        path.chmod(0o600)
    port = free_port(socket.SOCK_STREAM)
    def mesh_config(endpoint):
        return f"""
workers 1
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
endpoints {{ {endpoint} }}
routing {{ final "direct"; }}
"""
    wg = f"""wireguard "wg" {{
    private-key-file "{root}/private"
    local-address "10.8.0.2/32"
    on-demand #true
    peer {{
        server host="127.0.0.1" port=9
        peer-public-key-file "{root}/peer"
        allowed-ips "10.8.0.0/24"
    }}
}}"""
    await verify(binary, "wireguard", mesh_config(wg), port)
    ts = f"""tailscale "ts" {{
    hostname "test"
    control-url "https://127.0.0.1:9"
    state-dir "{root}/ts"
    ephemeral #true
}}"""
    await verify(binary, "tailscale", mesh_config(ts), port)
    # A CONNECT-IP server endpoint requires the module even with no
    # MASQUE inbound. Exercise the userspace port without a TUN device.
    mq = f"""masque-server "ip" {{
    listen host="{HOST}" port={free_port(socket.SOCK_DGRAM)}
    system #false
    version 3
    authority "localhost"
    authentication bearer-file="{secret}"
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
    address "10.99.0.1/24"
    client-address "10.99.0.0/29"
    advertise-routes "10.99.0.0/24"
    allow-ip "10.99.0.0/24"
}}"""
    await verify(binary, "masque", mesh_config(mq), port)

    port = free_port(socket.SOCK_STREAM)
    derp = f"""
workers 1
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
services {{ derp-server listen-host="{HOST}" listen-port=0 stun-enabled=#false; }}
"""
    await verify(binary, "derp", derp, port)

    # Server and client adapters share one module. The host must not load
    # unrelated listeners when a single QUIC service is configured.
    for kind in ("trojan", "tuic", "hysteria2", "masque"):
        port = free_port(socket.SOCK_STREAM if kind == "trojan" else socket.SOCK_DGRAM)
        uuid = f'uuid-file="{user_id}"' if kind == "tuic" else ""
        auth = f'authentication {{ user "local" {uuid} password-file="{secret}"; }}'
        if kind == "masque":
            auth = f'''authority "localhost"
        authentication {{ bearer-file "{secret}"; }}
        allow cidr="127.0.0.0/8" first-port=1 last-port=65535'''
        inbound = f"""
workers 1
log {{ privacy "verbose"; }}
inbounds {{
    inbound "local" type="{kind}" {{
        listen host="{HOST}" port={port}
        {auth}
        tls {{ certificate-file "{cert}"; private-key-file "{key}"; }}
    }}
}}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
"""
        await verify(binary, kind, inbound, port)
        if kind == "trojan":
            peer = root / "trojan-peer.kdl"
            peer.write_text(inbound)
            async with running(binary, peer, port):
                proxy = free_port(socket.SOCK_STREAM)
                cfg.write_text(outbound_config(kind, proxy, secret, user_id, cert, target=port))
                async with running(binary, cfg, proxy):
                    await check_udp(proxy, large=True)
