"""Validate the optional Linux protocol modules without changing installed files."""
import asyncio
import base64
import errno
import json
import os
import re
import shutil
import socket
import subprocess

from control_ws_probe_e2e import wait_operation
from core_control_e2e import http_req
from framed_udp import check_udp
from linux_leaf_modules import verify_leaf_modules
from linux_module_loader import (mapped_modules, require_mappings, verify_control_service, verify_listener, verify_loader,
                                 verify_mesh, verify_quic_application)
from quic_loopback import echo, free_port, socks5_connect
from sdk_modules import linux_modules

HOST = "127.0.0.1"


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def verify_module_abi(binary):
    """Count only actual host dependencies, including weak private imports."""
    def symbols(path, kind):
        output = subprocess.check_output(
            ["nm", "-D", "--format=just-symbols", kind, path], text=True)
        return set(output.splitlines())

    def needed(path):
        table = subprocess.check_output(["readelf", "--dynamic", "--wide", path], text=True)
        return {os.path.basename(lib) for lib in re.findall(r"\(NEEDED\).*?\[([^]]+)\]", table)}

    host = symbols(binary, "--defined-only")
    modules = linux_modules()
    if not modules or len(modules) != len(set(modules)):
        raise AssertionError(modules)
    if linked := needed(binary).intersection(modules):
        raise AssertionError(f"core eagerly links protocol modules {linked}")
    for name in modules:
        path = binary.with_name(name)
        exported = symbols(path, "--defined-only")
        assert exported == {"nexus_protocol"}, (name, exported)
        dependencies = needed(path)
        assert not dependencies.intersection(modules), (name, dependencies)
        imports = symbols(path, "--undefined-only")
        assert not (imports & host), (name, imports & host)
        assert not any(s.startswith(("_Z", "nx_", "nexus_")) for s in imports), (name, imports)
        print(f"{name}: {path.stat().st_size} bytes, no host imports")
    print(f"Modules: {len(modules)} public ABI")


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


async def verify_vpn_modules(binary, root, reject, running, loaded):
    host = root / "nxd"
    cookie = root / "test.cookie"
    cookie.write_text("loopback-test")
    cookie.chmod(0o600)
    cfg = root / "vpn.kdl"
    for module, kind in (("openconnect", "openconnect"), ("openvpn", "openvpn-client")):
        port = free_port(socket.SOCK_STREAM)
        auth = f'authentication cookie-file="{cookie}"' if module == "openconnect" else ""
        text = f"""
workers 1
shutdown-grace-ms 200
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
endpoints {{ {kind} "vpn" {{
    server host="{HOST}" port=9
    {auth}
    tls {{ server-name "localhost"; ca-file "{root}/server.crt"; }}
}} }}
routing {{ final "vpn"; }}
"""
        name = f"nxd-{module}.so"
        await reject(host, cfg, text, name, "check")
        await reject(host, cfg, text, name)
        link = root / name
        link.symlink_to(binary.with_name("nxd-snell.so"))
        await reject(host, cfg, text, "incompatible protocol module", "check")
        await reject(host, cfg, text, "incompatible protocol module")
        link.unlink()
        link.symlink_to(binary.with_name(name))
        subprocess.run([host, "check", "--config", cfg], check=True, timeout=5)
        async with running(host, cfg, port) as pid:
            loaded(pid, name)
        link.unlink()


async def verify_stream_modules(binary, root, reject, running, loaded):
    host, cfg = root / "nxd", root / "streams.kdl"
    secret = root / "local-test.password"
    secret.write_text("local-fixture-password")
    secret.chmod(0o600)
    ssh = f"""
outbounds {{
    direct "direct"
    ssh "upstream" {{
        server host="{HOST}" port=9
        user "test"
        password-file "{secret}"
        host-key-sha256 "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    }}
}}
"""
    shadow = f"""
outbounds {{
    direct "direct"
    shadowtls "upstream" {{
        server host="{HOST}" port=9
        authentication {{ password-file "{secret}"; }}
        tls {{ server-name "localhost"; ca-file "{root}/server.crt"; verify #true; }}
    }}
}}
"""
    def secure(kind, settings):
        return f"""
outbounds {{
    direct "direct"
    outbound "upstream" type="{kind}" {{
        server host="{HOST}" port=9
        {settings}
        tls {{ server-name "localhost"; ca-file "{root}/server.crt"; verify #true; }}
    }}
}}
"""
    anytls = secure("anytls", f'authentication {{ password-file "{secret}"; }}')
    naive = secure("naive", f'protocol "h2"; authentication username="test" password-file="{secret}"')
    masque = secure("masque", f'authority "localhost"; authentication {{ bearer-file "{secret}"; }}')
    tor = """
libraries { - "onion" module="tor"; }
outbounds {
    direct "direct"
    onion "upstream" {
        server host="127.0.0.1" port=9050
        options { isolate-streams #true; }
    }
}
services { onion "local-control" { options { control-host "127.0.0.1"; control-port 9051; }; }; }
"""

    for module, outbound in (("ssh", ssh), ("shadowtls", shadow), ("anytls", anytls),
                             ("naive", naive), ("masque", masque), ("tor", tor)):
        port = free_port(socket.SOCK_STREAM)
        text = f"""
workers 1
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
{outbound}
routing {{ final "upstream"; }}
"""
        name = f"nxd-{module}.so"
        await reject(host, cfg, text, name, "check")
        await reject(host, cfg, text, name)
        # All packaged modules are available beside the real binary.
        async with running(binary, cfg, port) as pid:
            loaded(pid, name)
    cfg.write_text(text.replace(tor, 'outbounds { direct "upstream"; }'))
    async with running(binary, cfg, port) as pid:
        expect(mapped_modules(pid), set())


async def verify_openvpn_server(binary, root, reject, running, loaded):
    host, cfg = root / "nxd", root / "openvpn-server.kdl"
    key, cert = root / "server.key", root / "server.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "1", "-keyout", key, "-out", cert],
                   check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    name = "nxd-openvpn.so"
    link = root / name
    for transport, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
        port = free_port(kind)
        listener = free_port(socket.SOCK_STREAM)
        while listener == port:
            listener = free_port(socket.SOCK_STREAM)
        text = f"""
workers 1
log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={listener}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
endpoints {{ openvpn-server "server" {{
    listen host="{HOST}" port={port}
    transport "{transport}"
    address "10.55.0.1/24"
    tls {{ certificate-file "{cert}"; private-key-file "{key}"; client-ca-file "{cert}"; verify-client-certificate "require"; }}
}} }}
routing {{ final "direct"; }}
"""
        await reject(host, cfg, text, name, "check")
        await reject(host, cfg, text, name)
        link.symlink_to(binary.with_name(name))
        async with running(host, cfg, listener) as pid:
            loaded(pid, name)
            with socket.socket(socket.AF_INET, kind) as probe:
                try:
                    probe.bind((HOST, port))
                except OSError as exc:
                    assert exc.errno == errno.EADDRINUSE, exc
                else:
                    raise AssertionError(f"OpenVPN {transport} did not bind its listener")
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind((HOST, port))
        link.unlink()


async def verify_setup_module(binary, root, reject, running, client_config):
    # Use exactly the same library through the third-party configuration path.
    # The local test peer coalesces its last reply with application data.
    library = binary.with_name("nxd-tor.so")
    cfg = root / "setup.kdl"
    for isolate in (True, False):
        names = set()

        async def peer(reader, writer):
            try:
                greeting = b"\x05\x02\x00\x02" if isolate else b"\x05\x01\x00"
                expect(await reader.readexactly(len(greeting)), greeting)
                writer.write(b"\x05\x02" if isolate else b"\x05\x00")
                if isolate:
                    expect(await reader.readexactly(1), b"\x01")
                    user = await reader.readexactly((await reader.readexactly(1))[0])
                    assert user.startswith(b"nexus-iso-") and user not in names
                    names.add(user)
                    await reader.readexactly((await reader.readexactly(1))[0])
                    writer.write(b"\x01\x00")
                wire = await reader.readexactly(10)
                assert wire[:4] == b"\x05\x01\x00\x01"
                writer.write(b"\x05\x00\x00\x01" + wire[4:] + b"first")
                writer.write(await reader.readexactly(4))
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        async with asyncio.timeout(12), await asyncio.start_server(peer, HOST, 0) as listener:
            port = free_port(socket.SOCK_STREAM)
            text = client_config(port, listener.sockets[0].getsockname()[1], library).replace('udp #true', 'udp #false')
            await reject(binary, cfg, text, "invalid plugin option: options", "check")
            mode = "#true" if isolate else "#false"
            cfg.write_text(text.replace('options "client"', f'options {{ isolate-streams {mode}; }}'))
            async with running(binary, cfg, port):
                for _ in range(2):
                    reader, writer = await asyncio.open_connection(HOST, port)
                    try:
                        await socks5_connect(reader, writer, 8080)
                        expect(await reader.readexactly(5), b"first")
                        writer.write(b"echo")
                        await writer.drain()
                        expect(await reader.readexactly(4), b"echo")
                    finally:
                        writer.close()
                        await writer.wait_closed()
        assert len(names) == (2 if isolate else 0)


async def verify_protocol_modules(binary, root, reject, running, client_config, build_fixture):
    # Keep packaged modules intact. Missing and incompatible module tests
    # use an isolated copy of the executable with a fresh loader per run.
    shutil.copy2(binary, root / "nxd")
    observed = {}

    def loaded(pid, name, *dependencies):
        images = {binary.with_name(module) for module in (name, *dependencies)}
        require_mappings(pid, *images)
        expect(observed.setdefault(name, images), images)

    await verify_leaf_modules(binary, root, reject, running, loaded)
    await verify_openvpn_server(binary, root, reject, running, loaded)
    await verify_vpn_modules(binary, root, reject, running, loaded)
    await verify_stream_modules(binary, root, reject, running, loaded)
    await verify_setup_module(binary, root, reject, running, client_config)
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
    expected = {name[4:-3] for name in linux_modules()}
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
        expect(capabilities()["trojan"]["state"], "missing")
        candidate = root / "nxd-trojan.so"
        candidate.symlink_to(binary.with_name(candidate.name).resolve())
        try:
            expect(capabilities()["trojan"]["state"], "present")
            expect(mapped_modules(pid), set())
        finally:
            candidate.unlink()

        # A valid entry point for another protocol must fail typed binding.
        # The old listener and the connection opened through it stay live.
        candidate.symlink_to(binary.with_name("nxd-ssh.so").resolve())
        try:
            async with asyncio.timeout(12), await asyncio.start_server(echo, HOST, 0) as listener:
                reader, writer = await asyncio.open_connection(HOST, port)
                try:
                    await socks5_connect(reader, writer, listener.sockets[0].getsockname()[1])
                    cfg.write_text(control + outbound_config("trojan", port, secret, user_id, cert))
                    for _ in range(2):
                        code, _, body = http_req(api_port, "POST", "/v1/reload", control_headers)
                        assert code == 202, (code, body)
                        result = await wait_operation(api_port, json.loads(body)["operation_id"], "reload", token.read_text())
                        assert result["state"] == "failed", result
                        expect(capabilities()["trojan"]["state"], "failed")
                        writer.write(b"still open")
                        await writer.drain()
                        expect(await reader.readexactly(10), b"still open")
                        # Successful loads and errors are both process-local.
                        candidate.unlink()
                        candidate.symlink_to(binary.with_name("nxd-trojan.so").resolve())
                finally:
                    writer.close()
                    await writer.wait_closed()
        finally:
            candidate.unlink(missing_ok=True)

    async def verify(program, kind, text, port):
        name = f"{program.name}-{kind}.so"
        if kind == "trojan":
            text = control + text
        await reject(root / program.name, cfg, text, name, "check")
        await reject(root / program.name, cfg, text, name)
        subprocess.run([program, "check", "--config", cfg], check=True, timeout=5, stdout=subprocess.DEVNULL)
        async with running(program, cfg, port) as pid:
            if kind == "trojan":
                rows = capabilities()
                assert rows["trojan"]["state"] == "loaded", rows
                assert rows["snell"]["state"] == "present"
                assert rows["ssh"]["roles"] == ["outbound"]
                assert rows["openvpn-server"]["roles"] == ["endpoint"]
            required = (name, "nxd-wireguard.so") if kind in ("tailscale", "netbird") else (name,)
            loaded(pid, *required)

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
    nb = """netbird "nb" {
    control-url "https://127.0.0.1:9"
    on-demand #true
}"""
    await verify(binary, "netbird", mesh_config(nb), port)
    # A real mesh module loads its UDP transport by its declared dependency.
    mesh, transport = root / "nxd-tailscale.so", root / "nxd-wireguard.so"
    mesh.symlink_to(binary.with_name(mesh.name))
    try:
        for command in ("check", "run"):
            await reject(root / "nxd", cfg, mesh_config(ts), "tailscale requires wireguard", command)
        transport.symlink_to(binary.with_name("nxd-openconnect.so"))
        for command in ("check", "run"):
            await reject(root / "nxd", cfg, mesh_config(ts), "unexpected identity openconnect", command)
    finally:
        transport.unlink(missing_ok=True)
        mesh.unlink()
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
libraries {{ - "mesh-relay" module="derp"; }}
services {{
    mesh-relay "edge" {{
        options {{ derp-server listen-host="{HOST}" listen-port=0 stun-enabled=#false; }}
    }}
}}
"""
    await verify(binary, "derp", derp, port)
    await verify_control_service(binary, root, reject, running, loaded, control, api_port, control_headers)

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

    # Each module must also have been selected in its own right. A transitive
    # dependency cannot stand in for exercising the corresponding role.
    expect(set(observed), set(linux_modules()))
    print(f"Observed all {len(observed)} Linux modules in their real host processes")
    host_bytes = binary.stat().st_size
    module_bytes = sum(binary.with_name(name).stat().st_size for name in observed)
    print(f"Disk bytes for direct {host_bytes}, all modules {module_bytes}, service total {host_bytes + module_bytes}")
    for name, files in sorted(observed.items()):
        total = host_bytes + sum(path.stat().st_size for path in files)
        print(f"{name} with host and required modules: {total} bytes ({', '.join(sorted(p.name for p in files))})")
    await verify_loader(binary, root, reject, running, build_fixture)
    await verify_listener(binary, root, reject, running, build_fixture)
    await verify_quic_application(binary, root, reject, running, build_fixture)
    await verify_mesh(binary, root, reject, running, build_fixture)
