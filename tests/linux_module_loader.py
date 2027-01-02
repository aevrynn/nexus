"""Exercise installed and explicit third-party IP, listener, QUIC and mesh modules."""
import asyncio
import json
import os
import re
from pathlib import Path
import shutil
import socket
import struct
import subprocess

from bench_ss2022_udp import association
from control_ws_probe_e2e import wait_operation
from core_control_e2e import http_req
from quic_loopback import free_port
from sdk_modules import linux_modules

HOST = "127.0.0.1"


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


def mappings(pid):
    """Match the inode of the actual mapped image with its current path."""
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split(None, 5)
        if len(fields) != 6 or not fields[5].startswith("/"):
            continue
        path = Path(fields[5].removesuffix(" (deleted)"))
        if not path.name.startswith("nxd-") or path.suffix != ".so":
            continue
        assert path == Path(fields[5]), (pid, fields[5])
        # On Btrfs, /proc reports the filesystem's device and stat reports
        # the subvolume's device. Compare inodes before normalizing devices.
        info = path.stat()
        assert info.st_ino == int(fields[4]), (pid, path, info.st_ino, fields[4])
        yield path, (info.st_dev, info.st_ino)


def mapped_modules(pid):
    return {path.name for path, _ in mappings(pid)}


def require_mappings(pid, *files):
    expected = set()
    for file in files:
        info = file.stat()
        expected.add((info.st_dev, info.st_ino))
    actual = {identity for _, identity in mappings(pid)}
    assert actual == expected, (pid, mapped_modules(pid), files)


def document(port, declarations, endpoints, *, control="", final="vpn"):
    return f'''
workers 1
shutdown-grace-ms 300
log {{ privacy "verbose"; }}
{control}
{declarations}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct; }}
endpoints {{ {endpoints} }}
routing {{ final "{final}"; }}
'''


async def reflect(proxy, sizes=(1, 37, 1213, 1377)):
    # No destination process exists. The independently compiled module is the
    # only path capable of returning this packet and its original SOCKS peer.
    loop = asyncio.get_running_loop()
    async with asyncio.timeout(8), association(proxy) as (client, relay):
        for number, size in enumerate(sizes):
            endpoint = socket.inet_aton("192.0.2.9") + struct.pack("!H", 4200 + number)
            request = b"\0\0\0\1" + endpoint + bytes([number + 1]) * size
            await loop.sock_sendto(client, request, relay)
            reply, peer = await loop.sock_recvfrom(client, 65535)
            assert peer == relay and reply == request, (number, peer, reply[:32])


async def verify_loader(binary, root, reject, running, build_fixture):
    # Use a separate installation with no fallback modules in a parent lib/.
    stage = root / "loader"
    stage.mkdir()
    host = stage / "nxd"
    os.link(root / "nxd", host)
    socks = stage / "nxd-socks5.so"
    socks.symlink_to(binary.with_name(socks.name))
    cfg = stage / "loader.kdl"
    installed = stage / "nxd-wireguard.so"
    dependency = stage / "nxd-openvpn.so"
    ssh = stage / "nxd-ssh.so"
    proxy = free_port(socket.SOCK_STREAM)
    admin = free_port(socket.SOCK_STREAM)
    while admin == proxy:
        admin = free_port(socket.SOCK_STREAM)
    token = stage / "token"
    token.write_text("loader-only-status-loopback-value")
    token.chmod(0o600)
    control = f'control http-listen="{HOST}:{admin}" bearer-token-file="{token}"'
    native = 'wireguard "vpn" { server host="127.0.0.1" port=9; reflect #true; }'
    original = document(proxy, "", native)

    def build(path, *options):
        build_fixture(path, *options, source="protocol_loader.cppm")

    async def fails(text, reason):
        for command in ("check", "run"):
            await reject(host, cfg, text, reason, command)

    # No private-key-file is meaningful to this replacement. The host must
    # reach the public role even when a real protocol would reject the KDL.
    build(installed, "-DFIXTURE_SHORT")
    await fails(original, "invalid endpoint plugin ABI")
    build(installed)
    await fails(original, "wireguard requires openvpn")
    dependency.symlink_to(binary.with_name(ssh.name))
    await fails(original, "unexpected identity ssh")
    dependency.unlink()
    build(dependency, "-DFIXTURE_REVERSE")
    await fails(original, "protocol dependency cycle at wireguard")
    dependency.unlink()
    shutil.copy2(binary.with_name(dependency.name), dependency)
    cfg.write_text(original)
    subprocess.run([host, "check", "--config", cfg], check=True, timeout=5)
    async with running(host, cfg, proxy) as pid:
        require_mappings(pid, socks, installed, dependency)
        await reflect(proxy)

    alias = stage / "nxd-other.so"
    os.link(installed, alias)
    symlink = stage / "nxd-same.so"
    symlink.symlink_to(installed)
    declarations = f'''libraries {{
    - "image" path="{installed}"
    - "linked" path="{alias}"
    - "again" path="{symlink}"
    - "package" module="wireguard"
}}'''
    def selected(name):
        return document(proxy, declarations, f'image.{name} "vpn" {{ options {{ reflect #true; }} }}')

    # The selected descriptor has its own dependencies. The root's
    # requirements must also be present even when it is not the active role.
    await fails(selected("reflect"), "reflect requires ssh")
    shutil.copy2(binary.with_name(ssh.name), ssh)
    parked = dependency.rename(stage / "parked.so")
    await fails(selected("reflect"), "wireguard requires openvpn")
    parked.rename(dependency)
    for selector, reason in (
        ("short-root", "invalid selected protocol descriptor: invalid protocol plugin ABI"),
        ("short", "invalid selected protocol descriptor: invalid endpoint plugin ABI"),
        ("future", "invalid selected protocol descriptor: nexus.ip"),
        ("twice", "invalid selected protocol descriptor: invalid protocol plugin ABI"),
        ("invalid", "invalid selected protocol descriptor: invalid protocol plugin ABI"),
        ("duplicate", "invalid selected protocol descriptor: invalid protocol plugin ABI"),
        ("mismatch", "unexpected selected protocol name"),
        ("unknown", "unknown plugin protocol: unknown"),
        ("roles", "roles requires ssh: missing protocol capability"),
        ("circle", "protocol dependency cycle at circle"),
    ):
        await reject(host, cfg, selected(selector), reason, "check")

    await fails(selected("reflect").replace("reflect #true", "reflect #false"), "invalid IP port option reflect")
    for source in ("image", "linked", "again", "package"):
        # Rotate the first path so native and explicit opens both exercise
        # image deduplication. The fixture rejects a second selector call.
        views = [source] + [key for key in ("image", "linked", "again", "package") if key != source]
        endpoints = "\n".join(
            f'{key}.reflect "{tag}" {{ options {{ reflect #true; }} }}'
            for key, tag in zip(views, ("vpn", "other", "third", "fourth"), strict=True))
        cfg.write_text(document(proxy, declarations, endpoints, control=control))
        async with running(host, cfg, proxy) as pid:
            require_mappings(pid, socks, installed, dependency, ssh)
            await reflect(proxy)
            headers = {"Authorization": "Bearer " + token.read_text()}
            code, _, body = await asyncio.to_thread(http_req, admin, "GET", "/v1/endpoints", headers)
            assert code == 200, body
            rows = {row["name"]: row for row in json.loads(body)["endpoints"]}
            assert rows["vpn"]["addresses"] == ["10.99.8.1"] and rows["vpn"]["network_revision"] == 3, rows
            assert all(rows[tag]["state"] == "disconnected" for tag in ("other", "third", "fourth")), rows
    print("IP replacement, selector identity, graph and task lifetime checks passed")


async def check_listener(port, stream):
    def expected(data):
        return bytes(b ^ 0xa5 for b in data)

    async def peer(marker):
        if stream:
            reader, writer = await asyncio.open_connection(HOST, port)
            try:
                for body in (marker * 9771, marker * 5209 + b"!"):
                    writer.write(body)
                    await writer.drain()
                    assert await reader.readexactly(len(body)) == expected(body)
                assert not await reader.read(1), "listener did not drain and close"
            finally:
                writer.close()
                await writer.wait_closed()
            return
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.setblocking(False)
            for body in (marker, marker * 1290):
                await loop.sock_sendto(udp, body, (HOST, port))
                response, remote = await loop.sock_recvfrom(udp, 4096)
                assert remote == (HOST, port) and response == expected(body), (remote, response[:20])

    async with asyncio.timeout(5):
        await asyncio.gather(peer(b"A"), peer(b"B"))


async def verify_listener(binary, root, reject, running, build_fixture):
    """Install an independent server as OpenVPN, then use its explicit path."""
    stage = root / "listener"
    stage.mkdir()
    host = stage / "nxd"
    os.link(root / binary.name, host)
    socks = stage / "nxd-socks5.so"
    socks.symlink_to(binary.with_name(socks.name))
    plugin = build_fixture(stage / "nxd-openvpn.so", source="protocol_listener.cppm")
    cfg = stage / "gateway.kdl"
    declarations = f'libraries {{ - "gateway" path="{plugin}"; }}'
    for network in ("tcp", "udp"):
        front = free_port(socket.SOCK_STREAM)
        port = free_port(socket.SOCK_STREAM if network == "tcp" else socket.SOCK_DGRAM)
        while port == front:
            front = free_port(socket.SOCK_STREAM)
        native = f'''openvpn-server "server" {{
    listen host="{HOST}" port={port}
    transport "{network}"
    tls {{ certificate-file "{root}/server.crt"; private-key-file "{root}/server.key"; verify-client-certificate "none"; }}
    echo #true
}}'''
        external = f'''gateway "server" {{
    listen host="{HOST}" port={port} network="{network}"
    transport "ip-listener"
    options {{ echo #true; }}
}}'''
        for library, endpoint in (("", native), (declarations, external)):
            text = document(front, library, endpoint, final="direct")
            if library:
                await reject(host, cfg, text.replace('gateway "server"', 'gateway.short "server"'),
                             "invalid endpoint plugin ABI", "check")
            await reject(host, cfg, text.replace("echo #true", "echo #false"), "invalid IP listener option echo", "check")
            cfg.write_text(text)
            async with running(host, cfg, front) as pid:
                require_mappings(pid, socks, plugin)
                await check_listener(port, network == "tcp")
    print("Independent IP listener passed TCP drain, UDP peer routing and short-table rejection")


async def verify_quic_application(binary, root, reject, running, build_fixture):
    stage = root / "quic-application"
    stage.mkdir()
    host = stage / "nxd"
    os.link(root / binary.name, host)
    socks = stage / "nxd-socks5.so"
    socks.symlink_to(binary.with_name(socks.name))
    image = build_fixture(stage / "nxd-tuic.so", source="protocol_quic_application.cppm")
    client, server = stage / "client.kdl", stage / "server.kdl"
    gateway = free_port(socket.SOCK_DGRAM)
    proxy = free_port(socket.SOCK_STREAM)
    common = '''workers 1
shutdown-grace-ms 300
log { privacy "verbose"; }
'''
    # Exercise both bindings against one independent application. Its wire
    # format and private settings differ from those of the packaged TUIC.
    def transport(kind):
        return 'transport "quic"; options { reflect #true; }' if kind == "echo" else 'reflect #true'

    for inbound in ("tuic", "echo"):
        outbound = "echo" if inbound == "tuic" else "tuic"
        declaration = f'libraries {{ - "echo" path="{image}"; }}\n'
        server.write_text(common + (declaration if inbound == "echo" else "") + f'''
inbounds {{ {inbound} "gateway" {{
    listen host="{HOST}" port={gateway}
    tls {{ certificate-file "{root}/server.crt"; private-key-file "{root}/server.key"; }}
    {transport(inbound)}
}} }}
outbounds {{ direct; }}
routing {{ final "direct"; }}
''')
        cfg = common + (declaration if outbound == "echo" else "") + f'''
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={proxy}; authentication "none"; }} }}
outbounds {{
    direct
    {outbound} "remote" {{
        server host="{HOST}" port={gateway}
        tls {{ server-name "localhost"; ca-file "{root}/server.crt"; verify #true; }}
        {transport(outbound)}
    }}
}}
routing {{ final "remote"; }}
'''
        if outbound == "echo":
            for field in ("app", "profile", "tunnel"):
                short = cfg.replace('echo "remote"', f'echo.short-{field} "remote"')
                await reject(host, client, short, "invalid QUIC application ABI", "check")
        await reject(host, client, cfg.replace("reflect #true", "reflect #false"),
                     "tuic outbound configuration rejected (reflect)", "check")
        client.write_text(cfg)
        async with running(host, server, gateway) as sid, running(host, client, proxy) as pid:
            require_mappings(sid, image)
            require_mappings(pid, socks, image)
            await reflect(proxy, (1, 63, 1017))
    print("Independent QUIC datagram application and short tables passed")


async def verify_mesh(binary, root, reject, running, build_fixture):
    stage = root / "mesh-application"
    stage.mkdir()
    host = stage / "nxd"
    os.link(root / binary.name, host)
    socks = stage / "nxd-socks5.so"
    socks.symlink_to(binary.with_name(socks.name))
    image = stage / "nxd-tailscale.so"
    gateway = free_port(socket.SOCK_DGRAM)
    proxy = free_port(socket.SOCK_STREAM)
    cfg = stage / "mesh.kdl"
    fields = f'''
    listen host="{HOST}" port={gateway}
    hostname "probe"
    ephemeral #true
    ca-file "{root}/server.crt"
'''
    libraries = f'libraries {{ - "custom" path="{image}"; }}'
    external = f'custom "vpn" {{ {fields} transport "mesh"; options {{ echo #true; }} }}'
    native = f'tailscale "vpn" {{ {fields} echo #true; }}'
    # Both mesh implementations must reject a truncated WireGuard port,
    # even though the same image is a working replacement for the IP role.
    wg = stage / "nxd-wireguard.so"
    build_fixture(wg, source="protocol_loader.cppm")
    helper = stage / "nxd-openvpn.so"
    helper.symlink_to(binary.with_name(helper.name))
    image.symlink_to(binary.with_name(image.name))
    genuine = native.replace("echo #true", 'control-url "https://127.0.0.1:9"')
    await reject(host, cfg, document(proxy, "", genuine),
                 "cannot prepare IP endpoint or required dependency", "check")
    image.unlink()
    build_fixture(image, source="protocol_mesh.cppm")
    await reject(host, cfg, document(proxy, "", native),
                 "cannot prepare IP endpoint or required dependency", "check")
    helper.unlink()
    wg.unlink()
    wg.symlink_to(binary.with_name(wg.name))
    await reject(host, cfg, document(proxy, libraries, external.replace('custom "vpn"', 'custom.short "vpn"')),
                 "invalid endpoint plugin ABI", "check")
    admin = free_port(socket.SOCK_STREAM)
    while admin == proxy:
        admin = free_port(socket.SOCK_STREAM)
    token = cfg.with_name("reload.token")
    token.write_text("mesh-reload-local-token-2026")
    token.chmod(0o600)
    headers = {"Authorization": "Bearer " + token.read_text()}
    control = f'control http-listen="{HOST}:{admin}" bearer-token-file="{token}"'

    async def region(expected=0):
        # The SOCKS listener and the endpoint start on different executors.
        # Wait for the fixture's first published lease before sending a packet.
        detail = f"probe derp={expected}" if expected else "probe"
        async with asyncio.timeout(5):
            while True:
                try:
                    code, _, body = await asyncio.to_thread(http_req, admin, "GET", "/v1/endpoints", headers)
                except ConnectionRefusedError:
                    await asyncio.sleep(0.025)
                    continue
                assert code == 200, body
                row, = json.loads(body)["endpoints"]
                if row["state"] == "running":
                    assert row["name"] == "vpn" and row["detail"] == detail, row
                    return
                await asyncio.sleep(0.025)

    for library, endpoint in (("", native), (libraries, external)):
        text = document(proxy, library, endpoint, control=control)
        await reject(host, cfg, text.replace("echo #true", "echo #false"), "invalid endpoint option echo", "check")
        cfg.write_text(text)
        subprocess.run([host, "check", "--config", cfg], check=True, timeout=5)
        async with running(host, cfg, proxy) as pid:
            await region()
            require_mappings(pid, socks, image, wg)
            await check_listener(gateway, False)

    credential = cfg.with_name("identity.bin")
    credential.write_bytes(b"fixture-blue")
    credential.chmod(0o600)
    # Old and candidate sockets coexist during a same-path credential change.
    endpoint = external.replace(f"port={gateway}", "port=0").replace(
        "echo #true;", f'echo #true; identity private-file="{credential}";')
    cfg.write_text(document(proxy, libraries, endpoint, control=control))

    async def reload(expected):
        code, _, body = await asyncio.to_thread(http_req, admin, "POST", "/v1/reload", headers)
        assert code == 202, (code, body)
        result = await wait_operation(admin, json.loads(body)["operation_id"], "reload", token.read_text())
        assert result["state"] == expected, result

    async with running(host, cfg, proxy):
        await region(17)
        credential.write_bytes(b"fixture-gold")
        await reload("succeeded")
        await region(31)
        credential.write_bytes(b"fixture-invalid")
        await reload("failed")
        await region(31)
        credential.unlink()
        await reload("failed")
        await region(31)
        credential.write_bytes(b"fixture-blue")
        credential.chmod(0o600)
        await reload("succeeded")
        await region(17)
    print("Independent mesh application, credential rotation and installed WireGuard socket callbacks passed")


async def verify_control_service(binary, root, reject, running, loaded, control, api_port, auth):
    port = free_port(socket.SOCK_STREAM)
    cfg = root / "control-service.kdl"
    target = root / "users-v2.json"
    panel = control.rstrip() + ' cors-allow-origin="https://panel.example"\n' + f'''
workers 1
log {{ privacy "verbose"; }}
libraries {{ - "panel" module="ssmapi"; }}
services {{
    listener-users cache-path="{target}"
    panel "users" {{ control-http "/server/v1" "/manage" users=#true; }}
}}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port={port}; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
'''
    lib = "nxd-ssmapi.so"
    for command in ("check", "run"):
        await reject(root / binary.name, cfg, panel, lib, command)
    subprocess.run([binary, "check", "--config", cfg], check=True, timeout=5)
    assert not target.exists()
    origin = {"Origin": "https://panel.example"}
    headers = {**auth, **origin, "Content-Type": "application/json"}
    users = "/server/v1/users"
    body = b'{"username":"one","uPSK":"AQEBAQEBAQEBAQEBAQEBAQ==","byteQuota":18446744073709551615}'
    async with running(binary, cfg, port) as pid:
        loaded(pid, lib)
        assert http_req(api_port, "OPTIONS", users, origin)[0] == 204
        assert http_req(api_port, "GET", users, origin)[0] == 401
        assert http_req(api_port, "POST", users, {**headers, "Origin": "https://denied.example"}, body)[0] == 403
        status, fields, _ = http_req(api_port, "POST", users, headers, body)
        assert status == 201 and fields["access-control-allow-origin"] == origin["Origin"]
        assert http_req(api_port, "POST", users, headers, body)[0] == 400
        assert http_req(api_port, "GET", "/manageX/users", auth)[0] == 404
        assert http_req(api_port, "GET", "/v1/ssmapi/users", auth)[0] == 404
        assert http_req(api_port, "GET", "/manage/users", auth)[0] == 200
    assert target.stat().st_mode & 0o777 == 0o600
    assert json.loads(target.read_text())["version"] == 2
    async with running(binary, cfg, port) as pid:
        loaded(pid, lib)
        status, _, text = http_req(api_port, "GET", users + "/one", auth)
        assert status == 200 and b"uPSK" not in text and b"AQEBAQ" not in text
        assert json.loads(text)["byteQuota"] == 2**64 - 1
        assert http_req(api_port, "DELETE", users + "/one", auth)[0] == 204
