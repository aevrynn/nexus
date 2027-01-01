#!/usr/bin/env python3
"""Verify an isolated Linux nxc using one packaged protocol and loopback peers."""

import argparse
import asyncio
from contextlib import suppress
import hashlib
import json
from pathlib import Path
import shutil
import ssl
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
MODULE = "nxd-trojan.so"
PASSWORD = "standalone-tools-fixture"
FEED = b"trojan://subscription-fixture@127.0.0.1:443?sni=localhost#loopback-node\n"


def fixture_tls(root):
    cert, key = root / "localhost.crt", root / "localhost.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-days", "1", "-keyout", key, "-out", cert,
    ], check=True, capture_output=True, timeout=15, cwd=root)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.set_alpn_protocols(["http/1.1"])
    return cert, tls


def port(server):
    return server.sockets[0].getsockname()[1]


class Peers:
    """The Trojan peer accepts only the two exact local destinations under test."""

    def __init__(self):
        self.requests = []
        self.errors = []

    async def origin(self, reader, writer):
        try:
            async with asyncio.timeout(10):
                request = await reader.readuntil(b"\r\n\r\n")
                method, path, version = request.split(b"\r\n", 1)[0].split()
                assert (method, version) == (b"GET", b"HTTP/1.1")
                self.requests.append(path)
                body = {b"/fetch": b"loopback-ok", b"/feed": FEED}[path]
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                             str(len(body)).encode() + b"\r\n\r\n" + body)
                await writer.drain()
        except Exception as error:
            self.errors.append(error)
        finally:
            writer.close()

    async def trojan(self, reader, writer):
        upstream = None
        try:
            async with asyncio.timeout(10):
                auth = hashlib.sha224(PASSWORD.encode()).hexdigest().encode()
                prefix = auth + b"\r\n\x01\x01\x7f\x00\x00\x01"
                header = await reader.readexactly(len(prefix) + 4)
                assert header.startswith(prefix) and header.endswith(b"\r\n"), "invalid Trojan request"
                target, = struct.unpack("!H", header[-4:-2])
                if target not in (self.http, self.https):
                    raise AssertionError(f"unexpected loopback destination {target}")
                self.requests.append(target)
                response, upstream = await asyncio.open_connection(HOST, target)

                async def copy(source, destination):
                    while data := await source.read(65536):
                        destination.write(data)
                        await destination.drain()

                async with asyncio.TaskGroup() as tasks:
                    upload = tasks.create_task(copy(reader, upstream))
                    await copy(response, writer)
                    upload.cancel()
        except Exception as error:
            self.errors.append(error)
        finally:
            if upstream:
                upstream.close()
            writer.close()


async def check(root, binary, module, layout, peers, cert):
    # Stage only nxc, then install only the selected protocol. Never start nxd
    # or consult the user's configuration, control socket or executable path.
    prefix = root / layout / "usr"
    exe = prefix / "bin/nxc"
    exe.parent.mkdir(parents=True)
    shutil.copy2(binary, exe)
    work = prefix / "work"
    work.mkdir()
    if layout == "archive":
        dest = exe.with_name(MODULE)
    else:
        dest = prefix / layout / "nexus-tools" / MODULE
        dest.parent.mkdir(parents=True)
        # A co-installed service must not supply a missing tools module.
        service = prefix / layout / "nexus" / MODULE
        service.parent.mkdir()
        shutil.copy2(module, service)

    async def call(*args, missing=False, hits=()):
        peers.requests.clear()
        proc = await asyncio.create_subprocess_exec(
            exe, *args, cwd=work, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env={"PATH": "", "HOME": str(work), "TMPDIR": str(work), "NEXUS_IO_BACKEND": "epoll"})
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=15)
        finally:
            if proc.returncode is None:
                with suppress(ProcessLookupError):
                    proc.kill()
                await proc.wait()
        if peers.errors:
            raise peers.errors[0]
        assert peers.requests == list(hits), (layout, args, peers.requests, hits, stdout, stderr)
        assert proc.returncode == int(missing), (layout, args, proc.returncode, stdout, stderr)
        if missing:
            assert MODULE.encode() in stdout + stderr, (layout, args, stdout, stderr)
        return stdout

    password = work / "password"
    password.write_text(PASSWORD + "\n")
    password.chmod(0o600)
    config = work / "client.kdl"
    config.write_text(f"""
workers 1
certificate {{ ca-file "{cert}"; }}
dns {{ servers {{ local "sys"; }}; final "sys"; }}
inbounds {{ socks5 "local" {{ listen host="{HOST}" port=1080; authentication "none"; }} }}
outbounds {{
  direct "direct"
  outbound "edge" type="trojan" {{
    server host="{HOST}" port={peers.proxy}
    authentication {{ password-file "{password}"; }}
    tls {{ server-name "localhost"; ca-file "{cert}"; verify #true; }}
  }}
  selector "group" {{ member "edge"; }}
}}
routing {{ final "group"; }}
""")
    manifest = work / "manifest.kdl"
    manifest.write_text(config.read_text() + f"""
http-clients {{ hc {{ outbound "edge"; domain-resolver "sys"; ca-file "{cert}"; protocol "http/1.1"; timeout-ms 5000; }} }}
proxy-providers {{ http "p" {{ url "https://{HOST}:{peers.https}/feed"; http-client "hc"; format "uri"; cache-dir "{work}/cache"; }} }}
""")
    target = f"http://{HOST}:{peers.http}/fetch"
    fetch = ("tools", "fetch", target, "--timeout-ms", "5000", "--json", "-c", config, "-o")
    provider = ("provider", "inspect", "-c", manifest)
    await call(*fetch, "edge", missing=True)
    await call(*fetch, "group", missing=True)
    await call(*provider, missing=True)
    direct = json.loads(await call(*fetch, "direct", hits=(b"/fetch",)))
    assert direct["status"] == 200 and direct["body_preview"] == "loopback-ok", direct

    workspace, host = work / "workspace.json", work / "host.json"
    workspace.write_text(json.dumps({
        "schema_version": 2,
        "outbounds": [{"id": "edge", "tag": "edge", "name": "Local", "kind": "protocol",
                       "node": {"protocol": "trojan", "server": HOST, "port": peers.proxy,
                                "password": PASSWORD, "tls": {"enabled": True, "sni": "localhost"}}}],
        "routing_schemes": [{"id": "local", "name": "Local", "default_target": "edge", "rules": []}],
        "active_routing_scheme_id": "local",
    }))
    host.write_text(json.dumps({"schema_version": 2, "platform": "desktop-linux",
                                "inbounds": [{"tag": "local", "type": "mixed", "listen": f"{HOST}:7890"}]}))
    result = json.loads(await call("workspace", "compose", "--workspace", workspace, "--host", host,
                                   "--secrets-dir", work / "secrets", "--json-result"))
    assert result["ok"] and "trojan" in result["kdl"] and PASSWORD not in result["kdl"], result

    if layout != "archive":
        service.unlink()
    shutil.copy2(module, dest)
    for tag in ("edge", "group"):
        result = json.loads(await call(*fetch, tag, hits=(peers.http, b"/fetch")))
        assert result["status"] == 200 and result["body_preview"] == "loopback-ok", result
    summary = await call(*provider, hits=(peers.https, b"/feed"))
    assert b"provider=p type=http proxies=1" in summary, summary
    print(f"Verified standalone nxc ({layout}): isolated workspace, direct, Trojan, selector and HTTPS provider")


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nxc", type=Path)
    parser.add_argument("--layout", choices=("archive", "package", "both"),
                        help="Stage an archive, installed package or both (default: match source layout)")
    args = parser.parse_args()
    binary = args.nxc.resolve(strict=True)
    candidates = []
    if binary.parent.name == "bin":
        for lib in ("lib", "lib64"):
            candidates.append((lib, binary.parent.parent / lib / "nexus-tools" / MODULE))
    candidates.append(("archive", binary.with_name(MODULE)))
    for shape, module in candidates:
        if module.is_file():
            break
    else:
        parser.error(f"{MODULE} missing from the nxc distribution")
    layouts = {None: (shape,), "archive": ("archive",), "package": ("lib",),
               "both": ("archive", "lib", "lib64")}[args.layout]

    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="standalone-tools-", dir=target) as tmp:
        root = Path(tmp)
        cert, tls = fixture_tls(root)
        peers = Peers()
        async with (await asyncio.start_server(peers.origin, HOST, 0) as plain,
                    await asyncio.start_server(peers.origin, HOST, 0, ssl=tls) as secure,
                    await asyncio.start_server(peers.trojan, HOST, 0, ssl=tls) as proxy):
            peers.http, peers.https, peers.proxy = map(port, (plain, secure, proxy))
            for layout in layouts:
                await check(root, binary, module, layout, peers, cert)


if __name__ == "__main__":
    asyncio.run(main())
