"""Host-managed plugin DNS, cancellation, network generations and shutdown."""
import asyncio
from contextlib import ExitStack, nullcontext
import os
import sys
from pathlib import Path
import socket

from core_control_e2e import http_req
from quic_loopback import free_port


async def verify_runtime(binary, root: Path, build, config, running, reject):
    library = root / "runtime.so"
    build(library, "-DFIXTURE_RUNTIME")
    listener = free_port(socket.SOCK_STREAM)
    control = free_port(socket.SOCK_STREAM)
    while control == listener:
        control = free_port(socket.SOCK_STREAM)
    token = root / "runtime-token"
    token.write_text("runtime-loopback-test-token-00001")
    token.chmod(0o600)
    cfg = root / "runtime.kdl"
    text = config(listener, library).replace("workers 2", "workers 1")
    text += f'control http-listen="127.0.0.1:{control}" bearer-token-file="{token}"\n'
    invalid = root / "invalid-runtime.so"
    build(invalid, "-DFIXTURE_RUNTIME", "-DBAD_RUNTIME")
    await reject(binary, cfg, text.replace(str(library), str(invalid)), "invalid plugin lifecycle ABI", "check")
    cfg.write_text(text)
    # start() aborts in the check subprocess if configuration validation
    # accidentally activates the runtime before a real listener is present.
    check = await asyncio.create_subprocess_exec(binary, "check", "--config", cfg,
        env={**os.environ, "NX_FIXTURE_CHECK": "1"})
    assert await asyncio.wait_for(check.wait(), 5) == 0

    async def wait_flags(mask):
        async with asyncio.timeout(8):
            while True:
                reader, writer = await asyncio.open_connection("127.0.0.1", listener)
                try:
                    flags = (await reader.readexactly(1))[0]
                    if flags & mask == mask:
                        return
                finally:
                    writer.close()
                    await writer.wait_closed()
                await asyncio.sleep(0.01)

    async def notify_network_change():
        auth = {"Authorization": "Bearer " + token.read_text(), "Content-Type": "application/json"}
        code, _, response = await asyncio.to_thread(http_req, control, "POST", "/v1/network-change", auth, b"{}")
        assert code == 200, response

    async with running(binary, cfg, listener):
        await wait_flags(7)  # localhost, explicitly cancelled DNS, posted work
        await notify_network_change()
        await wait_flags(31)  # stale task completed and current generation accepted
        # A long task is pending at shutdown. The fixture verifies stop ->
        # final cancellation -> drained -> release, including rejected resubmission.

    # UDP loopback exercises batch I/O, segmentation, lease ownership,
    # explicit cancellation, a real timeout and outstanding reads at reset/stop.
    tcp_modes = ["stream", "route", "block"]
    if sys.platform == "linux":
        tcp_modes.extend(("protect", "deny", "timeout"))
    for protocol, modes in (("tcp", tcp_modes), ("udp", ["batch", "gro"])):
        lib = root / f"{protocol}-runtime.so"
        source = Path(__file__).resolve().parent / "fixtures" / f"protocol_{protocol}.c"
        cc = await asyncio.create_subprocess_exec(os.environ.get("CC", "cc"), "-std=c11", "-Wall",
            "-Wextra", "-Werror", "-fPIC", "-shared", "-I", source.parents[2] / "include",
            source, "-o", lib)
        assert await cc.wait() == 0
        base = text.replace(str(library), str(lib)).replace('user-limits { user "tester" connections=8; }', '')
        if protocol == "tcp":
            await verify_routed_stream(binary, root, base, cfg, listener, running, wait_flags, notify_network_change)
        for mode in modes:
            source = base.replace('options "server"', f'options "{mode}"')
            if mode == "block":
                source = source.replace('final "direct";', 'rules { - action="reject"; - final "direct"; };')
            protected = mode in ("protect", "deny", "timeout")
            if protected:
                path = root / f"{mode}.sock"
                source = source.replace('direct "direct";', f'direct "direct" {{ protect-path "{path}"; }};')
            cfg.write_text(source)
            with (socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) if protected else nullcontext()) as bridge:
                if protected:
                    bridge.bind(str(path))
                    bridge.listen(4)
                    bridge.setblocking(False)
                async with running(binary, cfg, listener):
                    if protected:
                        await verify_protection(bridge, mode, listener, wait_flags)
                    await wait_flags(11 if protected else 3)
                    await notify_network_change()
                    await wait_flags(15 if protected else 7)


async def verify_protection(bridge, mode, listener, wait_flags):
    types = set()
    loop = asyncio.get_running_loop()
    async with asyncio.timeout(4):
        with ExitStack() as peers:
            for _ in range(2):
                peer, _ = await loop.sock_accept(bridge)
                peers.enter_context(peer)
                peer.settimeout(2)
                data, fds, flags, _ = await asyncio.to_thread(socket.recv_fds, peer, 1, 1)
                try:
                    assert data == b"\x01" and not flags & socket.MSG_CTRUNC and len(fds) == 1
                    with socket.socket(fileno=os.dup(fds[0])) as target:
                        types.add(target.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE))
                finally:
                    for fd in fds:
                        os.close(fd)
                if mode == "protect":
                    peer.sendall(b"\x00")
            if mode == "timeout":
                # Both protection calls are outstanding on the same worker.
                # A third connection must be serviced before either completes.
                reader, writer = await asyncio.open_connection("127.0.0.1", listener)
                try:
                    assert await reader.readexactly(1) == b"\x00"
                finally:
                    writer.close()
                    await writer.wait_closed()
                await wait_flags(11)
        assert types == {socket.SOCK_STREAM, socket.SOCK_DGRAM}


async def verify_routed_stream(binary, root, base, cfg, listener, running, wait_flags, change):
    port = free_port(socket.SOCK_STREAM)
    peer = root / "route-peer.kdl"
    peer.write_text(f'''workers 1
shutdown-grace-ms 200
inbounds {{ socks5 "local" {{ listen "127.0.0.1:{port}"; authentication "none"; }}; }}
outbounds {{ direct "direct"; }}
routing {{ final "direct"; }}
''')
    text = base.replace('options "server"', 'options "route"').replace(
        'direct "direct";', f'direct "direct"; socks5 "hop" {{ server "127.0.0.1:{port}"; }};').replace(
        'final "direct";', 'rules unknown="skip" { - action="sniff"; - final "hop"; };')
    cfg.write_text(text)
    async with running(binary, peer, port):
        async with running(binary, cfg, listener):
            await wait_flags(3)
            await change()
            await wait_flags(7)
