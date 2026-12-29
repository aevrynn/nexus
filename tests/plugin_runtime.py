"""Host-managed plugin DNS, cancellation, network generations and shutdown."""
import asyncio
import os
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
    for protocol, modes in (("tcp", ["stream"]), ("udp", ["batch", "gro"])):
        lib = root / f"{protocol}-runtime.so"
        source = Path(__file__).resolve().parent / "fixtures" / f"protocol_{protocol}.c"
        cc = await asyncio.create_subprocess_exec(os.environ.get("CC", "cc"), "-std=c11", "-Wall",
            "-Wextra", "-Werror", "-fPIC", "-shared", "-I", source.parents[2] / "include",
            source, "-o", lib)
        assert await cc.wait() == 0
        base = text.replace(str(library), str(lib)).replace('user-limits { user "tester" connections=8; }', '')
        for mode in modes:
            cfg.write_text(base.replace('options "server"', f'options "{mode}"'))
            async with running(binary, cfg, listener):
                await wait_flags(3)
                await notify_network_change()
                await wait_flags(7)
