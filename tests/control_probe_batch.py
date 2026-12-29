"""Exercise nxc's batch scheduler without sending any real outbound probes."""

import asyncio
import os
from pathlib import Path
import socket
import sys


async def check_probe_batch(binary: Path, root: Path) -> None:
    if not sys.platform.startswith("linux"):
        return
    tools = Path(os.environ.get("NEXUS_TOOLS_BIN", binary.with_name("nxc")))
    path = root / "probe-batch.sock"
    loop = asyncio.get_running_loop()

    async def call(tags, replies, code):
        proc = await asyncio.create_subprocess_exec(
            tools, "control", path, "--server-uid", str(os.geteuid()), "probe-batch", *tags,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )

        async def respond():
            while True:
                peer, _ = await loop.sock_accept(listener)
                with peer:
                    peer.setblocking(False)
                    data = await loop.sock_recv(peer, 4096)
                    assert data.startswith(b"NEXUS/1 "), data
                    command, value = data[8:].decode().split("\0")
                    status, text = replies(command, value)
                    await loop.sock_sendall(peer, f"NEXUS/1 {status}\n{text}\n".encode())

        worker = asyncio.create_task(respond())
        try:
            out, err = await asyncio.wait_for(proc.communicate(), 8)
            assert proc.returncode == code, (proc.returncode, out, err)
            return out.decode().splitlines(), err.decode()
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            worker.cancel()
            try:
                await worker
            except asyncio.CancelledError:
                pass

    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.setblocking(False)
        listener.bind(str(path))
        listener.listen()
        pending = {}
        accepted = []
        busy = True

        def replies(command, arg):
            nonlocal busy
            if command == "probe-outbound":
                if arg == "missing":
                    return "ERROR", "unknown-outbound"
                if arg == "busy" and busy:
                    busy = False
                    return "ERROR", "probe-busy"
                accepted.append(arg)
                tag = f'"{arg}"' if " " in arg else arg
                ticket = str(len(accepted))
                pending[ticket] = f"id={ticket} outbound={tag} resolved=direct"
                assert len(pending) <= 4, pending
                return "OK", pending[ticket] + " state=pending"
            assert command == "probe-result" and arg in pending, (command, arg)
            if len(accepted) < 4 or (arg == "1" and len(accepted) < 5):
                return "OK", pending[arg] + " state=pending"
            state = "down" if arg == "3" else "up latency-ms=13"
            return "OK", f"{pending.pop(arg)} state={state} url=https://probe.test/"

        tags = ["slow", "two words", "bad", "four", "missing", "busy", "six"]
        lines, errors = await call(tags, replies, 1)
        assert "unknown-outbound" in errors and not pending and not busy, (lines, errors)
        assert sorted(accepted) == sorted(set(tags) - {"missing"}), accepted
        assert len(lines) == 6 and not lines[0].startswith("id=1 "), lines
        assert sum(" state=down " in line for line in lines) == 1, lines
        lines, errors = await call(["one"], replies, 0)
        assert len(lines) == 1 and "state=up" in lines[0] and not errors
        lines, errors = await call([], replies, 2)
        assert not lines and "probe-batch" in errors
        for failure in [("ERROR", "network-changed"), ("OK", "id=12 outbound=other resolved=direct state=up")]:
            def fail(command, arg):
                if command == "probe-outbound":
                    return "OK", "id=12 outbound=one resolved=direct state=pending"
                assert (command, arg) == ("probe-result", "12")
                return failure

            lines, errors = await call(["one"], fail, 1)
            assert not lines and ("network-changed" in errors or "unexpected control reply" in errors)
