"""Exercise resume, operation completion and connection cleanup on a local Linux core."""

import asyncio
import json
import tempfile
import threading
import socket
from reverse_dns_ruleset_cache_e2e import build_dns_query, dns_udp_exchange
from contextlib import closing
from pathlib import Path

from control_sse_probe_e2e import handle_tcp_echo, recv_exact, socks5_connect, start_tcp_server, wait_operation
from core_control_e2e import (
    TOKEN, MockDnsServer, find_nexus_bin, free_port, http_req, start_nexus, stop_nexus, ws_connect, ws_frame, ws_recv,
)

AUTH = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}


def resources(pid):
    root = Path(f"/proc/{pid}")
    rss = next(line for line in (root / "status").read_text().splitlines() if line.startswith("VmRSS:"))
    return len(list((root / "fd").iterdir())), len(list((root / "task").iterdir())), int(rss.split()[1])


async def exercise(proc, port, socks, echo):
    def request(path, payload=None, expected=200):
        body = json.dumps(payload).encode() if payload is not None else None
        code, _, data = http_req(port, "POST" if body else "GET", "/v1/" + path, AUTH, body)
        assert code == expected, (path, code, data)
        return json.loads(data)

    async def until(check):
        async with asyncio.timeout(6):
            while not (value := check()):
                await asyncio.sleep(0.025)
            return value

    def metrics(ws, buffer, minimum):
        for _ in range(12):
            op, frame = ws_recv(ws, buffer)
            if op == 1:
                msg = json.loads(frame)
                if msg["type"] == "metrics" and int(msg["data"]["control_generation"]) >= minimum:
                    return msg["data"]
        raise AssertionError("no current metrics after resume")

    def live_ids():
        return {str(row["id"]) for row in request("connections")["connections"] if row["can_close"]}

    assert request("diagnostics")["quic_excessive_load"] == 0

    # Hold a local request until the worker actually tears it down. No timer
    # drives the switch, and a late response must not be cached as a failure.
    started, closed = asyncio.Event(), asyncio.Event()

    async def hold(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            started.set()
            await reader.read()
        finally:
            writer.close()
            closed.set()

    async with await asyncio.start_server(hold, "127.0.0.1", 0) as slow, asyncio.timeout(5):
        url = f"http://127.0.0.1:{slow.sockets[0].getsockname()[1]}/"
        pending = asyncio.create_task(asyncio.to_thread(request, "outbounds/local/probe",
                                                        {"url": url, "timeout_ms": 15000}, 409))
        await started.wait()
        assert request("network-change", {})["accepted"]
        assert (await pending)["error"]["code"] == "network-changed"
        await closed.wait()

    status = request("status")
    generation = int(status["control_generation"])
    def check_bytes(size):
        data = request("traffic/outbounds")
        assert data["instance"] == status["instance"]
        rows = data["outbounds"]
        assert len(rows) == 1 and rows[0]["tag"] == "local", rows
        assert int(rows[0]["upload_bytes"]) == int(rows[0]["download_bytes"]) == size, rows

    samples = []
    print("Tracking FD, threads and RSS KiB after each session", flush=True)
    for cycle in range(5):
        code, ws, buffer = ws_connect(port, "/v1/ws", AUTH)
        with closing(ws), closing(socks5_connect(socks, "127.0.0.1", echo)) as stream:
            assert code == 101
            ws.sendall(ws_frame(1, b'{"type":"subscribe","channels":["metrics"],"interval_ms":200}'))
            first = metrics(ws, buffer, generation)
            assert first["instance"] == status["instance"]
            stream.sendall(b"before")
            assert recv_exact(stream, 6) == b"before"
            ids = await until(live_ids)
            assert len(ids) == 1
            check_bytes(30 * cycle + 6)
            for _ in range(4):
                assert request("network-change", {})["accepted"]
                generation += 1
                stream.sendall(b"resume")
                assert recv_exact(stream, 6) == b"resume"
            latest = metrics(ws, buffer, generation)
            assert int(latest["groups_version"]) > int(first["groups_version"])
            ticket = request("groups/auto/probe", {}, 202)
            assert ticket["state"] == "pending"
            result = await wait_operation(port, ticket["operation_id"], "probe", TOKEN)
            assert result["state"] == "succeeded", result
            current = ids.pop()
            request("connections/close", {"ids": [current, "bad"]}, 400)
            assert current in live_ids()
            result = request("connections/close", {"ids": [current, current, "999999999"]})
            assert result == {"closed": 1, "expired": ["999999999"], "failed": []}, result
            await until(lambda: not live_ids())
            check_bytes(30 * (cycle + 1))
            if cycle % 2:
                ws.sendall(ws_frame(8, b"\x03\xe8"))
        for _ in range(8):
            code, transient, _ = ws_connect(port, "/v1/ws", AUTH)
            transient.close()
            assert code == 101
        if cycle == 0:
            reload = request("reload", {}, 202)
            def published():
                snap = request("status")
                return snap if snap["reload_state"] == "succeeded" else None

            confirmed = await until(published)
            assert int(confirmed["reload_id"]) == reload["operation_id"]
            generation = int(confirmed["control_generation"])
        samples.append(resources(proc.pid))
        print(cycle, samples[-1], flush=True)

    base = samples[0]
    await until(lambda: all(a <= b + budget for a, b, budget in zip(resources(proc.pid), base, (2, 0, 8192))))
    print("PASS interrupted probe, 5 sessions, 21 network notifications, 40 abrupt reconnects")


async def main():
    with tempfile.TemporaryDirectory(prefix="nexus-lifecycle-") as tmp:
        root = Path(tmp)
        token = root / "token"
        token.write_text(TOKEN)
        token.chmod(0o600)
        cfg = root / "config.kdl"
        port, socks = free_port(), free_port()
        while port == socks:
            socks = free_port()
        upstream = MockDnsServer({"switch.test": "198.51.100.77"})
        dns_port = free_port(socket.SOCK_DGRAM)
        while dns_port in (port, socks):
            dns_port = free_port(socket.SOCK_DGRAM)
        cfg.write_text(f'''schema-version 1
role "client"
workers 1
state {{ directory "{root}/state"; cache-directory "{root}/cache"; }}
control http-listen="127.0.0.1:{port}" bearer-token-file="{token}"
inbounds {{ socks5 "local" {{ listen "127.0.0.1:{socks}"; authentication "none"; }}; }}
outbounds {{
    direct "local"
    url-test "auto" {{ member "local"; probe-url "http://127.0.0.1:{port}/v1/health"; probe-interval-ms 60000; }}
}}
dns {{
    listen host="127.0.0.1" port={dns_port}
    servers {{ udp "upstream" host="127.0.0.1" port={upstream.port}; }}
    final "upstream"
}}
routing {{ final "local"; }}
''')
        proc = await start_nexus(find_nexus_bin(), cfg, port, AUTH)
        try:
            upstream.start()
            query = build_dns_query(0x4567, "switch.test", 1)
            assert dns_udp_exchange(dns_port, query).endswith(socket.inet_aton("198.51.100.77"))
            upstream.answers["switch.test"] = "198.51.100.78"
            assert dns_udp_exchange(dns_port, query).endswith(socket.inet_aton("198.51.100.77"))
            # Pause one upstream reply so the network change races an actual live query.
            held = threading.Event()
            upstream.hold_first["held.test"] = held
            pending = asyncio.create_task(asyncio.to_thread(dns_udp_exchange, dns_port, build_dns_query(0x4321, "held.test", 1)))
            assert await asyncio.to_thread(held.wait, 2)
            assert http_req(port, "POST", "/v1/network-change", AUTH, b"{}")[0] == 200
            assert (await pending).endswith(socket.inet_aton("198.51.100.77"))
            assert dns_udp_exchange(dns_port, query).endswith(socket.inet_aton("198.51.100.78"))
            print("PASS handover invalidated cached answers and resumed in-flight DNS")
            server, echo, stop = start_tcp_server(handle_tcp_echo)
            try:
                await exercise(proc, port, socks, echo)
            finally:
                stop.set()
                server.close()
        finally:
            upstream.stop()
            stop_nexus(proc)


if __name__ == "__main__":
    asyncio.run(main())
