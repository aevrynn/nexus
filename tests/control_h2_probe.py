"""Exercise concurrent outbound probes and HTTP/2 framing on loopback."""
import asyncio
import json
import ssl


async def check_parallel_probes(request, control_port, token):
    waiting, release = asyncio.Event(), asyncio.Event()

    async def respond(reader, writer):
        try:
            header = await reader.readuntil(b"\r\n\r\n")
            if b" /slow " in header.split(b"\r\n", 1)[0]:
                waiting.set()
                await release.wait()
            writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async def probe(path):
            body = json.dumps({"url": f"http://127.0.0.1:{port}/{path}", "timeout_ms": 6000})
            status, _, raw = await asyncio.to_thread(
                request, control_port, "POST", "/v1/outbounds/direct/probe", token, body)
            assert status == 200 and json.loads(raw)["state"] == "up", (status, raw)

        slow = asyncio.create_task(probe("slow"))
        try:
            await asyncio.wait_for(waiting.wait(), 3)
            await asyncio.wait_for(probe("fast"), 3)
            assert not slow.done(), "second probe must finish before the stalled response"
        finally:
            release.set()
            await slow


async def check_h2_probe(cert, key, request, control_port, token):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["h2"])
    settings = bytes.fromhex("000000 04 00 00000000")
    ping = bytes.fromhex("000008 06 00 00000000")
    ack = bytes.fromhex("000008 06 01 00000000")

    async def exchange(reader, writer):
        try:
            async with asyncio.timeout(5):
                assert writer.get_extra_info("ssl_object").selected_alpn_protocol() == "h2"
                initial = await reader.readexactly(50)
                assert initial[24:42] == settings + ping
                # Finish the maximum-size extension frame and start PING in
                # the same record. Wait for SETTINGS ACK before the rest.
                writer.write(bytes.fromhex("004000 0a 00 00000000") + bytes(16384) + settings + ping[:5])
                await writer.drain()
                assert await reader.readexactly(9) == bytes.fromhex("000000 04 01 00000000")
                writer.write(ping[5:] + b"abcdefgh" + ack + initial[-8:-3])
                await writer.drain()
                assert await reader.readexactly(17) == ack + b"abcdefgh"
                writer.write(initial[-3:])
                await writer.drain()
                done.set_result(True)
        except Exception as error:
            done.set_exception(error)
        finally:
            writer.close()

    done = asyncio.get_running_loop().create_future()
    async with await asyncio.start_server(exchange, "127.0.0.1", 0, ssl=context) as server:
        port = server.sockets[0].getsockname()[1]
        body = json.dumps({"url": f"https://127.0.0.1:{port}/", "mode": "h2-ping", "timeout_ms": 4000})
        status, _, raw = await asyncio.to_thread(
            request, control_port, "POST", "/v1/outbounds/direct/probe", token, body)
        if done.done():
            await done
        assert status == 200 and json.loads(raw)["state"] == "up", (status, raw)
        await asyncio.wait_for(done, 1)


async def check_reused_probes(cert, key, request, control_port, token):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.set_alpn_protocols(["http/1.1"])

    async def run(scheme, close=False, second=204):
        visits = []
        done = asyncio.get_running_loop().create_future()

        async def exchange(reader, writer):
            try:
                async with asyncio.timeout(5):
                    header = await reader.readuntil(b"\r\n\r\n")
                    assert header.startswith(b"HEAD /probe HTTP/1.1\r\n")
                    assert b"\r\nConnection: keep-alive\r\n" in header
                    visits.append(header)
                    writer.write(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n")
                    writer.write(b"Connection: close\r\n\r\n" if close else b"Connection: keep-alive\r\n\r\n")
                    await writer.drain()
                    if not close:
                        visits.append(await reader.readuntil(b"\r\n\r\n"))
                        assert visits[0] == visits[1]
                        writer.write(f"HTTP/1.1 {second} Reply\r\nConnection: close\r\n\r\n".encode())
                        await writer.drain()
                    done.set_result(None)
            except Exception as exc:
                if not done.done():
                    done.set_exception(exc)
            finally:
                writer.close()

        async with await asyncio.start_server(exchange, "127.0.0.1", 0, ssl=tls if scheme == "https" else None) as server:
            port = server.sockets[0].getsockname()[1]
            body = json.dumps({"url": f"{scheme}://127.0.0.1:{port}/probe", "mode": "http-reuse", "timeout_ms": 4000})
            status, _, raw = await asyncio.to_thread(
                request, control_port, "POST", "/v1/outbounds/direct/probe", token, body)
            assert status == 200, (status, raw)
            await asyncio.wait_for(done, 1)
            reply = json.loads(raw)
            assert reply["state"] == ("up" if second == 204 else "down") and reply["status_code"] == second, reply
            assert len(visits) == (1 if close else 2)

    await run("http")
    await run("https")
    await run("http", close=True)
    await run("https", second=503)
