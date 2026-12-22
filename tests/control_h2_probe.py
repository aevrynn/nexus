"""Exercise HTTP/2 probe framing against a loopback TLS peer."""
import asyncio
import json
import ssl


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
