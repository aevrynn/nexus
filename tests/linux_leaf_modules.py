"""Check standalone protocol modules in both directions with real UDP traffic."""
import asyncio

from bench_ss2022_udp import configs
from framed_udp import check_udp, vless_pair
from linux_protocol_modules import mapped_modules
from quic_loopback import wait_udp


async def verify_leaf_modules(binary, root, reject, running):
    for kind in ("shadowsocks", "vless"):
        folder = root / kind
        folder.mkdir()
        server, port, outbound, proxy = (configs(folder, "aes-128-gcm") if kind == "shadowsocks"
                                         else vless_pair(folder, "xudp"))
        for cfg in (server, outbound):
            cfg.write_text('log { privacy "verbose"; }\n' + cfg.read_text())
        name = f"{binary.name}-{kind}.so"
        await reject(root / binary.name, server, server.read_text(), name)
        async with running(binary, server, port) as sid:
            if kind == "shadowsocks":
                async with asyncio.timeout(8):
                    await wait_udp(sid, set(), port)
            await reject(root / binary.name, outbound, outbound.read_text(), name)
            async with running(binary, outbound, proxy) as pid:
                await check_udp(proxy)
                for owner in (sid, pid):
                    loaded = mapped_modules(owner)
                    assert loaded == {name}, (name, loaded)
