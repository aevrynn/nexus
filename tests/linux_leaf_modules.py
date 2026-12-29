"""Check standalone protocol modules in both directions with real UDP traffic."""
import asyncio

from bench_ss2022_udp import configs
from framed_udp import check_udp, vless_pair
from linux_protocol_modules import mapped_modules
from quic_loopback import wait_udp


async def verify_leaf_modules(binary, root, reject, running):
    # The preceding module checks staged copies of nxd and (when present) nxp
    # without any adjacent modules. Reuse them to check missing-module errors.
    programs = [binary]
    client = binary.with_name("nxp")
    if client.is_file():
        programs.append(client)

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
            for program in programs:
                module = f"{program.name}-{kind}.so"
                await reject(root / program.name, outbound, outbound.read_text(), module)
                async with running(program, outbound, proxy) as pid:
                    await check_udp(proxy)
                    for owner, expected in ((sid, name), (pid, module)):
                        loaded = mapped_modules(owner)
                        assert loaded == {expected}, (expected, loaded)
