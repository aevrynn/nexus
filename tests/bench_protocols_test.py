"""Regression tests for loopback measurement and release report validation."""
import asyncio
import io
from pathlib import Path
import socket
import unittest
from unittest.mock import patch

from bench_protocols import DIRECT, METHOD, QUICK, QUIC, pump, receive, summarize
from bench_native import (core_throttle_ms, cpu_ticks, parse, scheduler_snapshot, scheduling_report,
                          sibling_activity, thread_siblings, verify_affinity)
from bench_ss2022_udp import exchange, udp_socket
from release_benchmarks import verify
from quic_loopback import wait_udp


class TransferTests(unittest.IsolatedAsyncioTestCase):
    async def test_udp_readiness_during_exec(self):
        with patch("quic_loopback.list_process_udp_ports", side_effect=[PermissionError(), {8100}]):
            self.assertEqual(await wait_udp(123, set(), 8100), {8100})
        with patch("quic_loopback.list_process_udp_ports", side_effect=PermissionError()) as read:
            with self.assertRaises(PermissionError):
                await wait_udp(123, set(), 8100)
            self.assertEqual(read.call_count, 2)

    async def test_udp_stalled_exchange_reports_progress(self):
        with udp_socket() as client, udp_socket() as relay, udp_socket() as echo:
            async with asyncio.timeout(2):
                task = asyncio.create_task(exchange(client, echo, relay.getsockname(), 17, 1, 1, 128))
                await asyncio.get_running_loop().sock_recvfrom(relay, 256)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError) as caught:
                    await task
            note = caught.exception.__notes__[0]
            self.assertIn(f"epoch=17, size=128, relay={relay.getsockname()[1]}", note)
            self.assertIn("submitted=1, echoed=0, received=0/1", note)

    async def test_short_reads_and_eof(self):
        left, right = socket.socketpair()
        with left, right:
            left.setblocking(False)
            right.setblocking(False)
            await asyncio.get_running_loop().sock_sendall(left, b"partial")
            left.shutdown(socket.SHUT_WR)
            with self.assertRaises(EOFError):
                await receive(right, bytearray(8))

    async def test_reject_corruption(self):
        left, right = socket.socketpair()
        with left, right:
            left.setblocking(False)
            right.setblocking(False)
            await asyncio.get_running_loop().sock_sendall(left, b"!")
            with self.assertRaisesRegex(RuntimeError, "payload mismatch"):
                await pump(left, right, b"data", bytearray(4))


class ReportTests(unittest.TestCase):
    def test_sibling_accounting(self):
        with patch("pathlib.Path.read_text", return_value="0,2-4,7\n"):
            self.assertEqual(thread_siblings(3), [0, 2, 4, 7])
        with patch("pathlib.Path.read_text", side_effect=FileNotFoundError):
            self.assertIsNone(thread_siblings(3))
        with patch("pathlib.Path.open", return_value=io.StringIO(
            "cpu1 1 2 3 100 200 4 5 6 7 8\ncpu2 1 1 1 1 1 1 1 1 1 1\n"
        )):
            self.assertEqual(cpu_ticks({1}), {1: (15, 321)})
        topology = {"client": [3, 5, 7], "server": [], "missing": None}
        start = {3: (20, 100), 5: (10, 200), 7: (2, 100)}
        end = {3: (52, 300), 7: (2, 100)}
        self.assertEqual(sibling_activity(topology, start, end),
                         {"client": {3: 0.16, 5: None, 7: None}, "server": {}, "missing": None})

    def test_scheduling_counters(self):
        with patch.object(Path, "iterdir", return_value=[Path("21"), Path("22")]), \
                patch.object(Path, "read_text", side_effect=["10 20 2", "5 4 1", "13"]):
            before = scheduler_snapshot(21), core_throttle_ms(2)
        after = {"22": (8, 7, 3), "21": (21, 20, 3)}, 17
        report = scheduling_report({"client": before}, {"client": after})
        self.assertEqual(report["client"], dict(core_throttle_ms=4, scheduler=dict(
            runtime_ns=14, runqueue_wait_ns=3, timeslices=3)))

    def test_missing_and_reset_counters(self):
        with patch.object(Path, "iterdir", return_value=[Path("42")]):
            for error in (FileNotFoundError(), PermissionError(), ValueError()):
                with patch.object(Path, "read_text", side_effect=error):
                    self.assertIsNone(scheduler_snapshot(42))
                    self.assertIsNone(core_throttle_ms(2))
        start = {"server": ({"42": (8, 1, 2)}, 20)}
        for threads in (None, {"43": (10, 2, 3)}, {"42": (7, 2, 3)}):
            report = scheduling_report(start, {"server": (threads, 21)})
            self.assertEqual(report["server"], dict(scheduler=None, core_throttle_ms=1))
        for throttle in (None, 19):
            report = scheduling_report(start, {"server": ({"42": (9, 1, 3)}, throttle)})
            self.assertIsNone(report["server"]["core_throttle_ms"])
            self.assertEqual(report["server"]["scheduler"]["runqueue_wait_ns"], 0)

    def test_affinity_checks_all_threads(self):
        with patch("os.listdir", return_value=["1", "2", "3"]), patch(
            "os.sched_getaffinity", side_effect=[{2}, ProcessLookupError, {2, 3}], create=True
        ):
            with self.assertRaisesRegex(RuntimeError, "client thread 3"):
                verify_affinity({"client": 1}, {"client": 2})

    def test_native_accounts_for_both_processes_once(self):
        text = """upload 1 1073741824 1000000000 0 0 0 900000000 600000000
download 1 1073741824 1000000000 0 0 0 800000000 800000000
upload 8 1073741824 500000000 0 0 0 400000000 400000000
download 8 1073741824 500000000 0 0 0 400000000 400000000
connections 32 2048 1000000000 200000 300000 550000 900000000 100000000"""
        roles = ("client", "server")
        rows = parse(text, 1024, 2048, roles)
        self.assertEqual(parse(text.splitlines()[3], 1024, 0, roles, "download8"), rows[3:4])
        self.assertEqual(parse("\n".join(text.splitlines()[2:4]), 1024, 0, roles, "duplex8"), rows[2:4])
        with self.assertRaises(ValueError):
            parse(text, 1024, 2048, roles, "download8")
        self.assertEqual(parse(text.rsplit("\n", 1)[0], 1024, 0, roles), rows[:4])
        with self.assertRaises(ValueError):
            parse(text, 1024, 0, roles)
        self.assertEqual(rows[0]["cpu_cores"], 1.5)
        self.assertEqual(rows[0]["cpu_ms_per_gib"], 1500)
        self.assertEqual(rows[2]["gbps"], 17.18)
        self.assertEqual(rows[4]["cps"], 2048)
        self.assertEqual(rows[4]["p95_ready_ms"], 0.3)
        self.assertEqual(rows[4]["p99_ready_ms"], 0.55)
        with self.assertRaises(ValueError):
            parse(text.replace("550000 ", "220000 "), 1024, 2048, roles)
        for bad in (text.rsplit("\n", 1)[0], text.replace("upload 8", "upload 1"),
                    text.replace("1073741824", "134217728"), text.replace("300000 ", "-1 ")):
            with self.assertRaises(ValueError):
                parse(bad, 1024, 2048, roles)

    def test_costs_are_separate(self):
        samples = [(i, 1_000_000, 3_000_000) for i in range(1, 21)]
        stats = summarize("loopback", 1024 * 1024, samples)
        self.assertEqual(stats["upload_mbps"], 8388.61)
        self.assertEqual(stats["download_mbps"], 2796.2)
        self.assertEqual(stats["throughput_mbps"], 4194.3)
        self.assertEqual(stats["p50_connect_ms"], 10.5)
        self.assertEqual(stats["p95_connect_ms"], 19)

    def test_release_rejects_double_counting(self):
        def row(name):
            return summarize(name, QUICK[0] * 1024 * 1024, [(0.5, 1000000, 2000000)] * QUICK[1])

        usage = dict(fds_start=10, fds_end=10, fd_delta=0, rss_start_mib=10, rss_end_mib=11)
        binary = dict(os="linux", arch="x86_64", version="test", backend="epoll", sha256="digest")
        rows = [row(name) for name in DIRECT + QUIC]
        for item in rows[len(DIRECT):]:
            item.update(client=usage, server=usage)
        report = dict(**usage, method=METHOD, binary=binary, control=row("loopback"),
                      benchmarks=rows, commit="commit")
        verify(report, "epoll", "commit", "digest")
        rows[0]["throughput_mbps"] *= 2
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            verify(report, "epoll", "commit", "digest")
        rows[0] = row(DIRECT[0])
        rows[0]["samples"][0]["upload_ns"] = 0
        with self.assertRaisesRegex(ValueError, "duration"):
            verify(report, "epoll", "commit", "digest")


if __name__ == "__main__":
    unittest.main()
