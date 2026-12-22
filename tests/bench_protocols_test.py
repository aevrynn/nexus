"""Regression tests for loopback measurement and release report validation."""
import asyncio
import socket
import unittest

from bench_protocols import DIRECT, METHOD, QUICK, QUIC, pump, receive, summarize
from release_benchmarks import verify


class TransferTests(unittest.IsolatedAsyncioTestCase):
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
