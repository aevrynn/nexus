"""PGO sample isolation and merge checks. No installed LLVM toolchain required."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pgo_profiles


class TrainingTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.output = self.directory / "merged.profdata"

    def test_only_the_expected_process_can_satisfy_a_phase(self):
        for name in ("cli-123-0", "tuic-srv-123-0", "tuic-cli-1234-0"):
            (self.directory / f"{name}.profraw").write_bytes(b"other")
        sample = self.directory / "tuic-cli-123-0.profraw"
        for state in ("missing", "empty"):
            if state == "empty":
                sample.touch()
            with self.assertRaisesRegex(ValueError, "tuic-cli"):
                pgo_profiles.check_process(self.directory, "tuic-cli", 123)
        sample.write_bytes(b"target")
        pgo_profiles.check_process(self.directory, "tuic-cli", 123)

    @patch("pgo_profiles.subprocess.check_output", return_value=b"quic\n")
    @patch("pgo_profiles.subprocess.run")
    def test_paired_backend_coverage(self, run, show):
        for backend in ("epoll", "io_uring"):
            (self.directory / backend).mkdir()
        epoll = self.directory / "epoll" / "ss-32-uot-cli-12-123_0.profraw"
        other = self.directory / "io_uring" / "ss-32-udp-cli-23-123_0.profraw"
        epoll.write_bytes(b"first")
        other.write_bytes(b"second")
        with self.assertRaisesRegex(ValueError, "phases differ"):
            pgo_profiles.merge("llvm-profdata", self.directory, self.output, True)
        run.assert_not_called()
        other = other.rename(other.with_name("ss-32-uot-cli-23-123_0.profraw"))
        self.output.write_bytes(b"merged")
        report = pgo_profiles.merge("llvm-profdata", self.directory, self.output, True)
        self.assertIn("epoll + io_uring", report)
        self.assertEqual(run.call_args.args[0][-2:], [epoll, other])

    @patch("pgo_profiles.subprocess.run")
    def test_no_samples_and_broken_samples_fail(self, run):
        with self.assertRaises(ValueError):
            pgo_profiles.merge("llvm-profdata", self.directory, self.output)
        run.assert_not_called()
        (self.directory / "http-1-0.profraw").write_bytes(b"broken")
        run.side_effect = subprocess.CalledProcessError(1, "llvm-profdata")
        with self.assertRaises(subprocess.CalledProcessError):
            pgo_profiles.merge("llvm-profdata", self.directory, self.output)
        self.assertIn("--failure-mode=any", run.call_args.args[0])
        self.assertTrue(run.call_args.kwargs["check"])

    @patch("pgo_profiles.subprocess.check_output")
    @patch("pgo_profiles.subprocess.run")
    def test_report_counts_executed_symbols_once_per_group(self, run, show):
        (self.directory / "tuic-srv-1-0.profraw").write_bytes(b"sample")
        self.output.write_bytes(b"merged")
        show.return_value = b""
        with self.assertRaisesRegex(ValueError, "no executed functions"):
            pgo_profiles.merge("llvm-profdata", self.directory, self.output)
        show.return_value = b"internal_TUIC_quic_TUIC\ninternal_QUIC\n"
        report = pgo_profiles.merge("llvm-profdata", self.directory, self.output)
        self.assertIn("PGO (full)", report)
        self.assertIn("| TUIC | 1 |", report)
        self.assertIn("| QUIC | 2 |", report)
        self.assertNotIn("internal_", report)


if __name__ == "__main__":
    unittest.main()
