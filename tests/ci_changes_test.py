"""Local and CI regression tests for workflow dependency selection."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from ci_changes import JOBS, changed, select


class JobSelection(unittest.TestCase):
    def test_client_changes(self):
        self.assertEqual(select(["docs/guide.md", "README.md"]), set())
        self.assertEqual(select(["android/App.kt", "apple/Menu.swift"]), {"android", "apple"})
        self.assertEqual(select(["desktop/main.cpp", "web/src/store.ts"]), {"windows", "linux", "web"})

    def test_dashboard_in_core(self):
        self.assertTrue({"core", "web", "linux"} <= select(["src/app/control_api/embedded_assets/index.html"]))

    def test_full_build_on_shared_or_unknown_inputs(self):
        for name in ("src/app/main.cpp", "mcpp.lock", "scripts/build.sh", ".github/workflows/ci.yml", "new/file"):
            self.assertEqual(select(["docs/guide.md", name]), JOBS)
        for base in ("", "0" * 40, "main", "--help"):
            self.assertEqual(changed(base), JOBS)


if __name__ == "__main__":
    unittest.main()
