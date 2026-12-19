import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parent


class PairedReportTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "elf.sha256").write_text("0" * 64 + "  perfmore.elf\n")
        for i in (1, 2):
            self.boot("B", i, i * 5000)
            self.boot("R", i, i * 12000)

    def boot(self, arm, index, maximum, extra=""):
        prefix = self.root / f"{arm}-{index}"
        prefix.with_suffix(".exit").write_text("0\n")
        prefix.with_suffix(".samples").write_text(
            "gap: begin\n"
            f"gap: read n=128 p50=1000 p95=2000 p99=3000 max={maximum} ns\n"
            "gap: done\n"
        )
        if arm == "L":
            prefix.with_suffix(".serial.log").write_text("gap-linux: child-status=0\n" + extra)
        else:
            prefix.with_suffix(".debug.log").write_text(
                "user-debug payload=runtimed: reaped child pid=42 status=0x0 "
                "(exit(0)) desktop_id=perfmore.desktop exec=/probe\n" + extra
            )

    def compare(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOLS / "compare-perf-gap-paired.py"),
             str(self.root), "--expect", "2", *args], capture_output=True, text=True,
        )

    def test_no_linux_needs_explicit_rustos_only_mode(self):
        missing = self.compare()
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("same-ID Linux", missing.stderr)
        explicit = self.compare("--rustos-only")
        self.assertEqual(explicit.returncode, 0, explicit.stderr)
        self.assertIn("RustOS-only pairs", explicit.stdout)

    def test_linux_must_match_boot_ids_and_worst_maximum(self):
        self.boot("L", 2, 4100)
        self.boot("L", 3, 30000)
        self.assertNotEqual(self.compare().returncode, 0)
        self.boot("L", 1, 4000)
        result = self.compare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("10.000 → 24.000", result.stdout)
        self.assertIn("3.000 / 4.100", result.stdout)

    def test_exited_zero_does_not_override_a_contradictory_receipt(self):
        self.boot("L", 1, 4000, "gap-linux: child-status=512\n")
        self.boot("L", 2, 4100)
        self.assertNotEqual(self.compare().returncode, 0)
        self.boot("L", 1, 4000)
        self.boot("R", 2, 24000, "runtimed: reaped child pid=45 status=0x400 "
                                "(exit(4)) desktop_id=perfmore.desktop exec=/probe\n")
        self.assertNotEqual(self.compare().returncode, 0)


class InputTailReportTest(unittest.TestCase):
    def test_maximum_is_not_the_median_of_maxima(self):
        spec = importlib.util.spec_from_file_location(
            "input_tail", TOOLS / "summarize-input-tail.py"
        )
        report = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(report)
        self.assertEqual(report.boot_summary(
            [(1, 5, 7, 100), (2, 6, 8, 200), (3, 7, 9, 900)]
        ), (2, 6, 8, 900))


if __name__ == "__main__":
    unittest.main()
