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
        spec = importlib.util.spec_from_file_location('gap', TOOLS / 'summarize-perf-gap.py')
        self.gap = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.gap)
        (self.root / 'requested-cpus.txt').write_text('8\n')
        (self.root / "elf.sha256").write_text("0" * 64 + "  perfmore.elf\n")
        for i in (1, 2):
            self.boot("B", i, i * 5000)
            self.boot("R", i, i * 12000)

    def boot(self, arm, index, maximum, extra=""):
        prefix = self.root / f"{arm}-{index}"
        prefix.with_suffix(".exit").write_text("0\n")
        prefix.with_suffix(".samples").write_text(
            "gap: begin\n"
            + ''.join(f'gap: {case} n={n} p50=1000 p95=2000 p99=3000 max={maximum} ns\n'
                      for case, n in self.gap.CASES.items())
            + self.gap.CHECK + '\ngap: done\n'
        )
        if arm == "L":
            prefix.with_suffix(".serial.log").write_text("gap-linux: affinity-cpus=8\ngap-linux: child-status=0\n" + extra)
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

    def test_incomplete_or_wrong_topology_cannot_count_as_a_pair(self):
        self.boot('L', 1, 4000)
        self.boot('L', 2, 4100)
        path = self.root / 'R-2.samples'
        original = path.read_text()
        for broken in ('gap: begin\ngap: done\n', original.replace(self.gap.CHECK, ''),
                       original.replace('n=512', 'n=1', 1), original.replace(original.splitlines()[1] + '\n', '')):
            path.write_text(broken)
            self.assertNotEqual(self.compare().returncode, 0)
        path.write_text(original)
        self.boot('L', 1, 4000, 'gap-linux: affinity-cpus=1\n')
        self.assertNotEqual(self.compare().returncode, 0)

    def test_exited_zero_does_not_override_a_contradictory_receipt(self):
        self.boot("L", 1, 4000, "gap-linux: child-status=512\n")
        self.boot("L", 2, 4100)
        self.assertNotEqual(self.compare().returncode, 0)
        self.boot("L", 1, 4000)
        self.boot("R", 2, 24000, "runtimed: reaped child pid=45 status=0x400 "
                                "(exit(4)) desktop_id=perfmore.desktop exec=/probe\n")
        self.assertNotEqual(self.compare().returncode, 0)


class InputTailReportTest(unittest.TestCase):
    def test_wire_bounds(self):
        spec = importlib.util.spec_from_file_location('tail', TOOLS / 'summarize-input-tail.py')
        report = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(report)
        for keys, key, bad in [(report.HANDOFF_IDS, 'kind', 0), (report.SAMPLE, 'k', 128),
                               (report.SAMPLE, 'surface', 1 << 32), (report.SAMPLE, 'first', 1 << 64)]:
            row = ' '.join(f'{k}={bad if key == k else 1}' for k in keys)
            with self.assertRaises(ValueError):
                report.fields(row, keys)

    def test_exact_frame_tail_join_and_missing_receipt(self):
        spec = importlib.util.spec_from_file_location(
            "input_tail", TOOLS / "summarize-input-tail.py"
        )
        report = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(report)

        starts = [(0, 30, 40, 100), (50, 107, 110, 118), (115, 120, 121, 250)]
        samples = [dict(id=i, gen=7, epoch=10+i, first=a, start=b, submit=c, done=d)
                   for i, (a, b, c, d) in enumerate(starts)]
        # Identical numeric id and epoch from a different generation cannot join.
        receipts = [dict(id=1, gen=7, epoch=11, dvm_render_ns=12300),
                    dict(id=2, gen=8, epoch=12, dvm_render_ns=99999)]
        rows = list(report.completion_tail(samples, receipts))
        self.assertIn("completion max id=2 gen=7 epoch=12", rows[-1])
        self.assertIn("prework_us=5 work_us=1 postsubmit_us=129", rows[-1])
        self.assertIn("dvm_render_us=unavailable", rows[-1])
        self.assertIn("prior_input_inflight_overlap_us=3 prior_dvm_render_us=12.3", rows[-1])

        # For the actual harness count, nearest-rank p99 is not the worst row.
        samples = [dict(id=i, gen=1, epoch=i+1, first=1000*i, start=1000*i,
                        submit=1000*i, done=1001*i) for i in range(128)]
        self.assertIn("completion p99 id=126 ", next(report.completion_tail(samples, [])))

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
