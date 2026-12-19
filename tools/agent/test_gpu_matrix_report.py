import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "gpu_matrix_report", Path(__file__).with_name("gpu-matrix-report.py")
)
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


class MatrixMaximumTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def log(self, name, maximum=None, *, broken_case=False):
        renderer = "AMD Radeon 780M Graphics (radeonsi)"
        rows = [f"virtgpu: mesa EGL 1.5 vendor=Mesa Project renderer={renderer}"]
        for op, side in sorted(report.CASES):
            row = (
                f"virtgpu: matrix op={op} side={side} bytes={side * side * 4} n=100 "
                "call_p50_ns=50000 done_p50_ns=100000 done_p95_ns=200000 done_p99_ns=300000"
            )
            if maximum is not None:
                row += f" done_max_ns={maximum}"
            rows.append(row)
        if broken_case:
            rows.append(rows[-1])
        rows.append("virtgpu: mesa-transport ok")
        p = self.root / name
        p.write_text("\n".join(rows) + "\n")
        return p

    def test_maximum_uses_worst_run_not_the_median(self):
        paths = [self.log(str(i), value) for i, value in enumerate((400000, 550000, 900000))]
        _, timings = report.cohort(paths, True)
        self.assertEqual(timings["read", 1024], (0.1, 0.2, 0.3, 0.9))

    def test_missing_maximum_does_not_reuse_p99(self):
        _, timings = report.cohort([self.log("old"), self.log("new", 550000)], True)
        self.assertEqual(timings["read", 1024], (0.1, 0.2, 0.3, None))

    def test_bad_maximum_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "invalid or duplicate timing"):
            report.parse(self.log("bad", 299999), True)

    def test_duplicate_result_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "invalid or duplicate timing"):
            report.parse(self.log("duplicate", 550000, broken_case=True), True)


if __name__ == "__main__":
    unittest.main()
