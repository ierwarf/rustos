#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("winmsg", Path(__file__).with_name("summarize-winmsg.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def rows():
    for i in range(probe.WARMUP, probe.WARMUP + probe.N):
        start = i * 1000
        # GetMessage legitimately completes before PostThreadMessage returns.
        yield i, start, start+330, start+270, i+1, (-(17*i+9) & probe.MASK64)


def trace(edits=None, *, frequency=10**8):
    rs = list(rows())
    if edits is not None:
        edits(rs)
    header = probe.HEADER.pack(b"RWSMSG1\0", 1, probe.WARMUP, probe.N, frequency, probe.MSG_ID)
    samples = b"".join(probe.ROW.pack(*row) for row in rs)
    return header + samples + probe.FOOTER.pack(b"RWSDONE\0", probe.N, probe.fnv64(samples))


def guest(line):
    return "user-debug payload=" + line + r"\n" + "\n"


def reap(status="0x0", human="exit(0)", app=probe.APP):
    return f"runtimed: reaped child pid=112 status={status} ({human}) desktop_id={app} exec={probe.IMAGE}"


class Validation(unittest.TestCase):
    def test_exact_dataset_and_nearest_rank(self):
        freq, metrics = probe.validate_trace(trace())
        self.assertEqual(freq, 10**8)
        self.assertEqual(probe.stat(metrics["post_to_get"]), (2700, 2700, 2700))
        self.assertEqual(probe.stat(metrics["post_api"]), (3300, 3300, 3300))
        self.assertEqual(probe.stat(list(range(1, 101))), (50, 99, 100))

    def test_truncation_extra_and_checksum_mutations(self):
        good = trace()
        corrupt = bytearray(good)
        corrupt[probe.HEADER.size + 3] ^= 0x20
        for v in (good[:-1], good+b"\0", corrupt, trace(frequency=0)):
            with self.subTest(size=len(v)), self.assertRaises(ValueError):
                probe.validate_trace(v)

    def test_bad_sequence_payload_and_clock_even_with_valid_footer(self):
        for index, key, value in [(1, 0, probe.WARMUP), (0, 4, 0), (0, 5, 0), (0, 3, 0),
                                  (1, 1, probe.WARMUP * 1000), (0, 2, 46*10**8 + 256000)]:
            def edit(rs):
                row = list(rs[index])
                row[key] = value
                rs[index] = tuple(row)
            with self.subTest(index=index, key=key, value=value), self.assertRaises(ValueError):
                probe.validate_trace(trace(edit))

    def test_rustos_requires_exact_exit_and_wine_no_failed_case(self):
        ok = guest(probe.START) + guest(probe.DONE)
        probe.validate_log(ok + guest(reap()), "rustos")
        probe.validate_log(probe.START + "\n" + probe.DONE + "\n", "wine")
        for bad in (ok, ok + guest(reap("0x300", "exit(3)")), ok + guest(reap(app="other.desktop")),
                    ok + guest(reap()) * 2, ok + guest(reap()) + guest(probe.START),
                    guest(probe.DONE) + guest(probe.START) + guest(reap()),
                    guest(probe.START) + guest("winmsg: FAIL stage=watchdog err=1460") + guest(probe.DONE) + guest(reap())):
            with self.subTest(log=bad), self.assertRaises(ValueError):
                probe.validate_log(bad, "rustos")

    def test_nonzero_runner_status_and_nonmatching_binary_are_not_comparable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "exit").write_text("3\n")
            with self.assertRaisesRegex(ValueError, "runner exit"):
                probe.read_run(path, "wine")
        with self.assertRaisesRegex(ValueError, "different PE"):
            probe.compare(("0"*64, 10**8, {}), ("f"*64, 10**8, {}))


if __name__ == "__main__":
    unittest.main()
