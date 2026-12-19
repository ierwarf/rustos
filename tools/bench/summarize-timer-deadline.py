"""Pair strictly validated absolute-deadline cohorts (ns)."""
from pathlib import Path
import re
import sys
from statistics import median

def one(root, side, turn):
    base = root / f"{side}-{turn}"
    if base.with_suffix(".exit").read_text().strip() != "0":
        raise ValueError(f"{side} wrapper failed")
    if side == "L":
        raw = base.with_suffix(".serial.log").read_text(errors="replace")
        lines = raw.splitlines()
        required = ["gap-linux: affinity-cpus=8", "gap-linux: child-status=0"]
        if any(lines.count(line) != 1 for line in required):
            raise ValueError("Linux result not completely proven")
    else:
        raw = base.with_suffix(".samples").read_text(errors="replace")
        lines = base.with_suffix(".debug.log").read_text(errors="replace")
        if len(re.findall(r"runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop(?:\s|\|)", lines)) != 1:
            raise ValueError("RustOS result not completely proven")
    rows = [v for v in raw.splitlines() if v.startswith("timer-deadline: ")]
    if len(rows) != 11 or rows[-1] != "timer-deadline: end samples=3072":
        raise ValueError("incomplete export")
    begin = re.fullmatch(r"timer-deadline: begin v=1 cpu=1 slack_ns=(-?\d+) rounds=8 warm=16", rows[0])
    if begin is None:
        raise ValueError("unexpected version")
    print(f"{side}-{turn}: default timer slack {begin[1]}ns (-1 means unavailable)")
    cases = [(mode, n, metric) for n in (50000, 250000, 1000000)
             for mode in ("sleep", "timerfd") for metric in ("overshoot", "arm")
             if mode == "timerfd" or metric == "overshoot"]
    pattern = re.compile(r"timer-deadline: case mode=(\w+) delay_ns=(\d+) metric=(\w+) n=512 armed_late=(\d+) p50=(\d+) p95=(\d+) p99=(\d+) max=(\d+)")
    result = {}
    for expected, row in zip(cases, rows[1:-1], strict=True):
        m = pattern.fullmatch(row)
        if m is None or (m[1], int(m[2]), m[3]) != expected:
            raise ValueError(f"bad row: {row}")
        late, *times = map(int, m.groups()[3:])
        if times != sorted(times) or not 0 <= late <= 512 or (m[1] == "sleep" and late):
            raise ValueError(f"bad counts/timing: {row}")
        result[expected] = times
        print(f"{side}-{turn} {expected}: " + " / ".join(f"{t/1000:.3f}" for t in times) +
              f" us (p50/p95/p99/max), armed_late={late}")
    return result

if __name__ == "__main__":
    root = Path(sys.argv[1])
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    if rounds not in (1, 3):
        raise SystemExit("expected one or three complete paired runs")
    for arm in ("L", "R"):
        results = [one(root, arm, turn) for turn in range(1, rounds + 1)]
        for key in results[0]:
            rows = [run[key] for run in results]
            p50, p99 = (median(row[i] for row in rows)/1000 for i in (0,2))
            largest = max(row[3] for row in rows)/1000
            print(f"{arm} {key}: cohort p50={p50:.3f} p99={p99:.3f} worst-max={largest:.3f} us")
