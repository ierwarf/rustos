#!/usr/bin/env python3
"""Compare complete, matched memory permission and discard runs."""
import argparse
from pathlib import Path
import re
from statistics import median

if not __debug__:
    raise SystemExit("This verifier requires Python assertions; disable -O/PYTHONOPTIMIZE")
p = argparse.ArgumentParser()
p.add_argument("output", type=Path)
p.add_argument("--boots", type=int, choices=(1, 3), default=3)
p.add_argument("--reference", action="store_true")
args = p.parse_args()
arms = "BRL" if args.reference else "RL"
expected = [(s, d, o) for s in (65536, 1048576, 16777216) for d in (0, 16, 1)
            for o in ("read-only", "read-write", "dontneed")]
data = {a: {k: [] for k in expected} for a in arms}
for arm in arms:
    for i in range(1, args.boots + 1):
        base = args.output / f"{arm}-{i}"
        assert base.with_suffix(".exit").read_text().strip() == "0", base
        if arm == "L":
            s = base.with_suffix(".serial.log").read_text()
            assert s.splitlines().count("gap-linux: child-status=0") == 1, base
            assert s.splitlines().count("gap-linux: affinity-cpus=8") == 1, base
        else:
            s = base.with_suffix(".samples").read_text()
            debug = base.with_suffix(".debug.log").read_text(errors="replace")
            assert len(re.findall(
                r"runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop(?:\s|\||$)", debug
            )) == 1, base
        assert s.splitlines().count("mm-protect: begin v=1 n=128 cpu=1") == 1, base
        assert s.splitlines().count("mm-protect: end cases=9") == 1, base
        rows = []
        for line in s.splitlines():
            if not line.startswith("mm-protect: sample"):
                continue
            match = re.fullmatch(
                r"mm-protect: sample bytes=(\d+) stride=(\d+) op=([\w-]+) n=128 p50=(\d+) p99=(\d+) max=(\d+)", line
            )
            assert match, line
            size, stride, op, p50, p99, worst = match.groups()
            key, vals = (int(size), int(stride), op), (int(p50), int(p99), int(worst))
            assert 0 < vals[0] <= vals[1] <= vals[2], line
            data[arm][key].append(vals)
            rows.append(key)
        assert rows == expected, (base, rows)
for key in expected:
    result = {arm: (median(row[0] for row in cases[key]), median(row[1] for row in cases[key]),
                    max(row[2] for row in cases[key])) for arm, cases in data.items()}
    print(f"{key}: median-p50/median-p99/worst-max ns {result}")
