"""Validate individual and interleaved local poll benchmark runs."""
import argparse
from collections import defaultdict
from pathlib import Path
import re
from statistics import median

def read(path, arm):
    if path.with_suffix(".exit").read_text().strip() != "0":
        raise ValueError(f"{path}: nonzero launcher exit")
    if arm == "L":
        raw = path.with_suffix(".serial.log").read_text(errors="replace")
        if raw.splitlines().count("gap-linux: child-status=0") != 1:
            raise ValueError(f"{path}: missing Linux child completion")
    else:
        raw = path.with_suffix(".samples").read_text()
        log = path.with_suffix(".debug.log").read_text(errors="replace")
        pattern = r"runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop(?=\s|\||$)"
        if len(re.findall(pattern, log)) != 1:
            raise ValueError(f"{path}: missing RustOS child completion")
    rows = [line for line in raw.splitlines() if line.startswith("poll-local: ")]
    if not rows:
        raise ValueError(f"{path}: missing corpus")
    version = {"poll-local: begin v=1": 1, "poll-local: begin v=2": 2}.get(rows[0])
    cases = [("one", n, r, d) for r in (0, 1) for n in (1, 32, 512) for d in (0, 1)]
    if version == 2:
        cases += [("spread", 512, r, d) for r in (0, 1) for d in (0, 1)]
    if version is None or len(rows) != len(cases) + 3 or rows[-1] != f"poll-local: end cases={len(cases)}":
        raise ValueError(f"{path}: incomplete corpus")
    control = re.fullmatch(r"poll-local: readonly rc=(-?\d+) errno=(\d+)", rows[1])
    if not control or control.groups() not in ((("-1", "14"),) if arm == "L" or version == 2 else (("-1", "14"), ("0", "0"))):
        raise ValueError(f"{path}: unexpected read-only copyout control")
    print(f"{path.name}: readonly rc={control[1]} errno={control[2]}")
    result = {}
    for row, key in zip(rows[2:-1], cases, strict=True):
        shape, n, r, d = key
        shape_prefix = f"shape={shape} " if version == 2 else ""
        values = re.fullmatch(fr"poll-local: case {shape_prefix}entries={n} ready={r} dirty={d} n=1024 p50=(\d+) p99=(\d+) max=(\d+)", row)
        if not values:
            raise ValueError(row)
        p50, p99, maxv = map(int, values.groups())
        if not 0 < p50 <= p99 <= maxv:
            raise ValueError(row)
        result[key] = (p50, p99, maxv)
    return result

if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("output", type=Path)
    a.add_argument("--boots", type=int, choices=(1, 3), default=1)
    a.add_argument("--reference", action="store_true")
    args = a.parse_args()
    arms = "BRL" if args.reference else "LR"
    stats = defaultdict(list)
    keys = None
    for i in range(1, args.boots + 1):
        for arm in arms:
            rows = read(args.output / f"{arm}-{i}", arm)
            if keys is None:
                keys = tuple(rows)
            elif tuple(rows) != keys:
                raise ValueError("corpus differs between arms or boots")
            for key, value in rows.items():
                stats[arm, key].append(value)
    for arm in arms:
        for shape, n, r, d in keys:
            rows = stats[arm, (shape, n, r, d)]
            center = median(row[0] for row in rows)
            tail = median(row[1] for row in rows)
            worst = max(row[2] for row in rows)
            print(f"{arm} shape={shape} entries={n} ready={r} dirty={d} p50/p99/max: {center/1e3:.3f} / {tail/1e3:.3f} / {worst/1e3:.3f} us")
