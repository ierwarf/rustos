#!/usr/bin/env python3
"""Compare complete virtgpuprobe matrix logs. Medians are across independent runs."""
import argparse
import re
import statistics
from pathlib import Path

OPS = ("clear", "upload", "copy", "read")
SIDES = (64, 512, 1024)
CASES = {(op, side) for op in OPS for side in SIDES}
FIELDS = re.compile(
    r"virtgpu: matrix op=(\w+) side=(\d+) bytes=(\d+) n=(\d+) "
    r"call_p50_ns=(\d+) done_p50_ns=(\d+) done_p95_ns=(\d+) done_p99_ns=(\d+)(?: done_max_ns=(\d+))?(?:\\n)?\s*$"
)


def parse(path, native):
    text = path.read_text(errors="replace")
    if "virtgpu: FAIL" in text or "virtgpu: mesa-transport ok" not in text:
        raise ValueError(f"{path}: transport test did not pass")
    if not native and "virtgpu: PASS" not in text:
        raise ValueError(f"{path}: boot log has no successful RustOS probe")
    match = re.search(r"virtgpu: mesa EGL .+? renderer=([^\r\n]+)", text)
    if not match:
        raise ValueError(f"{path}: missing GL_RENDERER")
    renderer = match[1].removesuffix(r"\n")
    if native == ("virgl" in renderer) or any(s in renderer for s in ("llvmpipe", "softpipe", "swrast")):
        raise ValueError(f"{path}: inconsistent renderer: {renderer}")
    result = {}
    for line in text.splitlines():
        if "virtgpu: matrix" not in line:
            continue
        row = FIELDS.search(line)
        if not row:
            raise ValueError(f"{path}: malformed timing line: {line}")
        op = row[1]
        side, nbytes, n, call, p50, p95, p99 = map(int, row.groups()[1:-1])
        maximum = int(row[9]) if row[9] is not None else None
        key = (op, side)
        if (key not in CASES or key in result or nbytes != side * side * 4 or
                n != 100 or not 0 < call <= p50 <= p95 <= p99 or
                (maximum is not None and maximum < p99)):
            raise ValueError(f"{path}: invalid or duplicate timing: {line}")
        result[key] = (p50, p95, p99, maximum)
    if result.keys() != CASES:
        raise ValueError(f"{path}: missing timings: {sorted(CASES - result.keys())}")
    return renderer, result


def cohort(paths, native):
    runs = [parse(path, native) for path in paths]
    renderers = {r for r, _ in runs}
    if len(renderers) != 1:
        raise ValueError(f"mixed renderers in a cohort: {sorted(renderers)}")
    rows = {}
    for k in CASES:
        vals = [run[k] for _, run in runs]
        quantiles = tuple(statistics.median(x[i] for x in vals) / 1e6 for i in range(3))
        maxima = [x[3] for x in vals]
        worst = max(maxima) / 1e6 if all(m is not None for m in maxima) else None
        rows[k] = (*quantiles, worst)
    return renderers.pop(), rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux", nargs="+", required=True, type=Path)
    parser.add_argument("--rustos", nargs="+", required=True, type=Path)
    parser.add_argument("--before", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        hname, host = cohort(args.linux, True)
        gname, guest = cohort(args.rustos, False)
        before = None
        if args.before:
            bname, before = cohort(args.before, False)
            if gname != bname:
                raise ValueError(f"RustOS cohorts use different renderers: {bname} / {gname}")
    except (ValueError, OSError) as e:
        parser.error(str(e))
    print(f"Linux ({len(args.linux)} runs): {hname}")
    print(f"RustOS ({len(args.rustos)} runs): {gname}")
    print("GLES2 wall time in ms: median of per-run quantiles, worst observed max")
    print("op    edge    Linux p50/p95/p99/max       RustOS p50/p95/p99/max       p50 ratio" +
          ("    Before p50/p95/p99/max" if before else ""))
    for side in SIDES:
        for op in OPS:
            k = op, side
            fmt = lambda group: "/".join(f"{x:.3f}" if x is not None else "n/a" for x in group[k])
            line = f"{op:6s} {side:4d}  {fmt(host):>26s}  {fmt(guest):>27s}  {guest[k][0]/host[k][0]:9.2f}x"
            print(line + (f"        {fmt(before)}" if before else ""))


if __name__ == "__main__":
    main()
