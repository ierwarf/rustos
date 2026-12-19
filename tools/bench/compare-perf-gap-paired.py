#!/usr/bin/env python3
"""Summarize before/after cells from alternating boots of the same probe."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from statistics import median
import argparse

spec = spec_from_file_location("perf_gap", Path(__file__).with_name("summarize-perf-gap.py"))
parser = module_from_spec(spec)
spec.loader.exec_module(parser)

cli = argparse.ArgumentParser(description=__doc__)
cli.add_argument("output", type=Path)
cli.add_argument("--expect", type=int, default=3, help="complete boot cohorts required")
cli.add_argument("--rustos-only", action="store_true",
                 help="require B/R pairs with no Linux comparison")
args = cli.parse_args()
if args.expect < 1:
    cli.error("--expect must be positive")

def ids(boots):
    return {name.split("-", 1)[1] for name in boots}


_, _, valid_before = parser.load(args.output, "B")
_, _, valid_after = parser.load(args.output, "R")
paired = ids(valid_before) & ids(valid_after)
if len(paired) < args.expect:
    raise SystemExit(f"Too few complete paired boots: {sorted(paired)}; "
                     f"before={valid_before}, candidate={valid_after}")
if not args.rustos_only:
    _, _, valid_linux = parser.load(args.output, "L", boot_ids=paired)
    paired &= ids(valid_linux)
    if len(paired) < args.expect:
        raise SystemExit(f"Too few complete same-ID Linux comparisons: {sorted(paired)}; "
                         f"Linux={valid_linux}. Use --rustos-only for an intentionally two-arm run.")
before, before_errors, b = parser.load(args.output, "B", boot_ids=paired, announce=False)
after, after_errors, r = parser.load(args.output, "R", boot_ids=paired, announce=False)
if args.rustos_only:
    linux, linux_errors, l = {}, {}, []
    print(f"Accepted RustOS-only pairs: {', '.join(sorted(paired))}")
else:
    linux, linux_errors, l = parser.load(args.output, "L", boot_ids=paired, announce=False)
    print(f"Accepted paired cohorts: {', '.join(sorted(paired))}; Linux {', '.join(l)}")
print((args.output / "elf.sha256").read_text().split()[0])
print("| Case | Old → new p50 (µs) | Old → new p99 (µs) | Old → new worst max (µs) | p50 speedup | Linux p50 / p99 / max (µs) |")
print("|---|---:|---:|---:|---:|---:|")
for key in sorted(before.keys() & after.keys()):
    if len(before[key]) != len(b) or len(after[key]) != len(r):
        continue
    def cell(rows):
        return median(v.p50 for v in rows)/1000, median(v.p99 for v in rows)/1000, max(v.maximum for v in rows)/1000

    b50, b99, bmax = cell(before[key])
    r50, r99, rmax = cell(after[key])
    lin = " / ".join(f"{value:.3f}" for value in cell(linux[key])) if key in linux and len(linux[key]) == len(l) else "—"
    print(f"| {key} | {b50:.3f} → {r50:.3f} | {b99:.3f} → {r99:.3f} | {bmax:.3f} → {rmax:.3f} | {b50/r50:.2f}× | {lin} |")
for arm, errors in (("before", before_errors), ("candidate", after_errors), ("linux", linux_errors)):
    for key, failures in sorted(errors.items()):
        print(f"Unpaired {arm} {key}: {'; '.join(failures)}")
