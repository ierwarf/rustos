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
cli.add_argument("--expect", type=int, default=3, help="accepted boots required per RustOS arm")
args = cli.parse_args()

before, before_errors, b = parser.load(args.output, "B")
after, after_errors, r = parser.load(args.output, "R")
linux, linux_errors, l = parser.load(args.output, "L")
print(f"Accepted boots: previous {len(b)}, candidate {len(r)}, Linux {len(l)}")
print((args.output / "elf.sha256").read_text().split()[0])
print("| Case | Old → new p50 (µs) | Old → new p99 (µs) | p50 speedup | Linux p50 (µs) |")
print("|---|---:|---:|---:|---:|")
for key in sorted(before.keys() & after.keys()):
    if len(before[key]) != len(b) or len(after[key]) != len(r):
        continue
    med = lambda samples, col: median(v[col] for v in samples) / 1000
    b50, r50 = med(before[key], 0), med(after[key], 0)
    b99, r99 = med(before[key], 1), med(after[key], 1)
    lin = f"{med(linux[key],0):.3f}" if key in linux and len(linux[key]) == len(l) else "—"
    print(f"| {key} | {b50:.3f} → {r50:.3f} | {b99:.3f} → {r99:.3f} | {b50/r50:.2f}× | {lin} |")
for arm, errors in (("before", before_errors), ("candidate", after_errors), ("linux", linux_errors)):
    for key, failures in sorted(errors.items()):
        print(f"Unpaired {arm} {key}: {'; '.join(failures)}")
if len(b) < args.expect or len(r) < args.expect:
    raise SystemExit("Too few complete paired boots")
