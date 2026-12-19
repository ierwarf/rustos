#!/usr/bin/env python3
"""Validate the raw mixed-fsync traces and compare per-boot distributions."""

import argparse
from collections import defaultdict
from pathlib import Path
import re
from statistics import median

N = 160
SAME = "vfs-fsync-tail"
CROSS = "vfs-fsync-tail-cross-namespace"
CROSS_ROUTE = ("gap-info: vfstail route=cross-namespace foreground=absolute-dev-shm "
               "writer_magic=4d44 foreground_magic=1021994")
METRICS = ("open_idle", "open_mixed", "open_started_during_fsync",
           "pwrite_idle", "pwrite_mixed", "fsync_idle", "fsync_mixed")
ROW = re.compile(r"gap-info: vfstail-sample i=(\d+) idle_open=(\d+) idle_write=(\d+) "
                 r"idle_fsync=(\d+) mixed_write=(\d+) open_begin=(\d+) open_end=(\d+) "
                 r"fsync_begin=(\d+) fsync_end=(\d+)")
METRIC = re.compile(r"gap: vfstail_(\w+) n=(\d+) p50=(\d+) p95=(\d+) p99=(\d+) max=(\d+) ns")
TOTAL = re.compile(r"gap-info: vfstail overlap=(\d+) total=(\d+) chunk=(\d+) files_bytes=(\d+)")
RUSTOS_EXIT = re.compile(r"runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) "
                         r"desktop_id=perfmore\.desktop")


def quantiles(xs):
    ordered = sorted(xs)
    n = len(ordered)
    return (n, *(ordered[(q * n + 99) // 100 - 1] for q in (50, 95, 99)), ordered[-1])


def validate(path, profile=SAME):
    lines = path.read_text().splitlines()
    if not lines or lines[0] != "gap: begin" or lines[-1] != "gap: done":
        raise ValueError("missing complete successful trace")
    rows = lines[1:-1]
    if profile == CROSS:
        if not rows or rows[0] != CROSS_ROUTE:
            raise ValueError("missing cross-namespace absolute route and FAT/tmpfs proof")
        rows = rows[1:]
    elif profile != SAME:
        raise ValueError("unknown trace profile")
    samples, metrics, total = {}, {}, None
    for line in rows:
        if match := ROW.fullmatch(line):
            index, *values = map(int, match.groups())
            if index in samples:
                raise ValueError(f"duplicate sample {index}")
            samples[index] = values
        elif match := METRIC.fullmatch(line):
            key, *values = match.groups()
            if key in metrics or key not in METRICS:
                raise ValueError(f"duplicate or unknown metric {key}")
            metrics[key] = tuple(map(int, values))
        elif total is None and (match := TOTAL.fullmatch(line)):
            total = tuple(map(int, match.groups()))
        else:
            raise ValueError(f"unexpected result line {line!r}")
    if set(samples) != set(range(N)):
        raise ValueError(f"expected exactly {N} samples")

    data = defaultdict(list)
    for i, values in samples.items():
        io, iw, iz, mw, ob, oe, zb, ze = values
        if min(io, iw, iz, mw, ob - zb + 1, oe - ob, ze - zb) <= 0:
            raise ValueError(f"impossible sample ordering or nonpositive duration in sample {i}")
        data["open_idle"].append(io)
        data["open_mixed"].append(oe - ob)
        if ob < ze:
            data["open_started_during_fsync"].append(oe - ob)
        data["pwrite_idle"].append(iw)
        data["pwrite_mixed"].append(mw)
        data["fsync_idle"].append(iz)
        data["fsync_mixed"].append(ze - zb)

    want = {key: quantiles(vals) for key, vals in data.items() if vals}
    overlap = len(data["open_started_during_fsync"])
    if total != (overlap, N, 65536, 524288) or metrics != want:
        raise ValueError("summary, overlap count, or geometry does not match raw samples")
    return overlap, want


def guest_run(folder, side, profile):
    accepted = {}
    for path in sorted(folder.glob(f"{side}-*.samples")):
        try:
            if path.with_suffix(".exit").read_text().strip() != "0":
                raise ValueError("guest runner exit was nonzero")
            if side == "L":
                serial = path.with_suffix(".serial.log").read_text(errors="replace")
                if "gap-linux: child-status=0" not in serial:
                    raise ValueError("missing Linux probe exit proof")
            else:
                debug = path.with_suffix(".debug.log").read_text(errors="replace")
                if not RUSTOS_EXIT.search(debug):
                    raise ValueError("missing RustOS probe exit proof")
            accepted[path.stem] = validate(path, profile)
        except (OSError, ValueError) as error:
            print(f"Rejected {path.name}: {error}")
    return accepted


def report(groups):
    print("Per-run p99 (µs); native runs below are not guest comparisons.")
    for label, runs in groups.items():
        for run, (overlap, result) in runs.items():
            idle, mixed = (result[key][3] / 1000 for key in ("open_idle", "open_mixed"))
            fsync = result["fsync_mixed"][3] / 1000
            print(f"{label} {run}: open {idle:.3f} idle / {mixed:.3f} mixed; "
                  f"fsync {fsync:.3f} mixed; observed overlap {overlap}/{N}")
    qualifying = {label: runs for label, runs in groups.items() if len(runs) >= 2}
    if not qualifying:
        return
    print("\nPer-run median p50 / median p99 / worst actual max (µs), never pooled samples:")
    print("| Operation | " + " | ".join(qualifying) + " |")
    print("|---|" + "---:|" * len(qualifying))
    for key in METRICS:
        cols = []
        for runs in qualifying.values():
            vals = [metrics[key] for _, metrics in runs.values()
                    if key in metrics and metrics[key][0] >= 100]
            if len(vals) != len(runs):
                cols.append("insufficient")
                continue
            p50 = median(row[1] for row in vals) / 1000
            p99 = median(row[3] for row in vals) / 1000
            worst = max(row[4] for row in vals) / 1000
            cols.append(f"{p50:.3f} / {p99:.3f} / {worst:.3f}")
        print(f"| {key} | " + " | ".join(cols) + " |")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path, nargs="?", help="paired guest runner output")
    parser.add_argument("--host-log", type=Path, action="append",
                        help="native smoke log; may repeat")
    args = parser.parse_args()
    if args.host_log and not args.output:
        report({"Linux native": {path.stem: validate(path) for path in args.host_log}})
    elif args.output and not args.host_log:
        profile = (args.output / "probe-kind.txt").read_text().strip()
        if profile not in (SAME, CROSS):
            parser.error("output was not produced by a vfs-fsync-tail probe")
        print(f"Profile: {profile}")
        groups = {label: guest_run(args.output, prefix, profile) for label, prefix in
                  (("Linux", "L"), ("RustOS", "R"), ("RustOS reference", "B"))}
        if not any(groups.values()):
            parser.error("no complete successful guest traces")
        report(groups)
    else:
        parser.error("provide a guest output folder or --host-log paths")


if __name__ == "__main__":
    main()
