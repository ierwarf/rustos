#!/usr/bin/env python3
"""Require exact, complete independent private futex leaf cohorts."""
import argparse
from pathlib import Path
from statistics import median
import sys

PREFIX = "futexleaf: "
HEAD = {"v": "1", "warm": "64", "per_worker": "2048"}
METRICS = "p50_ns p95_ns p99_ns max_ns".split()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def fields(line, kind):
    tag, *parts = line.split()
    require(tag == kind, f"expected {kind}: {line}")
    result = {}
    for part in parts:
        key, value = part.split("=", 1)
        require(key not in result and bool(value), f"invalid field {part}")
        result[key] = value
    return result


def validate(data, cpus, linux=False, require_permissions=False):
    lines = data.splitlines()
    if linux:
        for control in (f"gap-linux: affinity-cpus={cpus}", "gap-linux: child-status=0"):
            require(lines.count(control) == 1, f"missing or duplicated Linux proof: {control}")
    rows = [line[len(PREFIX):] for line in lines if line.startswith(PREFIX)]
    phases = [(1, "empty"), (1, "mismatch")]
    if cpus > 1:
        phases += [(4, "mismatch"), (4, "empty")]
    permission_phases = [(3, "wait", 0, 11), (3, "wait", 1, 110), (3, "wake", 0, 0),
                         (1, "wait", 0, 11), (1, "wait", 1, 110), (1, "wake", 0, 0),
                         (0, "wait", 0, 14), (0, "wait", 1, 14)]
    require(len(rows) == len(phases) + len(permission_phases) + 2, f"invalid row count {len(rows)}")
    header = fields(rows[0], "begin")
    segmented = header.get("v") == "2"
    expected = {**HEAD, "cpus": str(cpus)}
    if segmented:
        expected.update(v="2", blocks="8")
    require(header == expected, "wrong fixture/topology")
    require(fields(rows[-1], "end") == {"ok": "1"}, "unsuccessful exit")
    result = {}
    for row, (workers, operation) in zip(rows[1:1 + len(phases)], phases, strict=True):
        values = fields(row, "phase")
        require(values.pop("op", None) == operation, f"wrong operation: {row}")
        numbers = {k: int(v, 10) for k, v in values.items()}
        keys = set("workers samples shared_interval_ns overlap wrong cpuerr ge1ms".split() + METRICS)
        if segmented:
            keys.add("common_blocks")
        require(numbers.keys() == keys and min(numbers.values()) >= 0, f"invalid fields: {row}")
        require(numbers["workers"] == workers and numbers["samples"] == workers * 2048 and
                not numbers["wrong"] and not numbers["cpuerr"], f"invalid placement or result: {row}")
        require(numbers["shared_interval_ns"] > 0 and
                (2048 if workers == 1 else 1024) <= numbers["overlap"] <= numbers["samples"],
                f"insufficient common interval: {row}")
        if segmented:
            require((8 if workers == 1 else 4) <= numbers["common_blocks"] <= 8,
                    f"insufficient concurrent blocks: {row}")
        times = [numbers[k] for k in METRICS]
        require(times == sorted(times) and times[0] > 0 and
                numbers["ge1ms"] <= numbers["samples"], f"bad timing: {row}")
        result[(workers, operation)] = times
    for row, (prot, op, equal, expected) in zip(rows[1 + len(phases):-1], permission_phases, strict=True):
        values = fields(row, "permission")
        require(values.keys() == {"op", "prot", "match", "rc", "errno"} and
                values["prot"] == str(prot) and values["op"] == op and values["match"] == str(equal),
                f"malformed permissions control: {row}")
        code, error = int(values["rc"]), int(values["errno"])
        if linux or require_permissions or prot != 1:
            require((code, error) == (-1 if expected else 0, expected), f"permissions divergence: {row}")
        else:
            print(f"RustOS private futex {op} PROT_READ equal={equal}: rc={code} errno={error}, expected={expected}")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--cpus", type=int, choices=(1, 8), default=8)
    p.add_argument("--runs", type=int, choices=(1, 3), default=3)
    p.add_argument("--require-permissions", action="store_true")
    args = p.parse_args()
    all_results = {}
    version = None
    try:
        for side in ("L", "R"):
            groups = []
            for n in range(1, args.runs + 1):
                base = args.directory / f"{side}-{n}"
                status, evidence = base.with_suffix(".exit"), base.with_suffix(".samples")
                require(status.read_text().strip() == "0", f"nonzero guest wrapper status: {base}")
                if side == "L":
                    evidence = base.with_suffix(".serial.log")
                else:
                    transcript = base.with_suffix(".debug.log").read_bytes().splitlines()
                    marker = b"status=0x0 (exit(0)) desktop_id=perfmore.desktop"
                    matches = [line for line in transcript if b"runtimed: reaped child pid=" in line and
                               marker in line and line.split(marker, 1)[1][:1] in (b"", b" ", b"|")]
                    require(len(matches) == 1, f"missing exact RustOS app-exit result: {base}")
                raw = evidence.read_text(errors="replace")
                begins = [line[len(PREFIX):] for line in raw.splitlines()
                          if line.startswith(PREFIX + "begin ")]
                require(len(begins) == 1, "missing benchmark version")
                current_version = fields(begins[0], "begin").get("v")
                version = version or current_version
                require(version == current_version, "mixed benchmark versions")
                group = validate(raw, args.cpus, linux=side == "L",
                                 require_permissions=args.require_permissions)
                groups.append(group)
                for phase, times in group.items():
                    print(f"{side}-{n} {phase}: " + " / ".join(f"{t/1000:.3f}" for t in times) + " us")
            all_results[side] = groups
        for phase in all_results["L"][0]:
            for side, groups in all_results.items():
                med = [median(col) / 1000 for col in zip(*(group[phase] for group in groups), strict=True)]
                print(f"{side} median {phase} p50/p95/p99/max: " +
                      " / ".join(f"{t:.3f}" for t in med) + " us")
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
