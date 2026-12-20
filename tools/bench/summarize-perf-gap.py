#!/usr/bin/env python3
"""Summarize successful measurements; do not treat unsupported cases as timings."""
import argparse
from collections import defaultdict
from pathlib import Path
import re
from statistics import median
from typing import NamedTuple


# Closed contract of perf-gap-probe.c. Unsupported operations still need an
# explicit error row; a missing result cannot stand in for one.
BASE_CASES = {'getpid_control': 512, 'fat_rename_lfn_256': 128}
for size in (32, 4096, 16384, 65536):
    BASE_CASES[f'random_{size}'] = 512
NET_CASES = {'getpid_control': 512}
for proto, action in [('tcp', 'listen'), ('udp', 'bind')]:
    for op in ('socket', 'close_unbound', 'socket_close'):
        NET_CASES[f'{proto}_{op}'] = 256
    for op in ('get_rcvbuf', 'getsockname'):
        NET_CASES[f'{proto}_{op}'] = 512
    NET_CASES[f'{proto}_socket_{action}_close'] = 128
PHASE_CASES = {
    'udp_bind': 256,
    'udp_close_bound': 256,
    'tcp_bind': 256,
    'tcp_listen': 256,
    'tcp_close_listening': 256,
}
CASES = dict(BASE_CASES)
CASES.update(NET_CASES)
for size in (4, 1024, 16384):
    for op in ('mprotect_ro', 'mincore_resident', 'discard_resident'):
        CASES[f'{op}_{size}K'] = 512 if size == 4 else 128
for fs in ('tmp', 'fat'):
    CASES[f'{fs}_negative_stat_hot'] = 512
    for op in ('create_close_unlink', 'rename', 'inotify_create_delivery'):
        CASES[f'{fs}_{op}'] = 128
    for count in (16, 256):
        for size in (1024, 16384):
            CASES[f'{fs}_getdents_{count}_{size}'] = 128
ALLOWED_CASES = dict(CASES)
ALLOWED_CASES.update(PHASE_CASES)
CHECK = 'gap-check: tcp_option=0 udp_option=0 mincore=0'


class Timing(NamedTuple):
    p50: int
    p95: int
    p99: int
    maximum: int


def load(folder, prefix, *, boot_ids=None, announce=True):
    values, errors, boots = defaultdict(list), defaultdict(list), []
    for path in sorted(folder.glob(f"{prefix}-*.samples")):
        boot_id = path.stem.split('-', 1)[1]
        if boot_ids is not None and boot_id not in boot_ids:
            continue
        base = folder / path.stem
        exit_path = base.with_suffix(".exit")
        lines = path.read_text().splitlines()
        accepted = exit_path.is_file() and exit_path.read_text().strip() == "0" and (
            lines.count("gap: begin") == lines.count("gap: done") == 1
            and lines[0] == "gap: begin" and lines[-2:] == [CHECK, "gap: done"]
            and lines.count(CHECK) == 1
        )
        if accepted and prefix == "L":
            serial = base.with_suffix(".serial.log")
            text = serial.read_text(errors="replace").splitlines() if serial.is_file() else []
            receipts = [line for line in text if line.startswith("gap-linux: child-status=")]
            cpus = folder / 'requested-cpus.txt'
            requested = cpus.read_text().strip() if cpus.is_file() else ''
            affinity = [line for line in text if line.startswith('gap-linux: affinity-cpus=')]
            accepted = (receipts == ['gap-linux: child-status=0']
                        and re.fullmatch('[1-9][0-9]*', requested)
                        and affinity == [f'gap-linux: affinity-cpus={requested}'])
        if accepted and prefix in ("R", "B"):
            debug = base.with_suffix(".debug.log")
            text = debug.read_text(errors="replace") if debug.is_file() else ""
            presence = r"runtimed: reaped child pid=[1-9][0-9]* status="
            target = r" desktop_id=perfmore[.]desktop(?=\s|\||$)"
            receipts = re.findall(presence + r"([^\r\n]+?)" + target, text)
            accepted = receipts == ["0x0 (exit(0))"]
        if not accepted:
            if announce:
                print(f"Rejected {path.name}: missing successful exit or complete transcript")
            continue
        probe_kind_path = folder / "probe-kind.txt"
        probe_kind = probe_kind_path.read_text().strip() if probe_kind_path.is_file() else "perf-gap"
        if probe_kind == "socket-phases":
            expected_cases = dict(NET_CASES)
            expected_cases.update(PHASE_CASES)
        else:
            expected_cases = CASES
        one = set()
        for line in lines[1:-2]:
            if re.fullmatch(r"gap-info: \S+ calls_min=\d+ calls_max=\d+",line):
                continue
            ok = re.fullmatch(r"gap: (\S+) n=(\d+) p50=(\d+) p95=(\d+) p99=(\d+) max=(\d+) ns", line)
            bad = re.fullmatch(r"gap: (\S+) error=(\d+) after=(\d+)", line)
            m = ok or bad
            if not m or m[1] in one or m[1] not in ALLOWED_CASES:
                raise ValueError(f"{path}: {line}")
            one.add(m[1])
            if ok:
                n, p50, p95, p99, maximum = map(int, m.groups()[1:])
                if n != ALLOWED_CASES[m[1]] or not 0 < p50 <= p95 <= p99 <= maximum:
                    raise ValueError(f"{path}: {line}")
                values[m[1]].append(Timing(p50, p95, p99, maximum))
            else:
                if not int(m[2]) or int(m[3]) > ALLOWED_CASES[m[1]]:
                    raise ValueError(f'{path}: {line}')
                errors[m[1]].append(f"{path.stem}: errno={m[2]} after={m[3]}")
        if probe_kind == "socket-phases":
            if one != expected_cases.keys():
                raise ValueError(f'{path}: missing cases {sorted(expected_cases.keys() - one)}')
        else:
            required = set(expected_cases.keys())
            allowed_full = required | set(PHASE_CASES.keys())
            if not required.issubset(one) or not one.issubset(allowed_full):
                raise ValueError(f'{path}: missing cases {sorted(required - one)}')
            if (one & set(PHASE_CASES.keys())) and not set(PHASE_CASES.keys()).issubset(one):
                raise ValueError(f'{path}: partial phase cases {sorted(set(PHASE_CASES.keys()) - one)}')
        boots.append(path.stem)
    return values, errors, boots


def main():
    p = argparse.ArgumentParser()
    p.add_argument("folder", type=Path)
    args = p.parse_args()
    linux, le, lb = load(args.folder,"L")
    rust, re_, rb = load(args.folder,"R")
    if not lb or not rb:
        p.error(f"comparison requires both cohorts; accepted Linux={lb}, RustOS={rb}")
    print(f"Accepted boots: Linux {', '.join(lb)}; RustOS {', '.join(rb)}")
    stable = [(k, median(row.p50 for row in v) / median(row.p50 for row in linux[k]))
              for k,v in rust.items() if len(v) == len(rb) and k in linux
              and len(linux[k]) == len(lb) and min(len(lb),len(rb)) >= 2]
    print("| Case | Linux p50 µs (run range) | RustOS p50 µs (run range) | R/L | Linux / RustOS median p99 µs | Linux / RustOS worst max µs |")
    print("|---|---:|---:|---:|---:|---:|")
    for key, ratio in sorted(stable,key=lambda pair:(-pair[1],pair[0])):
        def col(rows):
            v = [row.p50/1000 for row in rows]
            return f"{median(v):.3f} ({min(v):.3f}–{max(v):.3f})"
        lv, rv = linux[key], rust[key]
        lp, rp = [median(row.p99/1000 for row in v) for v in (lv,rv)]
        lm, rm = [max(row.maximum for row in v)/1000 for v in (lv,rv)]
        print(f"| {key} | {col(lv)} | {col(rv)} | {ratio:.2f}× | {lp:.3f} / {rp:.3f} | {lm:.3f} / {rm:.3f} |")
    done = {key for key,_ in stable}
    for key in sorted((set(linux)|set(rust)|set(le)|set(re_))-done):
        print(f"Unpaired {key}: Linux {len(linux.get(key,()))}/{len(lb)} "
              f"{'; '.join(le.get(key,()))}; RustOS {len(rust.get(key,()))}/{len(rb)} "
              f"{'; '.join(re_.get(key,()))}")


if __name__ == "__main__":
    main()
