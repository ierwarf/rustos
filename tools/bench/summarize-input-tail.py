#!/usr/bin/env python3
"""Validate complete core_gui runs and report within-clock latency percentiles."""
import argparse
import math
import re
from pathlib import Path
from statistics import median

PREFIX = "uiserver: input-completion "
SAMPLE = "id first last submit done gen epoch surface drains events x y start copy ioctl cpu_ns k px".split()
RECEIPT = "id gen epoch seq dvm_present_ns dvm_render_ns".split()
HANDOFF_PREFIX = "uiserver: input-handoff "
HANDOFF_IDS = "id kind select_ns read_ns prepare_ns handoff_ns total_ns".split()


def fields(body, expected):
    pairs = [pair.split("=") for pair in body.split()]
    if any(len(pair) != 2 or not pair[1].isascii() or not pair[1].isdigit() for pair in pairs):
        raise ValueError("malformed fields")
    if [pair[0] for pair in pairs] != expected:
        raise ValueError("unexpected or repeated fields")
    row = {key: int(value) for key, value in pairs}
    if any(value >= 1 << 64 for value in row.values()):
        raise ValueError("field exceeds unsigned wire width")
    if expected == SAMPLE and (row['k'] >= 128 or any(row[k] >= 1 << 32 for k in ('surface', 'x', 'y'))):
        raise ValueError("invalid GUI work kind, surface or cursor coordinate")
    if expected == HANDOFF_IDS and not 1 <= row['kind'] <= 5:
        raise ValueError("unknown event kind")
    return row

def parse(path, *, use_receipts):
    stage = 0
    samples, receipts = [], []
    for raw in path.read_text().splitlines():
        p = raw.removeprefix("user-debug payload=").removesuffix(r"\n")
        if p.startswith(PREFIX):
            body = p[len(PREFIX):]
            if body == "BEGIN v=2 samples=128 warmup=16 endpoint=consume-to-observed-dvm-completion" and stage == 0:
                stage = 1
            elif body.startswith("sample ") and stage == 1:
                samples.append(fields(body[7:], SAMPLE))
            elif body == "END samples=128 failed=0" and stage == 1 and len(samples) == 128:
                stage = 2
            else:
                raise ValueError(f"bad collection state: {p!r}")
        elif use_receipts and p.startswith("uiserver: input-frame receipt "):
            row = fields(p.removeprefix("uiserver: input-frame receipt "), RECEIPT)
            if stage != 1 or row["id"] != len(receipts) or row["id"] >= len(samples):
                raise ValueError("missing, duplicated or unmatched DVM receipt")
            receipts.append(row)
    if stage != 2 or len(samples) != 128 or len(receipts) not in (0, len(samples)):
        raise ValueError("missing complete batch")
    gen = samples[0]["gen"]
    prev_epoch = prev_done = prev_seq = prev_t = 0
    for i, s in enumerate(samples):
        if s["id"] != i or not gen or s["gen"] != gen or s["epoch"] <= prev_epoch:
            raise ValueError("invalid frame identity")
        if not s["first"] <= s["last"] <= s["start"] <= s["copy"] <= s["ioctl"] <= s["submit"] <= s["done"] or s["done"] < prev_done:
            raise ValueError("invalid RustOS clock order")
        if not 1 <= s["drains"] <= s["events"]:
            raise ValueError("missing input")
        prev_epoch, prev_done = s["epoch"], s["done"]
        if receipts:
            row = receipts[i]
            if any(row[k] != s[k] for k in ("id", "gen", "epoch")) or not row["dvm_render_ns"] or row["seq"] <= prev_seq or row["dvm_present_ns"] <= prev_t:
                raise ValueError("invalid exact DVM receipt")
            prev_seq, prev_t = row["seq"], row["dvm_present_ns"]
    return samples, receipts

def parse_handoff(path):
    stage = 0
    rows = []
    for raw in path.read_text().splitlines():
        p = raw.removeprefix("user-debug payload=").removesuffix(r"\n")
        if not p.startswith(HANDOFF_PREFIX):
            continue
        body = p.removeprefix(HANDOFF_PREFIX)
        if body == "BEGIN v=1 samples=128 warmup=8 endpoint=epoll-return-to-ui-dequeue" and stage == 0:
            stage = 1
        elif body.startswith("sample ") and stage == 1 and len(rows) < 128:
            row = fields(body[7:], HANDOFF_IDS)
            if row["id"] != len(rows):
                raise ValueError("missing or repeated handoff sample")
            total = sum(row[key] for key in HANDOFF_IDS[2:-1])
            if total != row["total_ns"]:
                raise ValueError("inconsistent handoff duration")
            rows.append(row)
        elif body == "END samples=128 failed=0" and stage == 1 and len(rows) == 128:
            stage = 2
        else:
            raise ValueError(f"bad input handoff state: {p!r}")
    if stage != 2:
        raise ValueError(f"{path}: no complete epoll-to-UI-dequeue batch")
    return rows

def stat(values):
    a = sorted(values)
    pct = lambda p: a[math.ceil(len(a)*p)-1]
    return [pct(.5), pct(.95), pct(.99), a[-1], sum(v > 16667 for v in a), sum(v > 33333 for v in a), sum(v > 50000 for v in a)]

def times(samples, receipts):
    values = {
        label: [s[b]-s[a] for s in samples]
        for label, a, b in [
            ("consume_to_completion","first","done"),("latest_drain_to_completion","last","done"),
            ("consume_to_submit","first","submit"),("submit_to_completion","submit","done"),
            ("consume_to_work_start","first","start"),("accepted_submit_work","start","submit"),
        ]
    }
    if receipts:
        values["dvm_render_wall"] = [s["dvm_render_ns"] / 1000 for s in receipts]
        # Exclude input-bearing gaps with intermediate non-input frames.
        values["dvm_adjacent_receipt_gap"] = [
            (b["dvm_present_ns"] - a["dvm_present_ns"]) / 1000
            for a,b in zip(receipts,receipts[1:]) if b["seq"] == a["seq"] + 1
        ]
    return values

def completion_tail(samples, receipts):
    """Join the worst two input frames to exact DVM receipts and the prior input frame.

    The overlap is on the RustOS clock and does not establish why the next work
    was delayed. Receipt durations use the DVM clock; never subtract its stamps
    from RustOS stamps. The prior input frame may not be the prior output frame.
    """
    ranked = sorted(samples, key=lambda s: (s["done"] - s["first"], s["id"]))
    labels = ("p99", "max")
    indices = (math.ceil(len(ranked) * .99) - 1, len(ranked) - 1)
    exact = {(r["id"], r["gen"], r["epoch"]): r for r in receipts}

    def render_us(row):
        r = exact.get((row["id"], row["gen"], row["epoch"]))
        return f"{r['dvm_render_ns'] / 1000:.1f}" if r is not None else "unavailable"

    for label, rank in zip(labels, indices):
        row = ranked[rank]
        prior = samples[row["id"] - 1] if row["id"] else None
        overlap = (
            max(0, min(prior["done"], row["start"]) - max(prior["submit"], row["first"]))
            if prior is not None else 0
        )
        yield (
            f"completion {label} id={row['id']} gen={row['gen']} epoch={row['epoch']} "
            f"total_us={row['done']-row['first']} prework_us={row['start']-row['first']} "
            f"work_us={row['submit']-row['start']} postsubmit_us={row['done']-row['submit']} "
            f"dvm_render_us={render_us(row)} "
            f"prior_input_epoch={prior['epoch'] if prior is not None else 'none'} "
            f"prior_input_inflight_overlap_us={overlap} "
            f"prior_dvm_render_us={render_us(prior) if prior is not None else 'unavailable'}"
        )


def boot_summary(rows):
    p50, p95, p99, maximum, *_ = zip(*rows)
    return median(p50), median(p95), median(p99), max(maximum)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("paths", nargs="+", type=Path)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--require-dvm", action="store_true")
    mode.add_argument("--input-only", action="store_true",
                      help="ignore the separately framed auxiliary DVM record stream")
    cli.add_argument("--include-handoff", action="store_true",
                     help="also require and report exact RustOS epoll-to-UI-dequeue records")
    cli.add_argument("--show-tail", action="store_true",
                     help="join completion p99/max to frame phases and prior input-frame overlap")
    args = cli.parse_args()
    grouped = {}
    for path in args.paths:
        s, r = parse(path, use_receipts=not args.input_only)
        if args.require_dvm and not r:
            raise ValueError(f"{path}: missing exact DVM receipts")
        print(f"{path}: n={len(s)} input_events={sum(x['events'] for x in s)} multi_drain_frames={sum(x['drains'] > 1 for x in s)}")
        print("metric                     n        p50       p95        p99        max    >16.7ms >33.3ms >50ms (µs)")
        if args.show_tail:
            print("\n".join(completion_tail(s, r)))
        measures = times(s, r)
        if args.include_handoff:
            handoff = parse_handoff(path)
            measures.update({
                f"epoll_{field.removesuffix('_ns')}": [row[field] / 1000 for row in handoff]
                for field in HANDOFF_IDS[2:]
            })
            values = measures["epoll_total"]
            print(f"epoll-return→UI-dequeue <1ms: {'PASS' if stat(values)[2] < 1000 else 'FAIL'}"
                  f" (at_or_over={sum(v >= 1000 for v in values)}/{len(values)}, excludes inputd ingress and scanout)")
        for name, data in measures.items():
            if not data:
                continue
            result = stat(data)
            grouped.setdefault(name, []).append(result)
            print(f"{name:25} {len(data):4} " + " ".join(f"{v:10.1f}" for v in result[:4]) + " " + " ".join(f"{v:6}" for v in result[4:]))
    if len(args.paths) > 1:
        print("Median boot-level p50 p95 p99; worst observed max (µs), no dropped outliers:")
        for label, rows in grouped.items():
            print(f"{label:25} boots={len(rows)}/{len(args.paths)} " +
                  " ".join(f"{value:10.1f}" for value in boot_summary(rows)))

if __name__ == "__main__":
    main()

