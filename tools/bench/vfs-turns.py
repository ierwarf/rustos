#!/usr/bin/env python3
"""Join exact kernel/VFS/rootd turns from a diagnostic guest log."""
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path


def ordered(*timestamps):
    return all(a <= b for a, b in zip(timestamps, timestamps[1:]))


def main():
    events = defaultdict(lambda: defaultdict(list))
    clients = Counter()
    log = Path(sys.argv[1]).read_text(errors="replace")
    if "ipcbench: end" not in log:
        raise SystemExit("no benchmark end marker")
    for line in log.splitlines():
        if "vfs-turn stage=" not in line:
            continue
        tail = line.split("vfs-turn ", 1)[1]
        row = dict(re.findall(r"(\w+)=([^\s\\]+)", tail))
        stage = row.pop("stage")
        obj = row.pop("id")
        row = {k: int(v) for k, v in row.items()}
        if stage == "kernel-call" and row["status"] == 0:
            clients[row["pid"]] += 1
        events[obj][stage, row["op"]].append(row)
    if not clients:
        raise SystemExit("no sampled success")
    if len(sys.argv) == 3:
        pid = int(sys.argv[2])
    else:
        launches = set(re.findall(r"loaderd: spawn done exec=/partitions/C/apps/ipcbench/ipcbench\.elf pid=(\d+)", log))
        if len(launches) != 1:
            raise SystemExit(f"need one attested benchmark launch, got {launches}; supply an exact PID")
        pid = int(launches.pop())
    print(f"pid={pid} sampled_successes={clients[pid]}")
    for op, billed in [(1, 33), (2, 34)]:
        samples = defaultdict(list)
        rejected = Counter()
        for e in events.values():
            def one(stage, kind):
                rows = e.get((stage, kind), [])
                return rows[0] if len(rows) == 1 else None

            req = one("kernel-call", op)
            if not req or req["pid"] != pid or req["status"] != 0:
                continue
            vd = one("provider", op)
            rpc = one("root-client", billed)
            root = one("root-work", billed)
            outer = one("kernel-outer", op)
            if not all((vd, rpc, root, outer)):
                rejected["missing/duplicate"] += 1
                continue
            if vd["pid"] != pid or not ordered(outer["begin"], req["begin"], vd["begin"], rpc["begin"],
                    root["begin"], root["end"], rpc["end"], vd["end"], req["end"], outer["end"]):
                rejected["identity/order"] += 1
                continue
            vals = {
                "kernel prep": req["begin"]-outer["begin"],
                "kernel → vfsd": vd["begin"]-req["begin"],
                "vfsd before root IPC": rpc["begin"]-vd["begin"],
                "vfsd → rootd": root["begin"]-rpc["begin"],
                "rootd before reply": root["end"]-root["begin"],
                "rootd → vfsd": rpc["end"]-root["end"],
                "vfsd after root IPC": vd["end"]-rpc["end"],
                "vfsd → kernel": req["end"]-vd["end"],
                "app response boundary (kernel, diagnostic)": outer["end"]-outer["begin"],
            }
            if ack := one("ack", op):
                if not ordered(req["end"], ack["begin"], ack["end"], outer["end"]):
                    rejected["ack order"] += 1
                    continue
                vals["visibility ACK, backlog >= 256" if ack["backlog"] >= 256 else
                     "visibility ACK, backlog < 256"] = ack["end"]-ack["begin"]
            for phase, value in vals.items():
                samples[phase].append(value)
        print(f"op={op} matched={len(samples.get('rootd before reply', []))} rejected={dict(rejected)}")
        for phase, values in samples.items():
            values.sort()
            p99 = values[math.ceil(.99*len(values))-1]
            print(f"{phase}: n={len(values)} p50={statistics.median(values)/1000:.3f} us "
                  f"p99={p99/1000:.3f} us max={max(values)/1000:.3f} us")
        if len(samples.get('rootd before reply', [])) < 25:
            raise SystemExit(f"insufficient complete ordered samples for op {op}")


if __name__ == "__main__":
    main()
