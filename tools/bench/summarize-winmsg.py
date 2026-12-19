#!/usr/bin/env python3
"""Validate a Win32 posted-message handoff run and compare the same PE under Wine."""
import argparse
from pathlib import Path
import re
import struct

WARMUP = 256
N = 4096
MSG_ID = 0x8001
HEADER = struct.Struct("<8s5Q")
ROW = struct.Struct("<6Q")
FOOTER = struct.Struct("<8s2Q")
SIZE = HEADER.size + N * ROW.size + FOOTER.size
START = "winmsg: begin v=1 warmup=256 n=4096 workload=post-thread-message"
DONE = "winmsg: done v=1 n=4096"
APP = "winmsg-probe.desktop"
IMAGE = "/partitions/C/apps/winmsg-probe/winmsg-probe.exe"
REAP = re.compile(r"runtimed: reaped child pid=[1-9][0-9]* status=0x0 \(exit\(0\)\) "
                  rf"desktop_id={re.escape(APP)} exec={re.escape(IMAGE)}")
MASK64 = (1 << 64) - 1


def fnv64(data):
    value = 14695981039346656037
    for b in data:
        value = ((value ^ b) * 1099511628211) & MASK64
    return value


def validate_trace(data):
    if len(data) != SIZE:
        raise ValueError(f"expected exactly {SIZE} trace bytes, got {len(data)}")
    magic, version, warmup, count, freq, message = HEADER.unpack_from(data)
    if (magic, version, warmup, count, message) != (b"RWSMSG1\0", 1, WARMUP, N, MSG_ID):
        raise ValueError("wrong trace version, sample count or workload")
    if not 1 <= freq <= 10**12:
        raise ValueError("invalid QPC frequency")

    samples = memoryview(data)[HEADER.size:-FOOTER.size]
    if FOOTER.unpack_from(data, len(data)-FOOTER.size) != (b"RWSDONE\0", N, fnv64(samples)):
        raise ValueError("missing or corrupt terminal count/checksum")
    previous_end = 0
    delivery, post = [], []
    for i, (seq, start, reply, get, wparam, lparam) in enumerate(ROW.iter_unpack(samples)):
        if seq != WARMUP + i or wparam != seq+1 or lparam != (-(17*seq+9) & MASK64):
            raise ValueError(f"invalid sequence/payload in sample {i}")
        if not (0 < start >= previous_end and start <= reply and start <= get):
            raise ValueError(f"impossible QPC order in sample {i}")
        # The receiver may return before the sender receives its API reply.
        # The next sample, however, starts only after both completed.
        previous_end = max(reply, get)
        if previous_end - start > 45 * freq:
            raise ValueError(f"sample {i} survived its hard watchdog")
        delivery.append((get-start) * 10**9 // freq)
        post.append((reply-start) * 10**9 // freq)
    return freq, {"post_to_get": delivery, "post_api": post}


def validate_log(raw, side):
    seen = []
    reaped = []
    for line in raw.splitlines():
        if side == "rustos":
            line = line.removeprefix("user-debug payload=").removesuffix(r"\n")
        if line.startswith("winmsg:"):
            seen.append(line)
        if side == "rustos" and line.startswith("runtimed: reaped child ") and f"desktop_id={APP} " in line:
            reaped.append(line)
    if seen != [START, DONE]:
        raise ValueError("expected one ordered begin+done without failures or duplicate runs")
    if side == "rustos" and (len(reaped) != 1 or not REAP.fullmatch(reaped[0])):
        raise ValueError("expected exact zero exit of the one RustOS probe child")


def read_run(directory, side):
    if (directory / "exit").read_text().strip() != "0":
        raise ValueError("runner exit status was nonzero")
    sha = (directory / "pe.sha256").read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError("missing exact lowercase PE SHA-256")
    validate_log((directory / "app.log").read_text(errors="replace"), side)
    freq, samples = validate_trace((directory / "winmsg.trace").read_bytes())
    return sha, freq, samples


def stat(values):
    values = sorted(values)
    return tuple(values[(q*len(values)+99)//100-1] for q in (50, 99, 100))


def micros(x):
    return f"{x / 1000:.3f}"


def print_run(run, label):
    sha, freq, samples = run
    print(f"{label}: n={N}, warmup={WARMUP}, QPC={freq} Hz, PE={sha}")
    metrics = {}
    for key, values in samples.items():
        metrics[key] = stat(values)
        p50, p99, largest = map(micros, metrics[key])
        print(f"  {key:12s} p50={p50} p99={p99} max={largest} µs")
    return metrics


def compare(rustos, wine):
    if rustos[0] != wine[0]:
        raise ValueError("refusing to compare different PE executables")
    r = print_run(rustos, "RustOS guest")
    w = print_run(wine, "Linux host Wine")
    rp, wp = r["post_to_get"][1], w["post_to_get"][1]
    if wp:
        print(f"post_to_get p99 RustOS/Wine: {rp / wp:.2f}x; delta {micros(rp-wp)} µs")
    else:
        print("Wine p99 is below QPC resolution; no ratio reported")
    if wp and rp >= 2 * wp and rp - wp >= 50_000:
        print("Gate: profile the USER path before changing policy (>=2x and >=50 µs p99 gap).")
    else:
        print("Gate: no primary p99 optimization trigger in this pair.")
    print("Guest-vs-host comparison includes virtualization/scheduling differences.")
    return r, w


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    single = modes.add_parser("check")
    single.add_argument("side", choices=("wine", "rustos"))
    single.add_argument("directory", type=Path)
    paired = modes.add_parser("compare")
    paired.add_argument("--rustos", required=True, type=Path)
    paired.add_argument("--wine", required=True, type=Path)
    args = cli.parse_args()
    try:
        if args.mode == "check":
            print_run(read_run(args.directory, args.side), args.side)
        else:
            compare(read_run(args.rustos, "rustos"), read_run(args.wine, "wine"))
    except (OSError, ValueError) as exc:
        cli.error(str(exc))


if __name__ == "__main__":
    main()
