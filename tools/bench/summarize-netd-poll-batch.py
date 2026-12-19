#!/usr/bin/env python3
"""Validate a probe/FAT transcript or the independent Linux serial log."""
import argparse
from pathlib import Path
import re
import sys

PREFIX = "pollbatch: "
SIZES = [2, 16, 64, 512]
EXPECTED = [(kind, size) for kind in ("latched", "empty") for size in SIZES]
FIELDS = r"name=(?P<name>[a-z0-9-]+) arg0=(?P<a>0x[0-9a-f]+) arg1=(?P<b>0x[0-9a-f]+) pid=(?P<pid>\d+) tid=(?P<tid>\d+)"

def record(line):
    kind, _, rest = line.partition(" ")
    fields = {}
    for pair in rest.split():
        key, sep, value = pair.partition("=")
        if not sep or not key or not value or key in fields:
            raise ValueError(f"bad {kind} field: {pair}")
        fields[key] = value
    return kind, fields

def integer(row, key):
    try:
        value = int(row[key], 10)
        if value >= 0:
            return value
    except (ValueError, KeyError):
        pass
    raise ValueError(f"missing or malformed {key}")

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def validate(transcript, cpus, require_linux_child):
    if require_linux_child:
        for marker in ("gap-linux: affinity-cpus=4", "gap-linux: loopback-ready=1",
                       "gap-linux: child-status=0"):
            require(transcript.splitlines().count(marker) == 1, f"missing/duplicate Linux PID1 marker: {marker}")
    records = [line[len(PREFIX):] for line in transcript.splitlines() if line.startswith(PREFIX)]
    require(len(records) == 12, f"expected twelve probe records, got {len(records)}")
    kind, begin = record(records[0])
    require(kind == "begin" and integer(begin, "v") == 1, "bad BEGIN")
    require(integer(begin, "pid") > 0 and integer(begin, "planned_shards") == 4, "bad PID/shard contract")
    require(integer(begin, "sockets") == 16 and integer(begin, "samples") == 1024 and
            integer(begin, "warmup") == 32, "different fixture dimensions")
    if cpus:
        require(integer(begin, "online") == cpus, f"guest did not report {cpus} CPUs")
    ports = records[1].split()
    require(ports[0] == "ports" and len(ports) == 17, "incomplete port schedule")
    def port_shard(port):
        h = 0xcbf29ce484222325
        for b in port.to_bytes(2, "big"):
            h = ((h ^ b) * 0x100000001b3) & (2**64 - 1)
        return h % 3 + 1

    next_port = 23000
    for i, pair in enumerate(ports[1:]):
        expected_shard = i % 3 + 1
        while next_port < 24000 and port_shard(next_port) != expected_shard:
            next_port += 1
        require(next_port < 24000 and pair == f"{next_port}:{expected_shard}",
                "wrong fixed bind-port/shard fixture")
        next_port += 1
    results = []
    for line, (case, count) in zip(records[2:10], EXPECTED, strict=True):
        kind, fields = record(line)
        require(kind == f"case={case}" and integer(fields, "entries") == count,
                f"case order changed: {line}")
        expected = sum(i % 2 == 0 or i % 4 == 1 for i in range(count)) if case == "latched" else 0
        require(integer(fields, "expect_ready") == expected, f"wrong fixture for {case}/{count}")
        require(integer(fields, "n") == 1024, f"missing samples: {line}")
        require(not any(integer(fields, k) for k in ("warm_fail", "errors", "timeouts", "wrong")),
                f"semantic failure retained in raw log: {line}")
        times = [integer(fields, k) for k in ("p50_ns", "p95_ns", "p99_ns", "max_ns")]
        require(0 < times[0] and times == sorted(times) and integer(fields, "ge_1ms") <= 1024,
                f"bad distribution: {line}")
        results.append(line)
    kind, fields = record(records[10])
    require(kind == "timeout-check" and integer(fields, "entries") == 16 and
            integer(fields, "timeout_ms") == 8 and integer(fields, "elapsed_ns") >= 7_500_000 and
            integer(fields, "ok") == 1 and not any(integer(fields, k) for k in ("rc", "errno", "revents")),
            f"bad timeout result: {records[10]}")
    kind, end = record(records[11])
    require(kind == "end" and integer(end, "v") == 1 and integer(end, "ok") == 1, "missing successful END")
    return begin, results, records[10]

def expiry_list(path, pid):
    by_cap = {}
    for row in path.read_text(errors="replace").splitlines():
        if "milestone-begin " not in row or " milestone-end" not in row:
            continue
        match = re.search(FIELDS, row)
        if not match or int(match["pid"]) != pid or int(match["tid"]) != pid:
            continue
        name, cap, arg = match["name"], int(match["a"], 16), int(match["b"], 16)
        if name not in ("ipc-expired-netd-op", "ipc-reply-expiry-endpoint", "ipc-service-reply-timeout"):
            continue
        by_cap.setdefault(cap, {})[name] = arg
    matches = sorted((cap, fields.get("ipc-reply-expiry-endpoint"),
                      fields.get("ipc-service-reply-timeout")) for cap, fields in by_cap.items()
                     if fields.get("ipc-expired-netd-op") == 0x8006)
    for cap, endpoint, timeout in matches:
        end = f"0x{endpoint:x}" if endpoint is not None else "unsampled"
        rail = f"{timeout >> 32}ms errno={timeout & 0xffffffff}" if timeout is not None else "unsampled"
        print(f"existing-expiry-evidence op=0x8006 caller={pid} reply=0x{cap:x} endpoint={end} rail={rail}")
    print(f"sampled_POLL_BATCH_expiries={len(matches)} (not total requests; zero does not disprove path)")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("transcript", type=Path)
    ap.add_argument("--cpus", type=int, choices=(0, 4), default=4,
                    help="4 for paired guests; 0 accepts any CPU count for native smoke only")
    ap.add_argument("--linux-child", action="store_true", help="require independent Linux PID1 child success")
    ap.add_argument("--diagnostics", type=Path, help="optional RustOS debugcon with pre-existing IPC phase profile")
    args = ap.parse_args()
    raw = args.transcript.read_text(errors="replace")
    try:
        begin, cases, timeout = validate(raw, args.cpus, args.linux_child)
    except (ValueError, KeyError) as error:
        print(f"FAIL {args.transcript}: {error}", file=sys.stderr)
        if args.diagnostics and args.diagnostics.is_file():
            match = re.search(r"^pollbatch: begin v=1 pid=(\d+) ", raw, re.MULTILINE)
            if match:
                expiry_list(args.diagnostics, int(match[1]))
        return 1
    print(f"PASS {args.transcript} pid={begin['pid']} cpus={begin['online']}")
    for case in cases:
        print(case)
    print(timeout)
    if args.diagnostics and args.diagnostics.is_file():
        expiry_list(args.diagnostics, int(begin["pid"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
