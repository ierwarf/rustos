# Pager first-touch burst

This benchmark measures 4,096 distinct first-write user faults, not worker
wake, fault service timing, memory reclaim, or read-first zero-page behavior.
The sparse 4 KiB arm has alternating inaccessible guard pages and an exact
mincore residency check before timing. The sequential arm preserves each
guest's default coalescing policy. Both verify zero-fill and exact writable
bytes, then repeat one resident sweep. Setup and warm controls are separate.
p50/p95/p99/max and counts at or above 50 us and 1 ms are per run; don't
subtract warm p99 or mix those distributions. Do not force host pressure.

Use a disposable scratch disk and the same signed image/libraries for the
matching Linux baseline. Use short output paths (KVM Unix socket limit).

```sh
PERF_GAP_PROBE=pager-first-touch HOLD=22 bash tools/bench/run-perf-gap.sh \
    build/pf1 "$SIGNED" "$SEED" 3 1
python3 tools/bench/summarize-pager-first-touch.py build/pf1 1
```

Repeat separately under 8 vCPUs. Check actual guest CPU affinity, not just
the launched count. The default Linux Cloud Hypervisor path can expose one CPU
with the current DVM kernel. Use `PERF_GAP_LINUX_VMM=qemu` for an independently
verified Linux SMP baseline and disclose the VMM difference. A clock overhead and VM scheduling difference
remain in single-store intervals, so report the separate resident control.
The benchmark does not synchronize a physical reserve-drain event or trigger
OOM. Reserve-empty diagnostics can corroborate a fault path, but do not
alone isolate refill/producer latency.
