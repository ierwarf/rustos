# Futex leaf scalability

The same dynamically linked ELF is used in an idle Linux and RustOS guest,
with the same Cloud Hypervisor, requested CPUs and exact Linux PID1 and app
affinity proof. This does not measure physical hardware, futex handoff,
or user mutex throughput.

- `empty`: one direct private FUTEX_WAKE on a valid word with no waiter,
  returning zero.
- `mismatch`: one direct private FUTEX_WAIT on a valid zero-value word
  with an expected value of one, returning EAGAIN; its 20 ms timeout
  bounds an erroneous block and is included in the syscall arguments.

Four colocated threads pinned to four distinct guest CPUs use independent
cache-line-separated words, one application address space, and a shared
start gate outside the timer. The one-worker baseline uses the same CPU as
one of the four workers. Each case does 64 warmups and 2048 measured calls
per worker. The host rejects bad return values, CPU placement, incomplete
output, missing application exit, or insufficient intersecting timed
interval. Quantiles include complete wall time for each syscall, including
scheduler descheduling, but not thread startup. A four-worker regression
does not by itself distinguish the common address-space lock from the
futex table lock, scheduler placement, or host noise.

```sh
PERF_GAP_PROBE=futex-leaf PERF_GAP_LINUX_KERNEL=/absolute/path/to/x2apic/bzImage \
  bash tools/bench/run-perf-gap.sh build/futex-8v SIGNED_IMAGE OS_SEED 3 8
```

Use the common benchmark lock if other builds are running. No signed image or
original writable disk is modified.

Version 2 divides each phase into eight 256-call blocks and synchronizes
the lanes outside each block's timestamps. Every call still contributes
to percentiles and maximum. For four workers, the parser requires at
least 1024 calls enclosed in all-worker overlap, across at least four
nonempty overlap blocks. Never pool versions 1 and 2.
