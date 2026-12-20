# Fork and anonymous copy on write

`PERF_GAP_PROBE=cow-fork` runs the same ELF on both guests. Its parent
is pinned to CPU 1. Revision 4 records the child's first observed CPU,
then always pins it and verifies the exact one-CPU affinity mask before
timing the write sweep. The four metrics are
parent fork return (0), child entry **before** explicit pinning (1),
first child store (2), and full page-strided write sweep (3). Separate
wall/thread-clock values record fork and sweep; a guest thread clock
alone does not rule out host descheduling. A per-iteration pipe
detects a child failure rather than leaving the parent waiting on its
own write end.

The cases cover 4 KiB, 1 MiB and 16 MiB mappings at two residency
levels, with three warmups and 128 measured iterations each. The
parent validates its original bytes after every successful child
wait. The child validates its own bytes after timing. Setup and
teardown are outside the sweep. `summarize-cow-fork.py OUTPUT` requires a
complete matched pair with 8-vCPU Cloud Hypervisor and the explicit
SMP comparison kernel. Do not mix measurement revisions. The runner records
`requested-cpus.txt`, `requested-runs.txt`, `reference-arm.txt` and the MM
image hashes. Run the summarizer on the full output directory, not a selected
boot. Both MM summarizers reject missing or extra exits and compute median
boot p50/p99 and the largest observed maximum, in ns. COW also reconstructs
three quantile rows per fixture from all 128 phase records; first store is
reported only in the summary. Historical folders missing manifests are not
accepted as complete cohorts.

The v1 probe assumed affinity inheritance and did not observe child
placement. In the v3 diagnostic, 590/768 children on RustOS first
appeared off CPU 1; Linux had none off CPU 1. Revision 3 only pinned
children initially observed off CPU 1; an initial CPU 1 does not prove
that the child's affinity mask is restricted to CPU 1. Use v4 for a
fixed-CPU write comparison. One earlier v3 pair measured the
16 MiB resident sweep at RustOS p50/p99/max of
11.174/113.317/132.462 ms versus Linux 5.711/8.368/8.591 ms.
The RustOS sample's first-store p99 was 10.430 µs, so it does not
explain the full sweep tail on its own.

## Distinguish policy refusal from memory pressure

One baseline boot in the later COW allocation experiment returned
ETIMEDOUT from fork after several hundred successful operations. The
kernel reported fork stage 25 with the source TID (early admission,
before the child reservation), and the caller logged refusal source 1
(a policy response, not a timed-out IPC call). Reserve-empty observations
also occurred earlier in the workload, but they do not explain this
particular refusal. Never count the incomplete boot as latency data.

That implementation inferred cancellation from a scheduler run-intent
snapshot. An executor can beat the caller's first park or observe an
unrelated wake. The [fork contract](../../docs/ai/fork-cow-contract.md)
now requires received reply custody plus a one-shot caller transaction;
activation is on the successful receipt path, not in the procd executor.
Stage 25 now means rejected or withdrawn call authority, never simply a
runnable caller. The deadline was not widened.

## Fork handoff companion

Use `PERF_GAP_PROBE=fork-handoff` with the same runner, `3 8`, and
`python3 tools/bench/summarize-fork-handoff.py OUT`. Each boot records 128
returns and waits after three warmups on both leader (CPU 1) and nonleader
(CPU 2). Each child checks its first observed CPU and exact inherited mask
before any repinning, and its parent checks the exit status. `wait` is from
before fork through waitpid, not just the time blocked. Each boot must also
reap 32 vfork exits and 32 vfork execs with distinct statuses. This is a
success-path and scheduling check, not forced cancellation coverage.

