Independent diagnostic, not the original paired TSC suite. Compile once for
both guests, preserve executable/image SHA-256, and run same 8-vCPU topology
under the shared lock. Capture stdout to a guest file. Require exit 0 and
parse only the full 4096-row cohort. No outlier removal or partial acceptance.
Repeat boots for tail stability.

All stamps are raw syscall CLOCK_MONOTONIC from the same guest clock. Never
subtract between guests or against host timestamps. Stamp syscall overhead is
real and unsubtracted, and the added writer stamp changes this diagnostic
fixture. This is for placement localization; cross-OS absolute comparison is
separate and needs matched overhead and host-state controls.

Writer-bracket ends at write's userspace return. Event can return before the
writer: keep signed difference and count negative rows. Do not interpret that
difference as scheduler delay. The before-wait stamp only detects possible
write-before-wait-entry, never proves a committed park.

The integrated `epoll-phase` profile uses the usual private FAT result convention
and exports its rows only after all measurement turns. Compile/run under the
shared benchmark lock. Use an actual SMP Linux comparator and verify both
runner exits and child statuses before interpreting results. This is diagnostic,
not a parked-wait or scheduler-only latency claim.

The separate `epoll-phase-yield` variant crosses same-CPU placement (0 or 1)
with an explicit writer `sched_yield` after the write-return timestamp. It
compares four counterbalanced treatments in each boot. A reduced late
post-return tail would localize the effect of that voluntary yield; it would
not prove a wait had committed, distinguish guest from host scheduling by
itself, or justify introducing an unconditional yield into the kernel.

## Local advisory candidate, not adopted

On three complete Cloud Hypervisor 8-vCPU pairs, the baseline and candidate
booted with identical EFI, early system, services, data and workload ELF. The
only changed runnable artifact was the separately signed nucleus. The candidate
requested a safe point for a freshly queued same-CPU User peer without forcing
selection. For same-vCPU 0 (writer and reader), write-start to epoll-return
p99 was 5.716 ms baseline and 6.033 ms candidate (median of boot p99s);
actual maxima were 8.010 and 9.303 ms. The comparable Linux p99 was 20.459 µs
and its actual maximum was 2.766 ms. Both RustOS variants have multi-ms
queue-publication-to-physical-claim tails. In the baseline, 119 of 137
same-vCPU-0 user samples above 1 ms had a unique matched kernel interval
that occupied most of the delay; all unmatched samples remain in the data.
A published runnable slot is not evidence the target CPU was running in
the host during that interval. No priority change or advisory was adopted.

## Local queue-ordering candidate, not adopted

Three matched B/R/Linux runs (4,096 samples each) tested a newly published
local waiter carrying its existing scheduler recipient pin into a bounded
User ordering hint. Same-CPU write-start to epoll-return p99/max improved
from 4,230/8,004 µs to 11/245 µs on CPU 0, and from 7,461/11,953 µs
to 16/67 µs on CPU 1. A fourth matched run of the same signed images
and probe ELF repeated the same-CPU improvement, but cross-CPU 0→1
p99/max rose from 22/3,992 µs to 280/5,980 µs and 1→0 from 22/122 µs
to 63/4,049 µs. The experiment does not establish the cause of the
cross-CPU change. The candidate was not applied.
