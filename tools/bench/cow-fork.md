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
SMP comparison kernel. Do not mix measurement revisions.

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

Fork currently uses the other thread's scheduler run-intent snapshot to
infer whether the fork response is still wanted. That snapshot is also
used for procfs status; a runnable thread can still own a pending reply,
for example before it commits a block or after an unrelated wake. A
runnable check therefore cannot replace exact transport authority.
Removing the check or widening the deadline would also miss the real
cancellation case.

The follow-up should bind the already existing procd reply capability to
the exact calling thread, process generation and receiver. Child activation
and endpoint cancellation need one authoritative ordering: cancellation
first leaves no runnable child; activation first settles a terminal result
or performs the established rollback. Cover an executor beating the
caller's first park, unrelated wakes, reply expiry, capability replacement
and vfork's shared-address-space handoff separately. This is not part of
the COW frame allocator experiment.

