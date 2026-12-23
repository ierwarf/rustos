# procd SLOW queue custody witness

The witnesses historically compiled `procd`'s slow queue (now retired into `services/syscalld/src/slow_lane.rs` and `services/syscalld/src/fork_lane.rs`) and the real runtime
`ClassLimit` into both model backends. Only the spin mutex is replaced by the
backend mutex: its actual protected ring, `Option<(Job, Permit)>`, and the
request/reply stand-in fields are exercised, not a second queue. The backend
mutex models mutual exclusion and publication; it does not verify spin or IRQ
behavior. The first witness fills a two-slot queue, checks refusal returns the
intact job, races two consumers, checks both intact jobs arrive once, and
checks slot reuse. The second races a producer against a consumer at capacity
one, accounting for either a refused intact job or an accepted job exactly
once and checking reuse. These bounded cases are not a general FIFO proof or a
proof of executor startup, deadline cancellation, reply capability retirement,
IPC delivery, hardware, or progress. Job fields stand in for the real request
and reply capability; they are not real kernel authority. No concurrent access
occurs outside the modeled mutex, so no separate untracked payload is asserted
to be covered.

Remaining assigned scope: initd child exit payload/epoch/futex and supervision
watch reconciliation; procd executor start, expiry and reply/cancellation;
pagerd fault dispatch/cancel and warm startup custody; syscalld file-map and
linux policy commit/lease; inputd DVM ingress and readiness. None is established
by this queue test. The existing child epoch and slow-lane proofs remain lower
layer evidence only. Integrating these seams needs their actual service and
kernel boundaries or explicitly bounded modeled callbacks; no end-to-end
hardware/IPC claim follows from this work.

Focused serial run: both Loom and Shuttle passed both tests (4/4); Loom's
repository preemption bound is 3 and Shuttle uses 3000 randomized schedules.
The native `procd` queue test binary compiled but exited with SIGSEGV before
reporting a result; no native-test success is claimed. A host-capable service
harness is needed before treating that test as evidence.
