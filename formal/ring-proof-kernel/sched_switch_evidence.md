# Scheduler switch proof boundary

The two `sched-switch-*` witnesses run the registered production `pair/control.rs`
under both Loom and Shuttle. They cover refusal of an old-partner post while
switching, old-identity rejection after replacement, successor wake capture,
and restoration of the old partner after cancellation. The owner is quiescent
while the remote post runs: these are transition-boundary witnesses, **not**
concurrent warm-switch proofs. Existing `lfd-pair-*` Loom witnesses cover the
remote post racing switch/break and stale-generation reformation, bounded by
`loom_run`'s preemption bound. Shuttle 0.9.1's `fetch_update` closure is not
atomic across the identity loads, so that race cannot soundly be checked by
running this transition there. Shuttle also treats weaker atomic orderings as
SeqCst. Neither backend here checks a tracked PairImage payload.

Remaining per requested file:

- `ipc_lane.rs`: no new witness for donation, fallback or committed switch;
  actual architecture/RSP and interrupt-exclusion assumptions remain unmodelled.
- `pair.rs`: `PairControl` boundaries above and existing Loom control races do
  not exercise actual `PairImage`, stack pin, execution permit, placement grant,
  or their CPU-bank moves. Those need an integrated custody harness.
- `outgoing_image.rs`: no new freeze/retire witness; qualification under the
  resource exclusion and mutation sites remain to be modelled with real payload.
- `runqueue/simd_tls.rs`: no new payload witness. Production's relaxed busy
  assertion is not a lock: safety depends on Current/Prepared bank custody and
  local IRQ exclusion, including direct lane accesses that bypass the guard.
  A tracked-cell harness must include those actual custody transitions.
- `runqueue/ipc_handoff.rs`: no new proof of mailbox/FIFO enqueue duty or
  rollback; existing scheduler ownership witnesses cover narrower owner races.
- `runqueue/claim.rs`: no new proof of claim admission, frame/placement/funding
  custody or its failure path.
- `sync_handoff.rs` and `handoff_queue.rs`: no new FIFO or retirement proof;
  native and existing model evidence cited in their contracts is separate.

No counterexample or production fix arose from these witnesses. No KVM, native
scheduler suite, physical stack, IRQ, SIMD register or hardware return was run.
The test build requires the separately supplied baseline irq-safe shim patch;
its inclusion here is for validation and must be deduplicated on integration.
Run tests serially: a parallel run reported Shuttle `ExecutionState NotSet`
messages despite all tests passing; the serial run had no such messages.
