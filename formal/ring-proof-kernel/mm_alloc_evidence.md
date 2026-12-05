# MM allocator lane evidence and boundaries

`mm-alloc-exec-payload` runs the production `Refs` and `Queue` transitions
with a harness node and two existing physical references. One holder writes a
payload, the owner seals and releases, and a cold consumer races the last
release and queue push. Exactly one drain observes the written value. Loom
tracks the whole payload access with its `UnsafeCell`; Shuttle's ordinary
`UnsafeCell` checks scheduler custody/value only, not a data-race detector or
weak-memory model. Loom uses the existing preemption bound 3; Shuttle uses
3,000 randomized schedules. A late drain can follow thread joins; the racing
drain is the case exercising publication without those joins. This does not
model the production `Root` allocation, actual payload destructor, HAL root
inactivation, page tables, or TLB shootdown.

Coverage inventory (existing proofs described here were not rerun in this lane):

- `address_space/execution_lifetime.rs`: existing MM execution refs/activation
  and queue proofs, and native Root tests; new payload handoff as above. Actual
  Root/activation/backing and hardware teardown integration remain open.
- `kernel_stack.rs`: native geometry tests, no new concurrency witness. Slot
  reuse versus live faults, emergency-frame custody, PTE mutation and TLB
  shootdown need an actual-source hardware-aware witness.
- `phys/frame_cache.rs`, `phys.rs`: existing native cache lifecycle/stress
  tests and physical-frame-lifecycle model; MM2 free-index tests cover only
  central index queries, not cache/central ownership. No new cache witness;
  tracked real locks/bitmap and cross-CPU drains remain needed.
- `heap.rs`: MM2 tests the extracted tracker sequentially; it does not test
  real magazine/buddy concurrent custody. No new heap witness.
- `frame_capability.rs`: existing MM/MM2 grant and reserve tests exercise the
  extracted production registry, not zeroing, refill allocator, frame contents,
  or full PTE publication; no new grant witness.
- `address_space/huge.rs`: MM2 proves pager geometry, not huge-leaf CAS,
  rollback or shootdown. `atomic_user.rs`: retained mapping and user atomic
  hardware integration are not covered here. `retirement.rs`: inactive-root,
  ledger walk and shootdown are not covered by the new queue witness.
  `eof_guard.rs`: guard PTE/fault races and mapping locks are not covered.
  `kernel_vm.rs`: kernel page-table mapping and hardware behavior are not
  covered. No new witnesses were added to these inspected boundaries.

The production queue uses raw pointers; the harness only dereferences while
holding a reference or during drain, and assigns one owner and one writer. It
is not a proof for arbitrary misuse of its unsafe `push` contract. No new
implementation defect was corroborated or fixed in this lane.
