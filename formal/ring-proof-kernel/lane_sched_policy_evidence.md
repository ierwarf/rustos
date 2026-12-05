# Scheduler policy bounded evidence

`sched-policy-lazy-shared-dirty` runs the production `lazy_protocol.rs` reserve,
dirty bitmap and settle operations in Loom and Shuttle. One writer reserves two
distinct donors in the same L1 word while a second thread settles under a model
ledger mutex. After both finish, one final settle must produce each exact
(slot, donor ID) once, leave both edge states idle and the dirty root clear.
The production edge payload accesses are instrumented atomics. The sink and
mutex are models, not the task table or real ledger. This does not cover two
concurrent operations on the same donor, bind/release, token publication, failed
ledger insertion or task-slot reuse. Existing `lfe-*` witnesses separately
cover one edge's bind/release and a multi-level dirty bitmap; they are not rerun
as part of this new witness. Loom's common runner bounds preemptions at 3;
Shuttle samples 3000 schedules. Neither proves all production executions.

## Boundaries and remaining work by source

- `scheduler/donation_ledger/lazy.rs`: production protocol core is covered as
  above, but `ReceiverToken`, task lookup, ledger fallback and lifecycle coupling
  are not. The receiver's three actual words need a joint publication/withdrawal
  witness with valid production writer ownership.
- `scheduler/execution_interval.rs`: existing native source tests cover captured
  funding and once-consumption projections, not a Loom/Shuttle funding-pin
  transfer across claim, forwarding, settlement and terminal teardown. Those
  need the actual CPU-local bank and pin ownership represented together; a
  duplicated mutex model would not establish that contract.
- `scheduler/dispatch_priority.rs`: existing native tests cover phase exclusion
  and abandonment; they do not prove the actual phase under Loom/Shuttle, nor
  physical Current publication/IRQ/RSP. A source-retargeted phase witness with
  tracked publication payload and original turn custody remains needed.
- `process_placement/root_membership.rs` and `process_placement.rs`: existing
  native tests exercise parts of constructor and placement lifecycles, but this
  batch does not test actual reservation/publish/slot ACK against census,
  terminal or placement change. A joint witness needs actual Class54 spawn seal,
  Class55 placement state, process pin and scheduler publication receipt; a
  scalar-key mutex surrogate cannot prove their non-Copy custody.
- `process_table/spawn.rs`: existing native reservation test is not concurrent
  evidence for root seal, visibility pin and slot ACK integration.
- `scheduler/scheduling_context.rs`: native accounting tests do not establish
  cross-CPU funding pin transfer or interaction with context/domain retirement.
- `scheduler/runqueue/weight.rs`: per-generation write/clear relies on run-owner
  and lifecycle ordering; this batch does not cover weight visibility or reuse.
- `scheduler/runqueue/conservation.rs`: diagnostic snapshots and delayed gap
  confirmation are not a proof of queue conservation, timely reporting or IRQ
  delivery; no new witness here.

No production defect was established and no production invariant was changed.
The proof crate at the baseline needs the separately supplied `irq_safe` shim to
compile; it was applied for this test and removed afterwards for parent-owned
integration. Existing generated-source private-interface warnings remain.
