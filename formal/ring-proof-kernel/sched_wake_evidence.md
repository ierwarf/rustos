# Scheduler wake lane: bounded evidence and gaps

`sched-wake-slot-payload-reuse` runs production `SlotFreelist` with one
prepublished slot and two one-shot claimants, each returning a successful
claim. The final payload equals successful claims and the slot drains once.
Loom tracks the whole mutable payload access across reuse, including handoff
ordering. Shuttle uses a relaxed atomic payload because it lacks a tracked
cell; it does not check non-atomic reference lifetimes or weak memory. Neither
witness tests task teardown, multiple slots, tag wrap, or a claimant that does
not return. Existing `lfa-freelist-no-double-owner` checks two-slot custody.

`sched-wake-task-chunk-ensure` races two callers through the production
`ensure_published` allocation, fast-path, CAS and loser-drop transaction at
both directory levels. It checks common winner pointers and allocation/drop
accounting; Loom tracks an initialized non-atomic stand-in task payload through
publication, while Shuttle uses an atomic stand-in. The actual `TaskChunk::boxed`
zeroed allocation, `Task::boxed` initialization, real task fields, growth
notification, reclaim and hardware are not executed. Only one chunk and one
slot are modeled; allocation failures and a separate scanner are not exercised.
A complete proof of real intrusive fields requires modeling their real runqueue
lock ownership and retirement/reuse protocol, not assuming exclusive custody.

File-specific boundaries (existing registered proofs are not new runs here):

- `wake_retry.rs`: existing native queue tests cover selected epoch/refusal
  cases; no new concurrent retry/drain, epoch reuse or CPU-local pending proof.
- `pending_reply.rs`: native same-CPU take test checks matching replier and
  one consumption; stash/settle integration and masked CPU ownership are not
  modeled. No concurrent access is valid without the CPU-local exclusion.
- `task_directory.rs`: native hint and custody tests revalidate identities;
  no new hint writer/reader or slot-reuse model. Hint is not authority.
- `runqueue/affinity_payload.rs`: no new snapshot/admission witness; exact
  binding, identity joins and rehome interactions need integration coverage.
- `process_state_lock.rs`: existing `ps2-state-lock-*` run the actual lock
  word and scheduler wait transitions with modeled queue/park; the SeqCst
  lost-wake pair is Shuttle-only because Loom maps SeqCst too weakly. Full lock,
  IRQ masking and real scheduling are not modeled.
- `task_table.rs`: the two-level witness covers the extracted production ensure
  transaction using stand-in allocations; actual task reset, real chunk growth
  hooks, permanent reader lifetime and retirement are not integrated here.
- `deferred_wake.rs`: native queue/dedup/drain/request tests exist; no new
  actual queue and reschedule/IRQ integration witness.
- `vfork_wait.rs`: prior `ps-vfork-*` and `ps2-vfork-*` cover table generation,
  completion and modeled scheduler wake, not actual wake/IRQ integration.
- `child_wait.rs`: prior `ps-child-waiter-*` cover table enrollment/recheck
  and slot reuse, not actual child-state producer and scheduler integration.
- IRQ queues: prior `ps-irq-pool-queues` and `ps2-irq-pool-payload-race`
  exercise slab custody and Loom-tracked payload respectively, not deferred
  wake's whole service path.

No new production defect was demonstrated. This witness does not establish
retry/drain or exactly-once reply correctness and is not a substitute for those
remaining integration proofs or native/KVM validation.
