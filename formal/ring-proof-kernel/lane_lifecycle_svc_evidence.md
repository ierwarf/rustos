# Lifecycle services bounded witness

`lifecycle-loader-custody` runs the production `rootd` mailbox methods with
its spin mutex replaced by each scheduler's mutex (and visibility widened for
the harness). Two submitters race, then two workers race to take the admitted
job; exactly one of each wins, the accepted payload is preserved, a premature
or duplicate completion is refused, and the terminal result must be consumed
before reuse. `lifecycle-loader-completion-take` races result consumption
against completion and checks that the result is delivered exactly once across
the racing and subsequent take. The actual slot is inside the model mutex;
this is not a separate copy of its state machine. Loom uses the repository's preemption bound 3;
Shuttle uses 3000 randomized schedules. This is not a progress proof, a model of
spin-lock implementation, notification delivery, worker failure, actual loader
execution or generation-tagged recovery from a failed/restarted worker.
No counterexample was observed and no production fix was made.

Coverage and remaining needs for the assigned files (no direct new witness
unless explicitly stated):

- `services/rootd/src/loader_transaction.rs`: bounded mailbox witness above;
  `run`, notification delivery and failure recovery remain outside it.
- `services/inputd/src/main.rs`: queue handoff, readiness and real DVM ingress
  not covered by this witness; kernel input wake primitives have separate
  registered proofs, not an end-to-end service proof.
- `services/initd/src/child_events.rs`: queue publication, epochs, futex and
  real wait4 integration require a production-seam witness.
- `services/initd/src/supervision_watch.rs`: changed flag, notification and
  resubscription/reconciliation require an integration witness.
- `services/syscalld/src/fork_lane.rs`: queue permits, FIFO custody and reply (retired `procd`)
  ownership need a witness of the actual queue and consumers.
- `services/pagerd/src/main.rs`: pager service dispatch and reply/cancel need
  end-to-end evidence; kernel pager-fault proofs are not service proofs.
- `services/syscalld/src/file_map.rs`: dispatch/lease and reply-cap integration
  remain; separately registered `p2_slow_lane` proves its lower-level lane.
- `services/syscalld/src/linux_policy.rs`: file-map commit and process-lease
  lifecycle remain unmodelled here.
- `services/runtimed/src/wake.rs`: queued channel publication, kernel latch and
  backstop require integration evidence.
- `services/runtimed/src/launch_worker.rs`: progress/ack, cancel custody and
  worker failure require an actual worker/channel witness.
- `services/runtimed/src/exit_watch.rs`: exact-generation settlement and
  enrollment versus kernel TAKE require a production-seam witness.
- `services/runtimed/src/spawn.rs`: launch/cancel/retirement ordering and
  ownership remain unmodelled here.
- `services/runtimed/src/session_accounting.rs`: ambiguous charge, canonical
  tombstone replay and deferred-release wake require an integration witness.

Run the focused tests with `--test-threads=1`: a parallel run reported
repeated Shuttle `ExecutionState ... NotSet` and `Task failed` diagnostics
while returning exit status zero; its result is not used as evidence. The
serial run completed both tools' tests without those diagnostics. Existing
unrelated `private_interfaces` warnings were emitted by the proof crate.

The baseline proof crate needed the parent-provided `baseline-irq-shim.patch`
to compile; that unrelated shared shim change is for parent deduplication.
