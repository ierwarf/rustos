# Scheduler identity bounded evidence

`turn_publishes_outgoing_bank_until_ack` runs the production `TurnPhase` and
execution-unit `bank_take`/`bank_put` operations under Loom and Shuttle. A
single modeled CPU producer installs an outgoing and incoming bank and a
relaxed atomic stand-in for the sealed payload; a one-shot modeled post-RSP
consumer either refuses early or acquires the published phase, checks the
payload and banks, drains outgoing, and reopens. A subsequent turn observes
that drain. Loom explores with the shared preemption bound 3; Shuttle uses the
shared randomized 3000 schedules. The atomic stand-in is tracked, but is not
TurnCell's `UnsafeCell` or a real RAII resource. Producer and consumer are
modeled as threads only to explore publication; real bank mutation requires
same-CPU IRQ exclusion. RSP arrival is assumed, not checked or executed.

Coverage and remaining boundaries by file:

* `current_identity.rs`: identity writer, binding and lifecycle interactions are
  not executed here; exact identity and slot reuse require integration evidence.
* `current_identity/execution/banks.rs`: bank word operations are production
  units operations, but `Banks::publish`, RAII permits, admission, paired swaps
  and real CPU ownership are not executed.
* `current_identity/exec_intent.rs`: no new evidence; credential generation,
  cancellation and image effects require actual transaction integration.
* `cpu_local/dispatch_turn.rs`: production phase edges and an atomic stand-in
  payload are exercised, not its real parked/activation/placement/RSP cells,
  cleanup guards, architecture paths or IRQ exclusion. Existing phase admission
  and claim-announcement witnesses remain separate.
* `scheduler/stack_resources/cpu_leases.rs`: no real stack pin or bank is run;
  the analogous execution bank operations cannot establish stack lifetime.
* `scheduler/stack_resources/frame_access.rs` and `frame_readers.rs`: existing
  `frame_reader_bytes_are_never_written_by_a_claim` tracks Loom bytes with the
  production frame counter and a model resource leaf; neither full resource
  access implementation nor stack pin/reclaim is covered. Shuttle does not run
  that tracked-byte witness.
* `scheduler/retirement_cleanup/executor.rs`: no new executor or fence evidence;
  actual identity/resource/terminal leaf composition and completion need further
  integration tests.
* `scheduler/rsp_handoff.rs`: arrival geometry and both real banks are not
  exercised; no assertion here demonstrates assembly switched RSP or delivered
  the ACK. Native modeled RSP is likewise not hardware evidence.
* `current_identity/cohort.rs`: existing cohort-word begin/release witnesses do
  not execute member identity locking, rollback or full cohort effects.
* `scheduler/reaper.rs`: candidate summary scanning, reclaim and physical
  stack deallocation are not exercised by this witness.
* `scheduler/terminal_publication.rs`: producer/terminal policy witnesses are
  separate; this test does not exercise guarded publication, quiescence, or
  reaper interaction.

No implementation counterexample or production fix was produced. The shared
baseline shim models `irq_safe` as its host branch; it does not model IRQs.
