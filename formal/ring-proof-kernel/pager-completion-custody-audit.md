# Pager fault completion custody audit (baseline 4dbf4f6b)

The two new tests run the production `PagerFaultTable` reservation, blocking,
dispatch, reply/cancellation claim, and release transitions, retargeted to Loom
and Shuttle by the existing registry. The grant callback installs one synthetic
capability; a model-checked mutex tracks a synthetic frame. A reply claimant
checks the copied capability, rights and pager epoch, then an injected mapper
commits or rolls back. An IRQ-like competing thread claims cancellation and
models frame release. The checks cover mapper success, mapper failure, and a
synthetic invalid-validation result. Exactly one claimant acts, and the slot
is free and the modeled frame has one terminal disposition. Loom uses the
existing preemption bound 3; Shuttle runs 3,000 randomized schedules per case.
Both tests passed. No negative mutation was run.

This is **not** the requested end-to-end production transaction proof. The
mapper, validation, frame disposition, and cancellation cleanup are modeled,
not calls to their production implementations; in particular the model's
cancellation release is an assumption and does not prove that real cancellation
returns a frame. The model does not invoke a scheduler wake, model actual IRQ
exclusion, exercise permission/epoch changes, or prove wake ordering. In
production, `compat::pager::complete_claimed_reply` calls the real grant table,
`with_validated_fault_address_space`, mapper, frame allocator, reserve refill,
slot consume and scheduler wake, plus metrics and fault-around. Those functions
are coupled to separate kernel MM/PS global state, hardware address-space and
scheduler implementations, and non-model atomics; the current host proof crate
only retargets the slot source, not that full dependency closure. Production
`cancel_pager_fault` wakes after `CancelClaimed` but before freeing the slot;
its sole direct caller is executive's `FaultPending` rollback, not an IRQ
cancellation of a dispatched fault. The injected cancellation does not establish
such an IRQ path is reachable. A future integration needs actual production
completion/validation seams and a faithful scheduler/IRQ model before it can
claim the full transaction or verify release and wake edges.

Files: `formal/ring-proof-kernel/src/pager_completion_custody_concurrency.rs`,
`formal/ring-proof-kernel/src/lib.rs`,
`formal/ring-proofs.d/pager-completion-custody.tsv`, and this audit.
Validation: `CARGO_BUILD_JOBS=2 cargo test --offline --manifest-path
formal/ring-proof-kernel/Cargo.toml slot_election_owns_mock_frame_on_map_and_rollback
-- --test-threads=1` passed 2 tests; the existing proof crate emitted four
private-interface warnings. No production files were changed.
