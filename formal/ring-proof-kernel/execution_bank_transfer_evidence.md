# Execution-bank transfer evidence

The production bank role transition is extracted to `bank_transfer.rs` and
instantiated by `banks.rs` with the real `ExecutionPermit` codec. The dual-backend
`actual_bank_transfer_retains_permits_until_admitted_ack` executes that transition
and the production turn phase with modeled counted, opaque permits. It checks
changed-return Current and Outgoing roles and release after an admitted consumer.
The Loom-only `actual_bank_outgoing_guards_tracked_image` runs the actual bank
transfer while a modeled outgoing permit protects a Loom-tracked non-atomic
image read against a zero-count reclaim write. The model excludes fresh old-slot
admissions and count resurrection. The reference count and codec are model
resources, not the actual task-table identity, permit drop/reap, or image.

Both threads representing the producer and consumer are stand-ins for successive
same-CPU actors. Exclusive same-CPU IRQ masking, actual hardware RSP arrival,
assembly ACK, and the actual `CpuDispatchTurn`/`CpuRspCommit` control flow are
not established. In particular, the non-atomic `TurnCell` parked, activation,
placement and RSP-handoff payloads in `dispatch_turn.rs` remain unproved by
these witnesses. Their accesses are currently embedded in the larger turn and
commit methods with distinct resource lifetimes; extracting only a modeled
atomic stand-in would assume away the synchronization invariant. A sound next
step must extract those actual payload access/ownership transitions, substitute
tracked cells while preserving the full access lifetime, and compose them with
the real phase and bank transfer. No hardware validation was run.

Native bank tests exercise the real permit and identity fixtures separately;
they do not bridge the above concurrency or hardware boundaries.
