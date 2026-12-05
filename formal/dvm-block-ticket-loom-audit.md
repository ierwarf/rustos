# DVM block ticket Loom audit

`dvm_block_ticket_cancel_completion_reuse` compiles the production ticket child
and the real `driver-domain-protocol` validation. Two actors serialize a cancel
and an already-decoded, matching completion under a Loom mutex standing in for
`STATE`. A tracked Loom cell represents one slot's byte; after both actors join,
the harness installs a successor, rejects the old request ID and wrong epoch or
slot, accepts the successor's completion, copies its tracked byte through the
production `poll_with_copy` transition, and finishes it. The callback replaces
only the aperture copy, not ticket checks. The completion acceptance helper is
called only after the actual protocol matcher succeeds; a mismatching request ID
is also rejected. Production drain separately revokes on a mismatch.

This is a conditional custody test, not a proof of the hardware shared-memory
protocol. The device actor takes the model mutex, unlike the real peer. The
model assumes valid signed header, admission, request publication, exact
completion decoding, cursor ordering and correct external device behavior;
`drain_completions` is a no-op in the shim, and modeled successor admission is
explicit. No MMIO, IRQ, DMA, revocation, scheduler, cache-coherency or true
release/acquire publication is exercised. The aperture pointer copy itself is
not Loom-instrumented; the tracked callback stands in for that memory access.

Production anchors: `check_live_flags` validates immutable geometry/signature
and readiness; `submit_with_fault_decision` checks epoch, cursor and free slot;
`drain_completions` checks cursor, decoding, slot, pending, duplicate, and
`completion_matches` before accepting, then releases a cancelled slot; ticket
methods in `ticket.rs` check epoch/slot/request and completed state before
collect or reclaim. `poll_with_copy` checks status, read length and completion
before copying. Both production and modeled ticket transitions assume STATE
serialization; matching the request's generation follows from validated
admission and the current geometry. The native aperture test remains necessary.

Observed: focused Loom test passed; a temporary mutation removing the cancel
request-ID check failed at the stale-cancel assertion and was restored; the
native `request_and_completion_bind_exact_slot_epoch_and_durability` test passed.
The proof registry checker passed. Initial test attempts exposed a source include
inner-doc issue and a missing required feature/signature in the model header;
both were corrected. Existing unrelated proof-crate private-interface warnings
remain. No Shuttle, real DVM, hardware, or full formal gate was run.
