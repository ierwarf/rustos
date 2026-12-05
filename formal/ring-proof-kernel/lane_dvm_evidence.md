# DVM block waiter evidence and boundaries

The block broker arms a scheduler wait, registers its task, and rechecks the
condition before committing sleep. The IRQ publishes its hint before sweeping
registrations. Loom found that the old Acquire/Release operations permit the
recheck to miss the hint while the sweep misses the registration, including a
newly published chunk. A timeout eventually wakes this caller, but does not
make the progress notification correct. The table now fences after successful
registration and before every sweep, pairing event publication with the
subsequent readiness recheck. The proof uses the production table and an IRQ
hint; scheduler wake is a modelled flag. Chunk geometry is reduced to two slots
in one chunk. Loom explores with a three-preemption bound; Shuttle
uses 3000 random schedules. The custody test starts with a published chunk;
a concurrent fresh-chunk growth variant exceeded Loom's branch limit when the
publishing task was descheduled, so allocation progress is not proved. Real
MSI-X delivery, Linux relay and DMA memory ordering are not modelled.

Scope of reviewed source paths and remaining evidence:

- `input/dvm_ring.rs`: existing input arm-generation/store-buffering proofs and
  transport lifecycle witnesses cover primitives, not full broker claim versus
  withdraw, unmap and reinstall. Physical aperture and IRQ remain unproved.
- `io/dvm_block.rs`: the new IRQ/register/recheck witness covers only the hint
  and table handshake; ticket completion, cancellation, slot reuse, installation
  and hardware completion publication still need integration witnesses. Existing
  native block tests cover some sequential ticket paths, not these races.
- `io/dvm_network.rs`: existing doorbell-arm witnesses cover cursor/arm
  ordering; real Linux relay, packet payload and IRQ delivery need independent
  end-to-end evidence.
- `io/dvm_display.rs`: existing lifecycle and wake proofs cover selected words;
  command/slot payload, physical DMA, installation and IRQ integration remain.
- `io/dvm_display/app_buffer.rs` and `app_buffer_event.rs`: app-buffer registry,
  event waiter and scheduler integration remain unmodelled here.
- `io/dvm_display/peer.rs` and `installation.rs`: existing lifecycle witnesses
  cover selected epoch/reset transitions, not the entire peer/install protocol.

`driver-domain-host` input producer issues a SeqCst fence before checking the
wake generation; this source observation and existing abstract handshake are
not proof of Linux relay execution or physical interrupts.
