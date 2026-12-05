# Device-buffer custody witness

`device-buffer-custody-race` executes the registered `device_buffer.rs` pool,
capability, mapping admission and drop, revoke, provider-retired, reclaim and
allocation transitions under Loom and Shuttle. The pool is externally serialized
by a model mutex. One thread attempts mapping admission and accesses a payload
while its real `BufferMappingHold` is live; the other revokes, supplies a
modeled provider-retired acknowledgement, and tries to scrub and reuse. Loom's
payload is a tracked `UnsafeCell`, so an unordered overlapping scrub and mapping
access is a failure; Shuttle's payload is mutex-protected and does not establish
that non-atomic-access property. Both check quarantine on failed reclamation,
eventual reuse after joins, and rejection of the old allocation identity. Loom
uses preemption bound 3; Shuttle samples 3000 schedules.

The model uses backend Arc/atomics, replaces fallible allocation with infallible
model allocation, and stubs accounting and teardown wake. Provider ACK, unmap
completion, TLB invalidation and scrub are *actions supplied by the harness*,
not verified hardware or production broker actions. The witness does not run
`devmgrd`'s worker, the broker's exact service-epoch/sequence ACK validation,
grant/pin plumbing, PTE updates, shootdown, DMA fences, or the real scrub. In
particular it does not establish that the correct provider response triggers
`provider_retired` or that a real mapping hold is dropped only after its TLB
shootdown. Those require a production-source broker-to-pool witness and platform
validation. No production files were extracted; existing source-conformance
tests and mutants need no retargeting for this batch.
