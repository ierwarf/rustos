# Pager/broker focused evidence

`pb-policy-fault-snapshot` runs the production `PublishedAnonymousPolicy`
transitions, with actual instrumented atomic payloads, one initial publication,
one concurrent replacement, and one IRQ-style two-field read. Loom uses the
standard preemption bound 3; Shuttle samples 3000 schedules and treats all
atomic orderings as SeqCst. Full-snapshot reads are checked sequentially before
and after the race, not during it. The singleton and constant-array adaptations
are registered mechanical build rules. Authentication, canonical-policy
validation, writer contention, repeated replacements, and syscall execution
are not covered by this witness.

Before the fix Loom accepted a torn fault policy `(run=4, huge=1)` from initial
`(4,0)` and replacement `(1,1)`; Shuttle passed the defective ordering because
it does not model weak atomics. Release payload stores and Acquire payload loads
make observing any replacement field synchronize the preceding odd sequence
claim with the final sequence check; coherence then forbids accepting the old
sequence. The final even Release still publishes the completed snapshot. No
hardware counterexample or KVM validation is claimed.

## Other requested seams and remaining work

These are coverage pointers, not assertions that the existing proofs were run
in this batch or that abstract models prove integration:

* `kernel/compat/src/pager.rs`: existing `mm-grant-once`, `mm-grant-stale` and
  `lf-pager-*` test grant table and fault-slot transitions, and the
  `pager-frame-grant-lifecycle` model binds the lifecycle. End-to-end grant,
  map failure, cancellation and wake integration remains unproved here.
* `kernel/compat/src/pager_policy.rs`: the new fault-reader race is checked as
  bounded above; full concurrent admission snapshot and production integration
  remain to be explored.
* `kernel/compat/src/user/syscall/linux/stream_tx.rs`: source holds a sealed
  backing in an Arc over copies, marks busy under the registry lock, and uses
  arm/fence/recheck. No new witness covers service replacement, shared payload
  accesses, retirement or the peer's cursor protocol end to end.
* `kernel/compat/src/user/syscall/linux/waitset_broker_ops.rs`: native tests
  cover exact waiter matching and generation; the `userspace-wait-set` model
  addresses abstract check/arm/recheck. No new scheduler/registry integration
  witness is claimed.
* `kernel/ps/src/multitask/pager_vma/rewrite_epoch.rs`: the
  `pager-vma-publication` and `pager-region-agreement` models do not establish
  the actual range rewrite/scan atomic ordering; real slot and page-table
  mutations and generation reuse remain a proof need.
* `kernel/ps/src/user/handles/device_buffer.rs`: `lfb_teardown_gate` covers
  the separate teardown notification protocol (some cases Shuttle only), not
  actual allocation grant/revoke, Arc custody, provider retirement, scrub,
  or TLB completion. Native tests exercise some sequential custody cases.
* `service_ops/futex_thread.rs`: `concurrency-witnesses.tsv` identifies
  compare/wait publication and kernel-generated wake identity witnesses; actual
  physical-key lifetime and scheduler integration need separate examination.
* `service_ops/poll_epoll.rs`: the existing readiness arm witness and wait-set
  model address the abstract lost-wakeup pattern, not every actual provider or
  signal/scheduler interleaving.
* `service_ops/local_fd.rs`: no direct ring-proof source found; local generation
  and object lifetime versus waiter registration need a production witness.
* `service_ops/vfs_socket/netd_refs.rs`: native tests exist; exact provider epoch
  and final-reference retirement versus stream copies need integration proof.
* `ipc_ops/service_ownership.rs`: `stable_endpoint_snapshot_never_admits_a_torn_publication`
  is registered in `concurrency-witnesses.tsv`; binding lease versus consumers
  and restart requires separate integration evidence.
* `offload_ops.rs`: no direct ring-proof source found; actual offload ownership,
  cancellation and stale completion remain to be checked.
* `kernel/ipc-runtime/src/ipc/mod.rs`: registered witnesses cover exact-capacity
  retirement and deferred shared-region quota; `ipc2` mirrors types for virtual
  endpoint proofs, not all service ownership and teardown integrations.

The requested `service_ownership` and `offload_ops` paths are in kernel compat;
`ipc/mod.rs` is in kernel ipc-runtime. This inventory is not a complete audit.
