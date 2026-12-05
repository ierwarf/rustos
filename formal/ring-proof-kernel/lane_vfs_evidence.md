# VFS ownership audit boundary

The vfs-specific registry runs the extracted, otherwise production snapshot ring
and the existing production snapshot admission in Loom and Shuttle. The ring
witness uses one slot and two windows, races its reader's reuse attempt with
writer and hasher releases, and accesses the real returned slices. Loom tracks a
shadow `UnsafeCell` for the duration of each real slice access; it cannot see
raw slice accesses itself. Shuttle checks the actual payload values but does not
provide Loom's tracked-cell race detection; Shuttle also treats weaker atomic
orderings as SeqCst. This is bounded safety evidence,
not a proof of completion, scheduling, abortion, real I/O, or thread joins.
The admission witness similarly encloses a model job cell's actual access in a
Loom tracked access; it uses production admission transitions but not the real
worker loop or its syscalls.

A separate safe-API defect was found by inspection: a consumer could call
`finish` twice, publishing release of an unconsumed window, and the reader
could then overwrite a slot still borrowed by the other consumer. `finish` now
requires a successful `begin` since the previous finish. The panic regression
checks double finish; this is not an observed production execution.

File coverage and remaining boundaries:

* `bulk_lanes.rs`: existing `bulk-lanes-race` and `p2-bulk-last-chunk-wake`
  cover `bulk_plan` cursor/notification, not JobSlot pointer pin/retire, helper
  stack lifetime, stage tasks, nor actual block transfers.
* `bulk_read_worker.rs`: warm/cold job slots, clone failure, exit-stack assembly
  and actual job custody are not covered by these models.
* `snapshot_pipeline.rs` / `snapshot_ring.rs`: ring reuse and role publication
  are covered only at the small bound above; full run, errors, abort, host
  waiting and joins remain integration work.
* `snapshot_worker.rs`: production admission payload publication is covered;
  worker startup, sessions, move/drop of real jobs and notifications are not.
  In particular, STARTED is set before spawn; a concurrent successful observer
  can admit a job while the spawning caller fails and clears STARTED. Whether
  later traffic always retries needs an integration witness/fix.
* `storage_owner.rs`: existing storage-gate models cover exclusion and a
  modeled compare-and-park, not real `VfsStorage` references or futex syscalls.
* `snapshot_sessions.rs`: native sequential tests cover ownership, cancellation,
  lease expiry and payload disposal; concurrent session/worker integration is
  not covered by the new witnesses.
* `volume_watch.rs`: board locking and startup/reconcile/notify syscalls are not
  covered by these witnesses; asynchronous restart and refusal need integration.
* `clean_cache.rs`: broker bind/retire/supply/dirty custody and inotify flag
  synchronization need kernel/broker integration, not modeled here.
* `block.rs`: endpoint/proof generation, uncertain writes, real I/O and buffer
  lifetime are not covered by the ring witness.
* `state_storage.rs`: its shared path store and plan/validate/commit behavior
  require storage and provider integration; gate evidence does not prove them.
* `snapshot_cache.rs`: native slot tests cover key and eviction logic; leaf lock,
  duplicated descriptor lifetimes, invalidation versus reads need integration.
* `futex_park.rs`: modeled gate futex has compare-and-park, not these actual
  syscalls, error handling, or wake delivery.
* `cursor_sync.rs`: existing native cursor mock tests cover replay and offsets,
  not concurrent rootd IPC and crash/restart integration.
* `tmpfs.rs`: its `Mutex<State>` serializes data; native tests are not a proof
  of shared backing interactions or real concurrent clients.

No KVM or formal full-suite run was performed as part of these witnesses.
