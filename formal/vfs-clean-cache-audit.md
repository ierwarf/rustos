# VFS clean-cache restart drain: false ACK prevented, recovery open

The writeback path now refuses batches with no live target and does not ACK
short writes. At mount time a failed dirty drain quarantines `/data` without
falling back to the boot volume. Native tests check the admission and mount
quarantine transitions; there is no end-to-end restart or device evidence.
The snapshot-session concurrency model does **not** model the clean-cache
broker or storage device.

## Original path and conditions

A writable cached page must be dirty when vfsd alone restarts, the kernel cache
must survive that restart, and the replacement must mount writable `/data` with
file-page caching enabled. `kernel/compat/src/vfs_clean_cache.rs::sync_epoch`
intentionally preserves dirty slots across vfsd epochs. The kernel's existing
`dirty_write_read_drain_ack_and_epoch_recovery` test checks a dirty slot
remains available after an epoch change; it does not exercise vfsd recovery.

`VfsStorage::new` starts with empty `dirty_targets`; these path mappings are
populated only by subsequent writable binds in `state_storage.rs`.
The old `ensure_mounted` called `drain_dirty_all(true)` immediately after
mounting writable `/data`, before those binds, and ignored the result.
`flush_dirty_batch` skipped entries missing a `(volume, object)` target and
still returned success; `clean_cache::drain_dirty` then acknowledged the
entire batch. Kernel
`ack_dirty` accepts matching write sequences and removes their dirty state. Thus,
if the stated conditions hold, a surviving dirty page can be acknowledged
without being written. The same missing-target behavior can arise after targets
are cleared on mount invalidation; the exact provider-transition reachability
and intended data semantics need separate examination.

## Design boundary

Do not acknowledge an entry unless its exact original target and generation
have been validated and its bytes successfully flushed. Refusing missing targets and quarantining the mount prevent false
acknowledgement but cannot reconstruct paths from process-local maps after a
crash. A complete
fix needs an authoritative, generation-bound recovery identity/route and a
fail-closed mount/recovery policy, coordinated across the broker, filesystem
and provider lifecycle. Check partial writes and concurrent writes as well as
provider replacement before claiming recovery. No such cross-subsystem design
or runtime recovery was implemented by this lane.
