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

## Dirty identity admission audit

`bind_remote_with_mode` and `supply_pages` now refuse a change of file
 generation, DVM generation, or proof serial while dirty pages exist; they
also check each dirty slot's generation and serial against the requested
identity. They do not rewrite surviving dirty identities. vfsd publishes a
writeback target only when the broker reports bind success. The imported
native retirement change preserves dirty pages on global retirement and
retains pinned frames until unpin. This is fail-closed admission, **not** a
recovery protocol: the dirty descriptor ABI contains only `(volume, object,
page_index, write_seq, valid_bytes, flags)`, not a target generation or proof.
`dirty_targets` is process-local and maps the first two fields to a mount and
path. A restarted process cannot prove that a newly resolved path is the
original durable object; a live mount alone is insufficient proof. Even a
successful equal-identity bind is not evidence of durable route identity.
The existing mount quarantine must remain; do not treat this change as making
restart recovery safe.

A complete design needs an authoritative broker-held ledger installed before
writable binding, e.g. `DirtyRoute { cache: (volume, object, file_generation,
dvm_generation, proof_serial), provider_incarnation, filesystem_volume_id,
filesystem_object_id, object_generation, mount_incarnation, route_token }`.
The provider/filesystem must issue and validate stable object identity and the
route token, not merely reconstruct a pathname; the kernel must return or
seal that identity with each drain snapshot and verify it at ACK along with
write sequence. Publication of route and writable bind must be atomic with
respect to first dirty write; retirement/replacement must revoke writes while
retaining the old route until fully drained. The filesystem/provider must
validate the exact sealed route before and throughout full writes, and define
stable completion and replay semantics for partial writes and crashes. On any
missing ledger, changed provider or unresolved identity, retain dirty pages and
quarantine; do not ACK. No such ledger or cross-service ABI exists here.

The Loom test uses the production identity admission function with a tracked
one-byte payload and a mutex representing the broker lock. It explores a dirty
write racing a conflicting bind and includes a deliberately bypassed guard
expected to fail. It does not execute the broker, allocation, syscalls, provider,
writeback, or crash recovery; native tests exercise the actual in-kernel broker
transitions using host frame backing. Proof serial and DVM generation are
assumed trustworthy inputs at this layer, not model-verified provider evidence.

Files: `kernel/compat/src/vfs_clean_cache.rs` (including the parent retirement
patch), `kernel/compat/src/vfs_clean_cache_identity.rs`,
`services/vfsd/src/clean_cache.rs`, `services/vfsd/src/state_storage.rs`,
`formal/ring-proof-kernel/src/vfs_dirty_identity_concurrency.rs`,
`formal/ring-proofs.d/vfs_dirty_identity.tsv`, and this note.

Observed offline, with tests serialized:
`cargo test --manifest-path formal/ring-proof-kernel/Cargo.toml vfs_dirty_identity -- --test-threads=1`
passed both the guarded model and expected-panic mutation;
`cargo test -p kernel-compat vfs_clean_cache --lib -- --test-threads=1`
passed 7 tests; `cargo test -p vfsd --lib -- --test-threads=1` passed 288;
`cargo check -p vfsd --bin vfsd` passed. Existing unused/dead-code warnings
were emitted. No device, restart, or end-to-end broker/writeback run was made.
