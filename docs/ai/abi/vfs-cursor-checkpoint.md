# VFS Cursor Read Checkpoint ABI Redesign (Item 2.3)

Owner design contract for removing per-read `rootd` checkpoint mutations on ordinary regular-file sequential reads while preserving exact copy-out fault semantics, `dup`/`fork` cursor coherence, and crash/restart recovery across `vfsd` restarts.

Related owners: [VFS and storage contracts](vfs-storage.md), [Contract index](../contracts-abi.md), [VfsOpenDescriptionRecovery.tla](../../../formal/vfs-open-description-recovery/VfsOpenDescriptionRecovery.tla).

## Problem and Why Naive Batching Fails

Today, every sequential `read()` chunk (at most `VFS_IPC_PAYLOAD_CAPACITY` = 64 KiB) on a regular `RemoteVfsHandleKind::File` executes a two-phase prepare/settle protocol across two Ring3 services:

1. Kernel (`kernel/compat/src/user/syscall/linux/service_ops/vfs_socket.rs::read_remote_vfs_pinned`) acquires the per-description cursor gate and sends `VFS_IPC_OP_READ` (op 4) to `vfsd`.
2. `vfsd` (`services/vfsd/src/state_storage.rs::read_remote_into`) reads from `handle.cursor`, computes `candidate.cursor = cursor + read`, and issues a synchronous `COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE` IPC to `rootd` recording `VFSD_OPEN_MUTATION_READ` (prepared state).
3. Kernel copies the returned bytes to userspace (`usermem::write_current_user_bytes`), then sends `VFS_IPC_OP_CURSOR_SETTLE` (op 24, `COMMIT` = 1 or `CANCEL` = 2) to `vfsd`.
4. `vfsd` (`services/vfsd/src/state_files.rs::vfs_cursor_settle`) issues a second synchronous `rootd` checkpoint mutation recording `VFSD_OPEN_MUTATION_STABLE`.

That costs **4 synchronous IPCs per 64 KiB chunk** (2 kernel↔`vfsd`, 2 `vfsd`↔`rootd`) and serializes every sequential file reader behind `rootd` checkpoint mutations.

**Why N-byte / N-ms batching in `vfsd` is unsound:** If `vfsd` advances its in-memory `handle.cursor` without persisting it to `rootd`, a `vfsd` crash and replay (`services/vfsd/src/state_checkpoint.rs::restore_open_descriptions`) restores the stale `rootd` cursor. Subsequent sequential reads then silently re-read already-delivered bytes (duplicate reads), and reply-loss retries cannot distinguish whether the prior read advanced the volatile cursor.

**Key architectural insight:** When `vfsd` crashes and restarts, **Ring0 does not crash**. The kernel already owns the open-description handle table (`KernelHandle::RemoteVfs`), local reference counting, and the per-description cursor gate. Moving the live sequential file cursor into the kernel's shared open-description state makes sequential reads stateless positioned reads against `vfsd`, eliminating per-read `rootd` checkpoints completely without weakening crash recovery.

---

## 1. Ownership Split

### Scope

| Handle kind | Live sequential cursor owner | Read wire path | Checkpoint model |
| --- | --- | --- | --- |
| `RemoteVfsHandleKind::File` (FAT, TmpFs, `/proc` snapshots) | **Kernel** (`RemoteVfsOpenDescription`) | Stateless `VFS_IPC_OP_PREAD64` / `VFS_IPC_OP_BULK_READ` | Settled at explicit settle points only; **0 checkpoints per read** |
| `RemoteVfsHandleKind::Directory` | Kernel cursor for positioned opens, otherwise `vfsd` + `rootd` | `VFS_IPC_OP_GETDENTS64`, plus `VFS_IPC_OP_CURSOR_SETTLE` only for non-positioned opens | `vfsd` defines opaque cookies; positioned copyout commits the returned cookie under the kernel cursor gate |
| `RemoteVfsHandleKind::Device` / `Inotify` | Non-seekable / stream (unchanged) | Compat virtual devices, `inputd`, or `VFS_IPC_OP_READ` (inotify) | No file-offset cursor |

For cached path-backed directories, `vfsd` validates strictly increasing
stream positions at fill and seeks past the supplied cookie, never an entry
count. Mount overlays still shadow backing names and pending unlinks remain
hidden. The mount-generation cache supplies routing and normalized path keys,
not directory contents or mutation permissions. Rename rechecks permissions
and the watched victim after dropping storage to acquire the drain gate.

### Kernel Open-Description State (`RemoteVfsOpenDescription`)

`RemoteVfsHandle` in `kernel/ps/src/user/handles.rs` gains a shared open-description object behind `Arc`, matching `MemfdHandle::inner` and `ConsoleHandle::description`:

```rust
pub struct RemoteVfsOpenDescription {
    cursor_state: Mutex<RemoteVfsCursorState>, // leaf lock, never held across IPC or user copy
}

struct RemoteVfsCursorState {
    /// Authoritative live byte offset for sequential I/O (0..=i64::MAX as u64).
    cursor: u64,
    /// Last cursor value confirmed durable in vfsd/rootd.
    durable_cursor: u64,
    /// Monotonic vfsd endpoint epoch observed when durable_cursor was last confirmed.
    durable_epoch: u64,
}
```

Invariants:
- **Initialization:** `openat` and `VFS_FCNTL_REOPEN` create a fresh `Arc<RemoteVfsOpenDescription>` with `cursor = 0`, `durable_cursor = 0`, `durable_epoch = current_vfsd_epoch`.
- **Sharing across `dup` / `fork` / `SCM_RIGHTS`:** Cloning a `RemoteVfsHandle` clones the `Arc<RemoteVfsOpenDescription>`. All descriptors referring to the same open file description—within one process (`dup`/`dup2`/`dup3`/`F_DUPFD*`), across `fork()`, or passed via `SCM_RIGHTS`—share one `RemoteVfsOpenDescription` instance. Independent `openat` / `VFS_FCNTL_REOPEN` calls allocate a new `Arc`.
- **Locking discipline:** `cursor_state` is a bounded leaf lock (no allocation, no IPC, no user copy while held). Serialization of concurrent sequential operations (`read`, `write`, `lseek`, `fsync`, `sendfile`, `copy_file_range`, cursor settle) on one open description continues to use the existing per-description cursor gate (`acquire_vfs_cursor_gate(remote_id)` in `kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers.rs`).
- **Zero-round-trip copy-out fault preservation:** Under the cursor gate, sequential `read()` reads `start = desc.cursor()`, fetches bytes via stateless positioned read, copies them to user memory via `usermem::write_current_user_bytes`, and advances `desc.cursor` **only after `copy_to_user` succeeds**. If `copy_to_user` faults (`EFAULT`), `desc.cursor` is untouched (or advances only by already-copied preceding chunks when `copied > 0`, returning `copied` per Linux `read(2)`). No `prepare`, `commit`, or `cancel` IPC to `vfsd` or `rootd` is ever needed.
- **Reference lifetime:** Pin admission checks the fd under the process
  handle-table lock and increments the registry slot's count. A guard which
  owns a reference can drop it via a nonfinal CAS, without allocating a worklist
  or taking the registry lock. Only the locked release can take the count to
  zero, retire the slot, unbind cached pages, and trigger the final provider
  close. A live holder prevents slot reuse; a lost CAS takes the same locked
  path. The final release acquires prior holders' release updates.
- **No policy moved to Ring0:** Ring0 holds only the numeric byte offset of an already-admitted open description (identical to `MemfdHandle`). Path resolution, permissions, file length, `O_APPEND` EOF placement, and storage backing remain 100% in `vfsd`.

---

## 2. Stateless Positioned Reads (`PREAD64` / `BULK_READ`)

Sequential `read(fd, buf, count)` on `RemoteVfsHandleKind::File` translates in `read_remote_vfs_pinned`:

1. Validate user buffer and acquire `acquire_vfs_cursor_gate(remote_id)`.
2. Snapshot `start = remote.cursor()` from `RemoteVfsOpenDescription`.
3. Loop while `copied < user_len`:
   - Compute `chunk_offset = start.checked_add(copied as u64)` (reject `> i64::MAX as u64` with `EOVERFLOW` if `copied == 0`, else return `copied`).
   - Select transport:
     - If `remaining >= VFS_BULK_READ_MIN_BYTES` (256 KiB) and the file is eligible for bulk read, issue `VFS_IPC_OP_BULK_READ` (op 46) for `remaining.min(VFS_BULK_READ_MAX_BYTES)` (up to 4 MiB) at `chunk_offset`. On `EOPNOTSUPP` (e.g., `/proc` snapshot handles), fall back transparently to `VFS_IPC_OP_PREAD64`.
     - Otherwise, issue `VFS_IPC_OP_PREAD64` (op 6) with `arg0 = chunk_offset`, `arg1 = remaining.min(VFS_IPC_PAYLOAD_CAPACITY)`.
   - Copy returned bytes into `user_ptr + copied` via `usermem::write_current_user_bytes`.
   - On copyout success: `copied += read`, update `remote.advance_cursor(read)` (which sets `cursor = start + copied`, leaving `durable_cursor` unchanged so `is_dirty()` becomes true).
   - On EOF (`read == 0`) or short read (`read < chunk_len`), stop the loop.
4. Release the cursor gate and return `copied`.

Properties:
- **Zero `rootd` checkpoints** on sequential reads.
- **Idempotent retry across `vfsd` restart or reply loss:** Because `PREAD64` and `BULK_READ` mutate neither `vfsd`'s `handle.cursor` nor `rootd`, a transport error or `vfsd` restart mid-read leaves no `prepared` record behind. Retrying at `start + copied` returns the exact next bytes with zero risk of double-advancing.
- **Read-ahead / `sendfile` / `copy_file_range`:** `kernel/compat/src/user/syscall/linux/service_ops/file_ops.rs` already uses positional `PREAD64`/`PWRITE64` under the cursor gate; it reads and advances `RemoteVfsOpenDescription` directly instead of issuing `VFS_IPC_OP_LSEEK(SEEK_CUR)` / `SEEK_SET` round trips.
- **`/proc` snapshots:** `services/vfsd/src/state_storage.rs::read_remote_into` already serves `/proc` snapshots at arbitrary `start` offsets via `read_proc_snapshot_range(id, start, dest)`, so `PREAD64` works unchanged on `/proc` regular files.

---

## 3. Durable Settle Points

The kernel's `desc.cursor` is dirty whenever `cursor != durable_cursor || current_vfsd_epoch != durable_epoch`. Every operation where `vfsd` or durable crash-recovery state must observe the exact cursor settles it under `acquire_vfs_cursor_gate(remote_id)`.

### Explicit Settle Operation (`VFS_CURSOR_SETTLE_SYNC`)

Extend `VFS_IPC_OP_CURSOR_SETTLE` (op 24, `VFS_IPC_ABI_VERSION` stays 5) with a third mode constant in `libs/rustos-user-abi/src/syscall.rs`:

- `VFS_CURSOR_SETTLE_COMMIT = 1` (existing, retained for directory `getdents64`)
- `VFS_CURSOR_SETTLE_CANCEL = 2` (existing, retained for directory `getdents64`)
- `VFS_CURSOR_SETTLE_SYNC = 3` (**new**, regular files only):
  - Request fields: `remote_id`, `arg0 = kernel_cursor` (must be `<= i64::MAX as u64`), `arg1 = 0`, `arg2 = VFS_CURSOR_SETTLE_SYNC`, `arg3 = 0`, `path_len = 0`, `payload_len = 0`.
  - `vfsd` validation: rejects non-`RemoteKind::File` with `EINVAL`, rejects `arg0 > i64::MAX as u64` with `EINVAL`, rejects `cursor_mutation_prepared(&handle)` with `EBUSY`.
  - `vfsd` action: sets `candidate.cursor = request.arg0`, `candidate.last_mutation = VFSD_OPEN_MUTATION_STABLE`, `candidate.last_start = 0`, `candidate.last_result = 0`, checkpoints to `rootd` keyed by `(operation_hi, operation_lo)`, and replies with `response.value = candidate.cursor`.
  - Replay safety: if `(operation_hi, operation_lo)` is replayed after reply loss or `vfsd` restart, `vfsd` verifies `handle.last_mutation == VFSD_OPEN_MUTATION_STABLE` and `handle.cursor == request.arg0` and returns `response.value = handle.cursor` idempotently.
  - Kernel action on success: `desc.mark_settled(cursor, observed_vfsd_epoch)`.

### Settle Point Matrix

| Operation | Behavior under `acquire_vfs_cursor_gate(remote_id)` | Extra IPCs? |
| --- | --- | --- |
| **`lseek(fd, offset, whence)`** | Carries `arg2 = desc.cursor()` and `flags |= VFS_LSEEK_FLAG_SYNC_CURSOR` in `VFS_IPC_OP_LSEEK`. `vfsd` computes `SEEK_CUR` from `arg2` (when the flag is set) and `SEEK_SET`/`SEEK_END` as usual, checkpoints `VFSD_OPEN_MUTATION_LSEEK` to `rootd`, and returns `new_cursor` in `response.value`. Kernel calls `desc.set_synced_cursor(new_cursor, epoch)`. | **0 extra IPCs** (piggybacked on `LSEEK`) |
| **`write(fd, buf, len)`** | Carries `arg0 = desc.cursor()` and `flags |= VFS_WRITE_FLAG_CURSOR_SYNC` in `VFS_IPC_OP_WRITE`. For non-`O_APPEND`, `vfsd` writes at `arg0`; for `O_APPEND`, `vfsd` writes at live EOF atomically. `vfsd` checkpoints `candidate.cursor = start + written` (`VFSD_OPEN_MUTATION_STABLE`), returns `written` in `response.value` and `candidate.cursor` in `response.aux`. Kernel calls `desc.set_synced_cursor(response.aux, epoch)`. | **0 extra IPCs** (piggybacked on `WRITE`) |
| **`fsync(fd)` / `fdatasync(fd)`** | If `desc.is_dirty()`, issues `VFS_IPC_OP_CURSOR_SETTLE(VFS_CURSOR_SETTLE_SYNC, desc.cursor())` before `VFS_IPC_OP_FSYNC` so the durable checkpoint reflects the post-read cursor before `fsync` returns. If clean, issues only `VFS_IPC_OP_FSYNC`. | **1 IPC only if dirty**; 0 if clean |
| **Final `close(fd)`** | Retires the open description via `VFS_IPC_OP_CLOSE` → tombstone. The exact `VFS_IPC_OP_CHECKPOINT_ACK` compaction normally runs in the ordered maintenance queue, with synchronous settlement only on queue pressure. No pre-close cursor flush is required because no reader can ever observe the cursor after final close, and regular files never enter `prepared` state (eliminating `EBUSY` close rejections on regular files). Non-final `close(fd)` only drops the local fd reference; surviving `dup`/`fork` peers keep the shared `Arc<RemoteVfsOpenDescription>`. | **0 extra IPCs** |
| **`vfsd` restart / reattach** | `vfsd` replays `rootd` checkpoints (`restore_open_descriptions`), restoring handles at `durable_cursor`. Because Ring0 retained `desc.cursor`: (1) subsequent sequential `read()` immediately uses `PREAD64`/`BULK_READ` at `desc.cursor` without waiting for a resync; (2) the first `lseek`, `write`, `fsync`, or explicit reconcile observes `current_vfsd_epoch != durable_epoch` and syncs `desc.cursor` to the new `vfsd` instance via `VFS_CURSOR_SETTLE_SYNC` (or the inline `LSEEK`/`WRITE` cursor-sync flag). No stop-the-world fd-table sweep is needed on restart. | **0 on restart**; lazy on next sync/mutating op |
| **`fork` / `dup` / `SCM_RIGHTS`** | All duplicates share the same `Arc<RemoteVfsOpenDescription>`. No `vfsd` IPC is required. Concurrent operations across parent/child/threads serialize on `acquire_vfs_cursor_gate(remote_id)`. | **0 IPCs** |

Regular-file `WRITE` and `PWRITE64` may carry a 1–60 KiB (`VFS_LARGE_WRITE_MAX_BYTES`)
data suffix after the fixed `VfsIpcRequest`, in 512-byte granules. `arg1` is the exact suffix length;
inline payload and path lengths are zero. `WRITE` requires exactly
`VFS_WRITE_FLAG_CURSOR_SYNC`, and `PWRITE64` requires zero flags and leaves the
open-description cursor alone. This sized wire family is disjoint from all
fixed request lengths. Both forms preserve sender/description admission and
FAT or tmpfs writes, and `WRITE` retains its cursor checkpoint. Compat may
fall back to 512-byte inline writes only **before** submission (scratch
allocation or copyin failure), preserving the confirmed prefix if a later
user page faults. It never resends a submitted mutation with a different
envelope. Device writes retain the inline format.

Ring0 may set `VFS_PREAD_FLAG_SMALL_REPLY` on stateless `PREAD64` requests
of `1..=VFS_SMALL_READ_MAX_BYTES` (`VFS_IPC_PAYLOAD_CAPACITY`). Vfsd replies with the ordinary 40-byte header and exact
payload, with no payload on EOF or error. The transport borrows the validated
bytes for copyout; neither reply framing nor a failed copy advances the file
cursor. Larger requests and existing fixed-reply read callers are unchanged.

VFS control and selected metadata operations use exact replies: the same
40-byte response header followed by the declared payload. `OPENAT` returns the
resolved path, `GETDENTS64` returns a directory page, `READLINKAT` returns the
link bytes, and stat/lock queries return only their typed record. `CLOSE`,
`CHECKPOINT_ACK`, `WRITE`, `PWRITE64`, `FSYNC`, `LSEEK`, `ACCESS`, and errors
are header-only in this framing. For `FSTAT`, `NEWFSTATAT`, `STATX`, `STATFS`,
`READLINKAT`, `ACCESS`, and `FILE_LOCK`, the caller opts in through `arg3 =
VFS_METADATA_REPLY_EXACT`; unmodified callers still receive the fixed frame.
Compat checks length, operation, version and reserved fields
before publishing anything; fixed legacy replies remain decodable. Compat
retains only the received allocation and exposes at most the validated payload,
so a short completion is not expanded into a 64 KiB object. Retry and maintenance
ownership do not depend on the chosen response length.

### Delegated description custody

Normal remote `OPENAT` publishes one complete VFS-owned record and its resolved
path through `SYS_RUSTOS_VFS_DESCRIPTION`. The kernel treats the path and
checkpoint value as opaque. It grants no pathname, mount, or inode authority.
Rootd's installed `VfsDescriptionCustody` grant requires the positive session
and checkpoint grants from the service manifest. The broker pins that live
policy and the current VFS endpoint publication; the process table checks the
provider's effective `JobPolicy` for each operation (READ for replay, WRITE
for update, WRITE and SESSION for open/close). No denied or ambiguous
operation falls back to another authority. The lock order is installed policy,
endpoint registry, then process table; the bounded commit does not allocate,
perform IPC, or access user memory.

One lock covers the actual live client PID → JobId, every ancestor's session
limit, and publication of the entire open record. There are no unconsumed
reserved credits: each open row is one charged session. Update is exact
revision + operation replay, and final CLOSE replaces the live row with a
terminal receipt before refunding that exact generational Job. The limit of
4,096 ledger slots includes unsettled tombstones. Mutations have no copyout
and no partial-commit prefix. This journal survives provider and rootd process
death, not reboot. A replacement vfsd scans before serving its endpoint;
charges survive independently of legacy provider-exit drains. As on the
legacy path, replayed paths are not proof of a live storage binding, so ordinary
I/O on a restored description is refused until exact OPEN replay. Existing
volatile-mount staleness still applies. The replacement can always recognize
or settle an otherwise authorized exact final CLOSE. A tombstone can be erased
only after compat sees a checked matching successful CLOSE (foreground or
reconciliation). That receipt erasure is kernel transport custody, not a new
provider order or refund. A CLOSE rejected because authority was withdrawn
returns an error and leaves the exact kernel retry queued for an authorized
replacement. As with rootd compaction, callers never reissue an OPEN for a
retired description ID.

For short paths, compat sends `OPENAT` as the ordinary header and exactly its
path; `CLOSE` sends only the header. Both fit the 256-byte rendezvous inline
payload. `vfsd` zero-fills the omitted suffix before the unchanged operation
and sender checks. Longer paths and other requests retain existing frames.
`RUSTOS_VFS_LEGACY_CHECKPOINT=1` and `RUSTOS_VFS_PADDED_OPEN_CLOSE=1`
independently select the legacy checkpoint and padded request controls.
Before dispatch, vfsd uses the shared lifecycle `DrainCursor` (as syscalld
does; standalone `procd` is retired): only an unchanged sequence after a short successful drain skips
an empty broker call. A full batch, failure, or overflow keeps the next drain
armed. Overflow still resets cwd and verifies lock owners; if the notification
cannot be mapped, vfsd drains as before. `RUSTOS_VFS_POLL_LIFECYCLE=1` selects
that polling path as a measurement control. Inotify and pinned-object reopen
still use the rootd checkpoint path below.

### Rootd checkpoint path

Kernel maintenance can send exact, already-confirmed final-CLOSE visibility
ACKs together (`CHECKPOINT_ACK_BATCH`, wire capacity 16). It keeps backlogs
below eight entries scalar and limits each catch-up turn to four receipts
so a long compaction burst cannot occupy the receiver for 16 proofs. Only sender-stamped kernel
maintenance may submit this frame. The claimed FIFO prefix stays queued until
its reply is checked: only ready lane heads are eligible, and no cursor or
other replayer can overtake them. `vfsd` looks up the same exact tombstone
proofs used for scalar ACKs and sends those proofs together to `rootd`.
Rootd still grants compaction separately from billing/mutation, validates
and journals each exact proof before unlinking, and returns one success bit
per input. A missing or malformed reply retains retry custody; partial success
releases only confirmed entries. Ordinary scalar ACKs and the synchronous
high-water fallback remain available. Neither final-close semantics nor Job
accounting are deferred. `RUSTOS_VFS_CLOSE_ACK_SCALAR=1` selects the old
maintenance transport for measured controls.

For the same bounded checkpoint operations, `vfsd` uses short `rootd` frames:
64-byte request and reply prefixes followed by exactly the declared payload
(up to 4 KiB). The short request carries only header, service, and cursor;
its length is disjoint from the fixed commercial envelope. Rootd admits this
shape only for checkpoint mutate, mutate batch, scan, compact and the two
combined billing operations. Both forms pass the same sender, lease, operation
and DAG checks. Short replies echo the full header and carry no descriptor
or capability data. Partial commits and billing acknowledgments are unchanged.

Rootd indexes parent-to-child edges so tombstone preflight visits only the
affected subtree, not every live or unrelated checkpoint. The kernel journal
keeps an operation index under its existing lock; an index hit still compares
the complete identity and record to distinguish exact replay from conflict.
Journal ordering, the per-record append commit point, capacity and rootd-only
admission are unchanged. Vfsd keeps its durable revision and operation ID in
one record index; only unjournaled cursor-synchronized writes override the
in-process replay ID separately.

---

## 4. Crash / Restart Recovery Invariants and TLA+ Diff

### Why Neither Duplicate Reads Nor Skipped Bytes Can Occur

Let $C_k$ be the kernel's `RemoteVfsOpenDescription.cursor`, $C_d$ be `rootd`'s durable checkpointed cursor, and $U$ be the byte stream delivered to userspace via successful `copy_to_user`.

1. **Sequential read success:** Under the per-description cursor gate, the kernel requests bytes at $[C_k, C_k + n)$ via stateless `PREAD64`/`BULK_READ`, copies $[C_k, C_k + m)$ ($m \le n$) to userspace, and atomically sets $C_k' = C_k + m$. Thus $U$ receives $[C_k, C_k + m)$ and the next read starts at $C_k + m$.
2. **Copy-out fault (`EFAULT`):** `write_current_user_bytes` fails before $C_k$ advances. Neither $C_k$ nor $C_d$ changes. No bytes were skipped and no `vfsd` state was dirtied.
3. **Reply loss on `PREAD64`/`BULK_READ`:** The kernel never received the reply, never copied bytes to userspace, and never advanced $C_k$. Retry requests the exact same offset $C_k$. Neither duplicate reads nor skipped bytes occur.
4. **`vfsd` crash and restart mid-read or between reads:** `vfsd` loses volatile state and replays $C_d$ from `rootd` ($C_d$ may lag $C_k$). Ring0 preserves $C_k$ intact.
   - If the next syscall is `read()`, the kernel issues `PREAD64`/`BULK_READ` at $C_k$ — `vfsd` ignores its lagging `handle.cursor` and serves $[C_k, C_k + n)$ directly. Zero duplicates, zero skips.
   - If the next syscall is `lseek(SEEK_CUR)` or `write()`, the kernel supplies $C_k$ via `VFS_LSEEK_FLAG_SYNC_CURSOR` / `VFS_WRITE_FLAG_CURSOR_SYNC`, so `vfsd` never operates on the lagging $C_d$.
   - If the next syscall is `fsync()`, the kernel settles $C_d \leftarrow C_k$ via `VFS_CURSOR_SETTLE_SYNC` before `FSYNC`.
5. **Reply loss on `VFS_CURSOR_SETTLE_SYNC` / `LSEEK` / `WRITE`:** Every mutating op carries a unique `(operation_hi, operation_lo)` identity. If `vfsd` committed the checkpoint before reply loss or restart, replaying the exact `(operation_hi, operation_lo)` matches the active checkpoint operation identity in `vfsd` and returns the committed `handle.cursor` without re-applying the mutation.

### Exact `VfsOpenDescriptionRecovery.tla` State-Machine Diff

The existing model (`formal/vfs-open-description-recovery/VfsOpenDescriptionRecovery.tla`) models every read as `PrepareRead -> CommitRead | CancelRead` using `durable = "prepared"`. Under this redesign:
- Regular files (`kind = "file"`) use stateless reads (`StatelessFileReadSuccess`, `StatelessFileReadFaultOrLoss`) that advance `kernelCursor` only on visible copyout, plus `SettleFileCursor` (`durableCursor' = kernelCursor`), and **never** enter `durable = "prepared"`.
- Directories (`kind = "dir"`) retain `PrepareDirRead` / `CommitDirRead` / `CancelDirRead` (`durable = "prepared"`).

```diff
--- a/formal/vfs-open-description-recovery/VfsOpenDescriptionRecovery.tla
+++ b/formal/vfs-open-description-recovery/VfsOpenDescriptionRecovery.tla
@@ -4,10 +4,13 @@ EXTENDS Integers, TLC
 (***************************************************************************
 Finite refinement of the rootd-retained vfsd open-description protocol.
 An OPEN is published only after every path chunk is durable.
-Sequential I/O first prepares a cursor advance and is then committed or
-cancelled after the kernel user-copy result. CLOSE retains a tombstone
-through response loss and only an explicit visibility ACK permits compaction.
+For regular files (kind = "file"), the kernel owns the live sequential cursor
+(kernelCursor), issues stateless positioned reads, advances kernelCursor only
+after user-copy succeeds, and flushes durableCursor at explicit settle points
+(lseek/write/fsync/CURSOR_SETTLE_SYNC). For directories (kind = "dir"),
+getdents64 retains prepared/commit/cancel. CLOSE retains a tombstone through
+response loss and only an explicit visibility ACK permits compaction.
 ***************************************************************************)
 
 CONSTANT MaxCursor
 ASSUME MaxCursor \in Nat \ {0}
 
+Kinds == {"file", "dir"}
 States == {"absent", "staging", "stable", "prepared", "tombstone"}
 
-VARIABLES serviceLive, endpointPublished, durable, local, pathChunks,
-          cursor, startCursor, copyVisible, closeReplySeen, compacted
+VARIABLES kind, serviceLive, endpointPublished, durable, local, pathChunks,
+          durableCursor, kernelCursor, startCursor, deliveredOffset,
+          copyVisible, closeReplySeen, compacted
 
-vars == <<serviceLive, endpointPublished, durable, local, pathChunks,
-          cursor, startCursor, copyVisible, closeReplySeen, compacted>>
+vars == <<kind, serviceLive, endpointPublished, durable, local, pathChunks,
+          durableCursor, kernelCursor, startCursor, deliveredOffset,
+          copyVisible, closeReplySeen, compacted>>
 
 Init ==
+    /\ kind \in Kinds
     /\ serviceLive = TRUE
     /\ endpointPublished = FALSE
     /\ durable = "absent"
     /\ local = "absent"
     /\ pathChunks = 0
-    /\ cursor = 0
+    /\ durableCursor = 0
+    /\ kernelCursor = 0
     /\ startCursor = 0
+    /\ deliveredOffset = 0
     /\ copyVisible = FALSE
     /\ closeReplySeen = FALSE
     /\ compacted = FALSE
@@ -76,26 +83,61 @@ PublishEndpoint ==
     /\ UNCHANGED <<serviceLive, durable, local, pathChunks, cursor,
                    startCursor, copyVisible, closeReplySeen, compacted>>
 
-PrepareRead ==
+\* Regular-file stateless positioned read: succeeds only after user copy.
+StatelessFileReadSuccess ==
+    /\ kind = "file"
+    /\ serviceLive
+    /\ endpointPublished
+    /\ durable = "stable"
+    /\ kernelCursor < MaxCursor
+    /\ deliveredOffset' = kernelCursor
+    /\ kernelCursor' = kernelCursor + 1
+    /\ copyVisible' = TRUE
+    /\ UNCHANGED <<kind, serviceLive, endpointPublished, durable, local,
+                   pathChunks, durableCursor, startCursor, closeReplySeen, compacted>>
+
+\* Regular-file positioned read where copy_to_user faults or reply is lost.
+StatelessFileReadFaultOrLoss ==
+    /\ kind = "file"
+    /\ serviceLive
+    /\ endpointPublished
+    /\ durable = "stable"
+    /\ kernelCursor < MaxCursor
+    /\ copyVisible' = FALSE
+    /\ UNCHANGED <<kind, serviceLive, endpointPublished, durable, local,
+                   pathChunks, durableCursor, kernelCursor, startCursor,
+                   deliveredOffset, closeReplySeen, compacted>>
+
+\* Explicit durable settle (CURSOR_SETTLE_SYNC, lseek, write, fsync).
+SettleFileCursor ==
+    /\ kind = "file"
+    /\ serviceLive
+    /\ endpointPublished
+    /\ durable = "stable"
+    /\ durableCursor # kernelCursor
+    /\ durableCursor' = kernelCursor
+    /\ UNCHANGED <<kind, serviceLive, endpointPublished, durable, local,
+                   pathChunks, kernelCursor, startCursor, deliveredOffset,
+                   copyVisible, closeReplySeen, compacted>>
+
+\* Directory getdents64 retains prepare/commit/cancel.
+PrepareDirRead ==
+    /\ kind = "dir"
     /\ serviceLive
     /\ endpointPublished
     /\ durable = "stable"
-    /\ cursor < MaxCursor
-    /\ startCursor' = cursor
-    /\ cursor' = cursor + 1
+    /\ durableCursor < MaxCursor
+    /\ startCursor' = durableCursor
+    /\ durableCursor' = durableCursor + 1
     /\ durable' = "prepared"
     /\ local' = "prepared"
     /\ copyVisible' = FALSE
-    /\ UNCHANGED <<serviceLive, endpointPublished, pathChunks,
-                   closeReplySeen, compacted>>
+    /\ UNCHANGED <<kind, serviceLive, endpointPublished, pathChunks,
+                   kernelCursor, deliveredOffset, closeReplySeen, compacted>>
 
-CommitRead ==
+CommitDirRead ==
+    /\ kind = "dir"
     /\ durable = "prepared"
     /\ copyVisible' = TRUE
+    /\ deliveredOffset' = startCursor
+    /\ kernelCursor' = durableCursor
     /\ durable' = "stable"
     /\ local' = "stable"
-    /\ UNCHANGED <<serviceLive, endpointPublished, pathChunks, cursor,
-                   startCursor, closeReplySeen, compacted>>
+    /\ UNCHANGED <<kind, serviceLive, endpointPublished, pathChunks,
+                   durableCursor, startCursor, closeReplySeen, compacted>>
 
-CancelRead ==
+CancelDirRead ==
+    /\ kind = "dir"
     /\ durable = "prepared"
-    /\ cursor' = startCursor
+    /\ durableCursor' = startCursor
     /\ durable' = "stable"
     /\ local' = "stable"
     /\ copyVisible' = FALSE
-    /\ UNCHANGED <<serviceLive, endpointPublished, pathChunks, startCursor,
-                   closeReplySeen, compacted>>
+    /\ UNCHANGED <<kind, serviceLive, endpointPublished, pathChunks,
+                   kernelCursor, deliveredOffset, startCursor,
+                   closeReplySeen, compacted>>
```

New and preserved safety invariants in `VfsOpenDescriptionRecovery.tla`:
- `CompletePathBeforeLive`: `durable \in {"stable", "prepared"} => pathChunks = 2` (preserved).
- `FileNeverEntersPrepared`: `kind = "file" => durable # "prepared"` (**new** — proves regular-file reads never block `close`/`lseek` with `EBUSY`).
- `FileCursorMonotonicAndExact`: `kind = "file" => durableCursor <= kernelCursor /\ (copyVisible => deliveredOffset + 1 = kernelCursor)` (**new** — proves no duplicate or skipped byte delivery across `Crash`/`Recover` and `StatelessFileReadFaultOrLoss`).
- `PreparedAdvanceIsReversible`: `durable = "prepared" => kind = "dir" /\ durableCursor = startCursor + 1` (scoped to directories).
- `EndpointPublishesOnlyReplayedState`, `CompactionRequiresObservedReply`, `TombstoneSurvivesUntilAck` (all preserved verbatim).

---

## 5. Migration and Validation Plan

### ABI Operations: Keep, Extend, Retire

| Constant / Op | Disposition | Notes |
| --- | --- | --- |
| `VFS_IPC_OP_PREAD64` (6) | **Keep** | Primary sequential regular-file read path (`< 256 KiB` or fallback). |
| `VFS_IPC_OP_BULK_READ` (46) | **Keep** | Primary sequential regular-file read path for `>= VFS_BULK_READ_MIN_BYTES` (256 KiB..4 MiB). |
| `VFS_IPC_OP_CURSOR_SETTLE` (24) | **Extend** | Keep `COMMIT` (1) & `CANCEL` (2) for `getdents64`; add `VFS_CURSOR_SETTLE_SYNC` (3) for regular-file cursor flush. |
| `VFS_IPC_OP_LSEEK` (7) | **Extend** | Add `VFS_LSEEK_FLAG_SYNC_CURSOR` (`arg2 = kernel_cursor`) so `SEEK_CUR` uses live kernel cursor and settles in 1 IPC. |
| `VFS_IPC_OP_WRITE` (5) | **Extend** | Add `VFS_WRITE_FLAG_CURSOR_SYNC` (`arg0 = kernel_cursor`) and return post-write cursor in `response.aux`. |
| `VFS_IPC_OP_READ` (4) | **Retire for regular files** | Kept only for inotify (`read_inotify_vfs`) and non-virtual device reads; regular-file callers never emit `VFS_IPC_OP_READ` or `VFSD_OPEN_MUTATION_READ`. |
| `VFSD_OPEN_MUTATION_READ` (2) | **Legacy decode-only** | Retained in `OpenDescriptionCheckpointWire::valid` for backward-compatible checkpoint scan; never emitted for new regular-file reads. |

### Exact Files to Modify During Implementation

1. **ABI (`libs/rustos-user-abi/`)**:
   - `libs/rustos-user-abi/src/syscall.rs`: add `VFS_CURSOR_SETTLE_SYNC = 3`, `VFS_LSEEK_FLAG_SYNC_CURSOR`, `VFS_WRITE_FLAG_CURSOR_SYNC`; update `VFS_IPC_OP_READ` doc comment.
   - `libs/rustos-user-abi/src/syscall/syscall_tests.rs`: pin new flag/mode constants.
2. **Kernel handle substrate (`kernel/ps/`)**:
   - `kernel/ps/src/user/handles.rs`: add `RemoteVfsOpenDescription` (`Arc<RemoteVfsOpenDescription>` inside `RemoteVfsHandle`) with `cursor()`, `advance_cursor()`, `set_synced_cursor()`, `is_dirty()`, `mark_settled()`.
   - `kernel/ps/src/user/handles/table/tests.rs`: verify `dup`/`fork`/`SCM_RIGHTS` share one `RemoteVfsOpenDescription` cursor while independent `RemoteVfsHandle::new` calls do not.
3. **Kernel Linux compat (`kernel/compat/`)**:
   - `kernel/compat/src/user/syscall/linux/service_ops/vfs_socket.rs`:
     - Update `read_remote_vfs_pinned` to translate regular-file sequential `read()` to `PREAD64`/`BULK_READ` at `remote.cursor()` and advance only after `write_current_user_bytes` succeeds.
     - Update `write_remote_vfs` to pass `VFS_WRITE_FLAG_CURSOR_SYNC` + `arg0 = remote.cursor()` and apply `remote.set_synced_cursor(response.aux, epoch)`.
     - Update `syscall_linux_vfs_fsync` to settle dirty regular-file cursors via `VFS_CURSOR_SETTLE_SYNC` under the cursor gate before `VFS_IPC_OP_FSYNC`.
   - `kernel/compat/src/user/syscall/linux/service_ops/vfs_meta.rs`: update `syscall_linux_vfs_lseek` to pass `VFS_LSEEK_FLAG_SYNC_CURSOR` + `arg2 = remote.cursor()` and update `remote.set_synced_cursor(response.value, epoch)`.
   - `kernel/compat/src/user/syscall/linux/service_ops/file_ops.rs`: update `sendfile`/`copy_file_range` to read/advance `RemoteVfsOpenDescription` directly under the cursor gate.
   - `kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers.rs`: add `settle_vfs_cursor_sync`; remove `VFS_IPC_OP_READ` from regular-file prepare/commit replay assumptions; preserve `VFS_IPC_OP_CURSOR_SETTLE` deferred reconciliation.
4. **`vfsd` (`services/vfsd/`)**:
   - `services/vfsd/src/state_storage.rs`: remove `VFSD_OPEN_MUTATION_READ` checkpointing for regular-file reads (reject regular-file `VFS_IPC_OP_READ` or handle only inotify/devices).
   - `services/vfsd/src/state_files.rs`: implement `VFS_CURSOR_SETTLE_SYNC` in `vfs_cursor_settle`; honor `VFS_LSEEK_FLAG_SYNC_CURSOR` in `vfs_lseek`; honor `VFS_WRITE_FLAG_CURSOR_SYNC` and populate `response.aux = candidate.cursor` in `vfs_write`.
   - `services/vfsd/src/state_checkpoint.rs` & `services/vfsd/src/lib.rs`: preserve legacy checkpoint decoding and update unit tests.
5. **Formal & Contracts**:
   - `formal/vfs-open-description-recovery/VfsOpenDescriptionRecovery.tla` and `.cfg`.
   - `formal/CONFORMANCE.md`, `formal/system-flows.tsv`, `formal/run-source-conformance.sh`.
   - `docs/ai/abi/vfs-storage.md` (update cursor-read / `CURSOR_SETTLE` contract text).

### Acceptance Tests

- **Host unit tests** (`cargo test -p rustos-user-abi -p kernel-ps -p kernel-compat -p vfsd`):
  1. **Zero checkpoints on sequential read:** mock `rootd` checkpoint transport in `vfsd` asserts `0` checkpoint mutations across N sequential `PREAD64`/`BULK_READ` calls.
  2. **Copy-out fault non-advancement:** failed `copy_to_user` (`EFAULT`) leaves `RemoteVfsOpenDescription.cursor` unchanged and sends `0` `CURSOR_SETTLE` IPCs; partial multi-chunk fault advances by exact `copied`.
  3. **Shared description coherence:** `dup`, `dup2`, `fork`, and `SCM_RIGHTS` transfer observe each other's sequential reads, writes, and `lseek` updates atomically.
  4. **Interleaved read → write / `lseek(SEEK_CUR)` / `fsync`:** `write` writes at post-read kernel cursor; `O_APPEND` writes at EOF and updates kernel cursor from `response.aux`; `lseek(SEEK_CUR, 0)` returns post-read cursor and settles `rootd`; `fsync` flushes dirty cursor once and elides flush when clean.
  5. **`VFS_CURSOR_SETTLE_SYNC` replay idempotency:** replaying the same `(operation_hi, operation_lo)` after simulated `vfsd` restart returns the settled cursor without advancing or failing.
- **Formal verification**:
  - TLC exhaustive check of updated `VfsOpenDescriptionRecovery.tla` (both `kind = "file"` and `kind = "dir"`).
  - `formal/verify-all.sh --profile pr` passes with updated conformance witnesses and system-flow entries.
- **KVM acceptance**:
  - 1-vCPU `kvm-smoke` passes cleanly.
  - Sequential large-file read benchmark confirms elimination of `rootd` checkpoint IPCs on the read hot path.
  - `vfsd` restart fault-injection during sequential file reading verifies zero duplicate bytes, zero skipped bytes, and zero `EBUSY` errors on subsequent `lseek`/`close`.
