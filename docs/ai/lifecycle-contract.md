# Object, Process, and Thread Lifecycle Contract

**Role:** canonical owner map and state-machine reference for RustOS object,
process, and thread lifecycles. Update this file whenever an owner, terminal
transition, or cancellation/cleanup invariant changes.

For service concurrency and timeout rules see
[service-concurrency-contract.md](service-concurrency-contract.md); for memory
and COW details see
[address-space-lifecycle-contract.md](address-space-lifecycle-contract.md) and
[fork-cow-contract.md](fork-cow-contract.md); for detailed wire ABIs see
[contracts-abi.md](contracts-abi.md).

> **Standalone `procd` is permanently retired.** Service ID `9` is unassigned,
> `services/procd/` does not exist, and `libs/rustos-component-model/src/service_catalog.rs`
> declares the 11 live catalog services (`syscalld`, `vfsd`, `loaderd`, `pagerd`,
> `initd`, `netd`, `devmgrd`, `inputd`, `storaged`, `runtimed`, `uiserver`).
> Fork/clone policy runs in `services/syscalld/src/fork_lane.rs` (reusing the
> legacy `PROCD_IPC_ABI_VERSION = 5` / `PROCD_OP_FORK = 3` wire constants).
> `execve` calls `loaderd` directly with a Ring 0 `exec_ticket`. Signals,
> `wait4`, thread admission, and process/thread termination live in Ring 0
> (`kernel/ps` + `kernel/compat`).

## 1. Object lifecycle

Every cross-subsystem object identity carries `(owner, kind, slot, generation)`
with nonzero slot and generation (`kernel/object/src/identity.rs`:
`ObjectIdentity`, `ObjectOwner`, `ObjectKind`). Provider lease epochs and
derivation-tree revoke epochs (`CapabilityEpochs`) are tracked separately from
the storage slot generation.

```text
Reserved -> Initialized -> Published -> Closing -> Retired -> Reclaimed
    \___________________________(rollback before publish)____________/
```

| State | Meaning | Contract |
| --- | --- | --- |
| `Reserved` | Slot, quota, or custody record claimed invisibly | Allocation/admission failures abort without publishing authority or leaking quota. |
| `Initialized` | Backing state and typed rights constructed | Private to the creator; foreign callers cannot observe or attenuate it yet. |
| `Published` | Installed into a live handle table, registry, or namespace | Rights follow `kernel/object/src/handle.rs` (`HandleToken`, `HandleRights`, attenuation-only). Non-reusable open-description adapters use `HandleToken::from_nonreusable_open_description`; jobs encode `(index, generation)` via `HandleToken::from_job`. |
| `Closing` | Last logical reference dropped or owner exiting; new admissions refused | Visible names/handles are withdrawn immediately; concurrent borrowers and in-flight operations drain. |
| `Retired` | Logically dead and unreachable to new lookups; physical backing still pinned | Remote close/ACK, TLB shootdown, DMA revoke/scrub, or cleanup workers may still hold the slot. Slot generation may not be reused yet. |
| `Reclaimed` | All references, ACKs, and hardware barriers settled | Backing freed and slot returned with an incremented generation (or permanently retired on generation exhaustion). |

### Object backing classes

- **Local Ring 0 open descriptions** (`kernel/ps/src/user/handles.rs`,
  `KernelHandle`): `Job`, `Console`, `Device`, `Epoll`, `EventFd`, `SyncFile`,
  `TimerFd`, `InetSocket`, `Memfd`, `Pipe`, `RemoteVfs`, `KernelVfs`,
  `UnixSocket`, `VfsDirectory`, `DisplaySurface`, `DeviceBuffer`,
  `VirtgpuPrime`. The 6 local open-description kinds (`Pipe`, `EventFd`,
  `TimerFd`, `SyncFile`, `UnixSocket`, `Epoll`) share `LocalDescription` and
  `LocalReleaseEffects` (`StillOpen` vs `Final { wake, epoll_purge, drained }`);
  `HandleTable::*_with_report` returns exact `final_console_token`s and
  `kernel/compat`'s `retire_descriptor_handles(handles, CloseMode)` drives one
  iterative worklist across both `Explicit` and `Deferred` closes (including
  `render_node::reap_closed()` parity and `RemoteVfsHandle::durable_epoch()`
  for inotify cleanup).
- **Remote socket custody** (`kernel/compat/src/user/syscall/linux/service_ops/vfs_socket/netd_refs.rs`,
  `services/netd/src/{socket_lifecycle,sharding,provider_accounting}.rs`):
  fixed-capacity `SOCKET_CUSTODY_CAPACITY` table transitioning
  `Empty -> Live -> Close/Closing -> Ack/Acking -> Empty` per `(token, epoch, operation)`.
  Foreground `dup`/`fork`/`close` change local counts; final `CLOSE` and `ACK`
  run via bounded multi-turn drain (`CLOSES_PER_TURN = 8`, up to
  `MAX_TURNS_PER_SWEEP = 8`, full-queue ready scan avoiding backed-off HOL
  starvation), with bounded foreground `wait_for_pending_closes_on_enfile`
  backpressure on `ENFILE` and bounded `throttle_socket_creation_backlog` on
  `SOCKET` creation only (high water `CLOSES_PER_TURN = 8`, max wait `5 ms` via
  `sleep_nanos_unless_with_post_arm` over `DRAIN_PROGRESS_EPOCH`/`CLOSE_QUEUED`
  instead of `yield_now()` polling; skipped if preemption is disabled or a
  spinlock is held; `close`/`dup`/`fork` remain strictly non-blocking).
  `netd_refs::service()` runs on its own `nucleus_netd_close_task` (separate
  from VFS/retired-task cleanup) and pushes coalesced close batches into the
  20 KiB sealed-memfd SPSC `netd_close_ring` drained by `netd-close-reap` in
  `NETD_MAINT_DOMAIN` (`0x1_001`), retiring completions in one round trip via
  `CQ` (`NETD_IPC_OP_REF_MAINTENANCE` remains the fallback). Foreground
  `release()` only enqueues and calls `kick_netd_close()` (never pumps the ring
  or wakes `netd-close-reap` inline). In `netd`, `PendingRetirements` separates socket
  removal (`MAX_INET_SOCKETS` returned immediately) from `retire_final`
  completion so transient refund errors remain retryable instead of caching a
  permanent non-zero `complete = true` replay status.
- **Remote VFS custody** (`kernel/compat/src/user/syscall/linux/service_ops/vfs_socket.rs`,
  `ipc_helpers.rs`): `REMOTE_VFS_DESCRIPTOR_REFS` (bucket-chained free-list,
  tombstone-free) tracks local descriptor references (`dup`/`fork`/`SCM_RIGHTS`
  stay local; `vfsd` sees only open and idempotent final close), and
  `PENDING_VFS_MUTATIONS` retains ordered deferred close/mutation/ACK work
  (including any final `VFS_IPC_OP_CLOSE` error outside `0 | EBADF | ESTALE`)
  across retries without losing custody.
- **VFS orphan cleanup** (`services/vfsd/src/{orphan_reclaim,state_storage}.rs`):
  unlinked-while-open and replaced still-open FAT files are immediately parked
  under `storage_fat::ORPHAN_DIR_NAME` (`.rustos-orphans`) with unique orphan
  identities so recreated files at the original path cannot collide.
  `PendingOrphanReclaim` (`DrainPending -> UnlinkPending -> Reclaimed`, capped
  at 256 with exponential 50 ms..5 s backoff) retains custody of any failed
  `shared.flush_entry`, dirty drain, or `unlink` (and `cleanup_mount_orphans`
  sweeps `.rustos-orphans` on mount).
- **DeviceBuffer / DMA-BUF** (`kernel/ps/src/user/handles/device_buffer.rs`):
  `APP_BUFFER_POOL` allocates clean disjoint aperture ranges; release requires
  provider revoke acknowledgement, TLB/capability drain, and scrub before reuse.

## 2. Process lifecycle

```text
Reserved -> Preparing -> Suspended -> Running -> Exiting -> Zombie -> Reaped
    \_________(creation abort / cancel before activation)_________/
                               |
                            Aborted (waited = true; no zombie, no EXIT/SIGCHLD)
```

| State | Meaning | Key transition & owner |
| --- | --- | --- |
| `Reserved` | Invisible process-table generation and non-reusable `lifecycle_transaction_id` allocated before address-space mapping | `kernel/ps/src/multitask/process_table/spawn.rs`. Failure calls `cancel_process_spawn` directly. |
| `Preparing` | Image mapped (`loaderd` + `proc_broker_ops`) or COW/vfork state cloned (`syscalld/src/fork_lane.rs` + `proc_broker_ops/fork.rs`) | MM execution policy and Job membership are bound before publication. Failed prepare rolls back mappings/frames after shootdown. |
| `Suspended` | Published process identity with inert thread(s), bound to an exact deferred-activation requester grant or one-shot fork receipt (`fork_call.rs`) | May never be scheduled until single-use activation consumes the exact `(target_pid, requester_pid)` or matching fork reply. |
| `Aborted` | Pre-activation creation cancellation (failed prepare/commit/activation, refused fork reply, requester exit while suspended) | `abort_suspended_user_process(identity)` sets `exiting = true`, `aborted = true`, `waited = true`, releases handles/endpoints via cleanup, and never publishes a waitable zombie, `EXIT`, or `SIGCHLD`. |
| `Running` | Activated and eligible to execute user threads | One process belongs to one Job for life. `execve` replaces the address space under `ProcessStateLock` + Ring 0 `exec_ticket` without changing PID or Job. |
| `Exiting` | First exit, `exit_group`, `SIGKILL`, or fatal fault (`fault_termination` sealed with `(task_id, vector)`) marks `exiting = true` | Seals new thread attachment and `exec_ticket` admission; sibling threads are driven to retirement. |
| `Zombie` | Last thread retired (`thread_count == 0`) and `exit_status` published | Retained while a live parent exists and `!waited`; `wait4` consumes status once (`waited = true`). Orphans whose parent is gone or already exiting bypass waiting (`reclaim_slot`). |
| `Reaped` | `thread_count == 0 && ref_count == 0 && (waited || parent_gone)` | `pin_owner::close` closes readers before freeing `ProcessObject` and bumping `slot.generation` (or permanently retiring the slot on generation exhaustion). |

### Fork and `execve` control paths

- **Fork / clone:** `kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers/fork_rpc.rs`
  sends `PROCD_OP_FORK` (under legacy `PROCD_IPC_ABI_VERSION = 5`) with
  `ReplyAuthority::Detachable` to `services/syscalld/src/fork_lane.rs`. The
  caller registers a one-shot cookie (`fork_call.rs`) before IPC, consumes the
  deposited suspended child only on a matching success reply, and withdraws/abandons
  it on error, timeout, or caller exit.
- **Direct `execve`:** compat mints a Ring 0 `exec_ticket`
  (`proc_broker_ops::authorize_exec_ticket_for_current`), calls `loaderd`
  directly with `LOADER_OP_EXEC_TARGET` (`ipc_helpers.rs::call_loaderd_exec_target`,
  `ReplyAuthority::ReceiveThread`), and cancels the ticket itself on failure
  (`cancel_exec_ticket_direct`). `loaderd` admits self-exec from the target
  process with Ring 0 `exec_ticket` validation (never through `procd`),
  advances already-ready `TicketState::Local` stages inline (up to 2 steps, so
  cached local static/dynamic execs complete in 1 RPC without `PENDING` or a
  staging slot), and wakes async DVM execs via `KernelNotifyEndpointGuard`
  (`EndpointOwner::KernelNotify` + `LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER` +
  `completion_endpoint` on `LoaderSpawnRequest` v6).

## 3. Thread lifecycle

```text
Reserved -> Initialized -> Runnable <-> Blocked -> Running -> Exiting -> Retired -> Reclaimed
    \___________(aborted before start)____________/
```

Per-thread suspension and retirement are coordinated by `ThreadStopWord`
(`kernel/ps/src/multitask/scheduler/thread_stop_protocol.rs`),
`process_placement::terminal::Turn`
(`kernel/ps/src/multitask/process_placement/terminal.rs`), and the per-slot
cleanup bank (`kernel/ps/src/multitask/scheduler/retirement_cleanup.rs`).

| Distinction | Contract |
| --- | --- |
| **Non-final thread exit** | `Turn::last() == false`. Detaches only this task's waits, robust list, `clear_child_tid`, and ticket state; transfers any coalesced `SIGCHLD` causes to a live sibling (`transfer_terminal_sigchld`); process endpoints and authority stay live. |
| **Last-thread exit (`Turn::last()`)** | Exact single winner elected under Class55 membership exclusion (`Turn::begin` -> `mark_stopped` -> `finish`). `take_terminal_exit_custody_for_handle` carries the terminal `exit_wait_status` (or `exec_exit_finalizer_owed` when `exec` `exit_pending` won inside `kernel-ps`) into `RetiredTaskCleanup`, suppressing fallback status whenever another claimant already sealed `exiting = true`. `try_claim_process_termination` and write-once `note_process_exit_status` guarantee once-only teardown, `LIFECYCLE_EVENT_EXIT`, `exit_watch`, and `SIGCHLD`. |
| **`exit_group` / fatal fault** | First fatal user fault seals `(task_id, vector)` in `ProcessObject::fault_termination` inside the same table critical section that marks the process exiting. Siblings retire without overwriting the sealed cause. `quiesce_process_siblings_off_cpu` requires frozen Class55 census + off-CPU + borrower drain before tearing down shared handles/epolls; `ExecPending`/`TimedOut` skip teardown and emit explicit milestones. |
| **`execve` sibling quarantine** | Retiring siblings are detached from the process thread count immediately, yet their scheduler slots remain quarantined with their exact runtime-cleanup stamp until off-CPU quiescence, borrower drain, and external cleanup ACK complete. |
| **Aborted suspended thread** | `abort_suspended_user_thread` cancels the thread before it runs user code and zeroes `clear_child_tid`/`robust_list_*` in `RetiredTaskCleanup` so aborted setup never writes zero into parent/shared user memory or wakes futex waiters. |

## 4. Single owner map

| Owner | Owns | Must NOT own |
| --- | --- | --- |
| `rootd` | Core-service leases, restart budgets, Job realm provisioning, root supervisor authority, checkpoint/billing policy | Direct post-bootstrap app spawn bypassing `loaderd`; inline blocking callbacks that close authorization cycles |
| `syscalld` | Fork/clone policy lane (`services/syscalld/src/fork_lane.rs`), residual Linux offload/broker policy, Win32 syscall policy | Standalone `procd` signal/wait4 policy (moved to Ring 0); direct Ring 0 handle/slot lifetime |
| `loaderd` | ELF/PE image staging and admission, `SPAWN_EXEC` and direct `EXEC_TARGET` (with Ring 0 `exec_ticket`), application Job grant/realm sizing, deferred start | Format echo back to `procd` (retired); bypassing Ring 0 role/ticket revalidation |
| `vfsd` | Filesystem namespace, cwd, mount table, open-description/cursor policy, executable snapshots, `.rustos-orphans` cleanup | Physical disk driver policy; polling-only readiness; Ring 0 descriptor refcounts |
| `netd` | `AF_INET`/`AF_INET6`/`AF_NETLINK` sockets, DVM Ethernet policy, replay slots for final-close/ACK maintenance | `AF_UNIX` data plane (kernel-local `UnixSocketHandle`) |
| `kernel/object` | Canonical `ObjectIdentity`, `CapabilityEpochs`, `HandleToken`, and typed `HandleRights` attenuation | Process/service policy decisions |
| `kernel/ps` | `ProcessObject`, Job tree/limits, `ThreadStopWord`, `Turn` last-thread election, `retirement_cleanup`, signals/`wait4` state, local fd objects, `APP_BUFFER_POOL` | Executable-format parsing, VFS path resolution, network/display policy |
| `kernel/compat` | Syscall ABI translation, `proc_broker_ops` (`exec_ticket`, fork cookie, deferred activation), `netd_refs`, `REMOTE_VFS_DESCRIPTOR_REFS`, `PENDING_VFS_MUTATIONS`, `ipc_ops` | Long-lived compatibility policy caches duplicating Ring 3 owners |
| `kernel/mm` | Address spaces, PTE/TLB shootdowns, frame descriptors, COW sharing/promotion, physical frame lifecycle | Policy decisions over which file/image to map or which process to kill |
| `kernel/ipc-runtime` | Endpoints, reply capabilities, priority inheritance/queueing, transfer batch custody, process-exit endpoint teardown | Service routing/discovery policy (`rootd`) |
| ~~`procd`~~ | **Retired.** Service ID `9` permanently unassigned; no binary or directory exists | Do not recreate, route IPC to, or reference in new code/tests |

## 5. Core invariants

1. **Creation abort != exit.** A process or thread cancelled before activation
   moves to `Aborted`: it sets `waited = true`, suppresses `clear_child_tid`,
   and never publishes a waitable zombie, `EXIT`, or `SIGCHLD`.
2. **Atomic last-thread / last-ref election & status custody.** Only the exact
   `Turn::last()` winner (or final handle/reference drop) publishes terminal
   process status or triggers final remote close. A sealed `fault_termination`
   or `exit_group` status cannot be overwritten by racing siblings.
3. **Logical stop != off-CPU / borrower drain != physical reclaim.** Setting
   `exiting`, `LifecycleGate::Retired`, or `waited = true` stops new
   admissions immediately, but memory, stacks, frames, and slot generations
   stay pinned until foreign CPU execution stops, borrowers drain
   (`quiescent(slot)`), TLB shootdowns acknowledge, and external cleanup ACKs
   arrive.
4. **Event/completion wait instead of fixed polling.** Waiters arm, recheck,
   and park on completion endpoints, kick slots, resource-return epochs
   (`resource_wait_table.rs` / `kernel_hal::api::RES_*`), or futex epochs
   (e.g., `completion_endpoint` with `LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER`,
   `SYS_RUSTOS_PROC_EXIT_WATCH`, `KickSlot`). Event-woken sleeps pass their
   abort predicate as `post_arm_abort` (`sleep_nanos_unless_with_post_arm`) to
   close the arm/recheck lost-wake window. Fixed-interval sleep loops are not a
   completion protocol.
5. **Timeout != completion.** A timed-out RPC or wait is `Unknown`, not
   rollback or proof that a mutation failed. Never reissue non-idempotent
   work or reuse a slot solely because a deadline expired.
6. **Ring 3 destruction policy stays in Ring 3.** Ring 0 executes bounded
   mechanism (revoke, close queue, quarantine, ACK, frame return); restart,
   lease-cascade, billing-refund, and namespace-orphan policies stay in their
   named Ring 3 services.
7. **Every failed cleanup has a retry owner.** Transient failure during remote
   close/ACK (`netd_refs`, `PENDING_VFS_MUTATIONS`), job kill (`rootd`
   `job_lease`, `loaderd` `application_jobs`), or deferred task retirement
   (`terminal_quarantine` / service-cleanup worker) retains exact custody and
   re-queues for a concrete owner rather than dropping the token.
