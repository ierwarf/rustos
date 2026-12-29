# Service concurrency contract

Owner of the cross-cutting rules for Ring3 policy services that wait on other
services: work classes, reply authority, overload, deadlines, outcomes and
cancellation. Per-service documents own their wire formats and constants and
link here; this file owns the vocabulary and the invariants. It is normative
for new code and is a target for existing services. The table records the
implemented limits, not proof of full compliance. Section 8 defines the
required evidence.

Architecture limits (do not weaken): no central IPC bus; no policy in Ring0;
the authority decision stays in the owning service. Shared code
(`rustos_svc_runtime::admission`, `rustos_user_abi::{deadline,outcome}`) only
does wait, deadline, cancel and completion plumbing.

## 1. Invariants

**R1 Work classes.** Every operation of a service is SHORT (bounded, local, no
peer wait) or SLOW (may wait on a peer, storage, a child or user-visible time).
SHORT work has receive capacity that SLOW work can never consume. A slow path is
fixed by naming a class and an admission limit, not by adding a worker or a
longer timeout.

**R2 Reply authority is a per-call property.**
- `ReplyAuthority::ReceiveThread`: the request arrived on the rendezvous fast
  path (`<=16 B` register frame); the reply is valid only from the receiving
  task (`complete_fast_endpoint_reply(.., receiver_task_id)`). SHORT operations
  use it and finish on the receiving thread.
- `ReplyAuthority::Detachable`: the request arrived queued; the reply is valid
  from any thread of the owning process, once
  (`complete_endpoint_reply_payload_for_process_with_custody`). SLOW operations
  are Detachable: the receiver takes a permit, hands
  `(reply_cap, request, remaining deadline)` to a bounded executor pool and
  returns to receive. The executor replies exactly once. A cancelled or expired
  cap is a typed non-error for the executor, not a service failure.
- Receivers are never occupied by SLOW work. Capacity is separated by dedicated
  receive threads/endpoints per class, permits taken at the receiving thread,
  and a cheap typed refusal for work not accepted.

**R3 No parked receiver.** A receiver never blocks on a precondition owned by
another request (for example a fork's signal inheritance). It replies a typed,
side-effect-free refusal (`NotAccepted`) and the caller waits and retries inside
its own remaining deadline. A *held reply* is allowed: the receiver keeps
receiving, the held count is bounded, and its budget is statically below the
caller's class deadline (`abi/ipc.md` held-reply bullets).

**R4 Prepare, validate, commit.** Waiting on VFS/storage/loader/peer happens in
prepare. Commit re-checks object and address-space/exec generation and does not
wait on storage. Undo of a prepared-but-uncommitted step is exact and
idempotent.

**R5 Absolute deadlines.** An operation end is fixed once as an
`AbsoluteDeadline` (`CLOCK_MONOTONIC` ns). Nested calls spend only the
remaining budget (`child_timeout_ms/ns`, capped by the call's own class); zero
never means unlimited; a failed clock read is an error. Timers exist for retry
backoff and deadline expiry, never to discover completion. Across a machine or
epoch boundary (Linux DVM, L0) the wire carries remaining time, not an absolute
instant ([gRPC deadlines](https://grpc.io/docs/guides/deadlines/)); the
initiating owner keeps final authority.

**R6 Completion wakes the waiter.** One wait point observes IPC request, accept
and local worker completion. A wake means "re-check state and drain", never
"one event" (signals coalesce:
[Genode signals](https://genode.org/documentation/genode-foundations/)). A
handler stopped by a budget re-arms itself.

**R7 Outcome vocabulary** for any mutation that can lose its reply:

| Phase (`OperationPhase`) | Meaning | Caller may |
|---|---|---|
| `NotAccepted` | refused before any side effect | retry the same operation |
| `Prepared` | staged, invisible; owner can commit or exactly undo | query the same identity |
| `Committed` | visible and final; a repeat with the same identity returns the recorded result | resend or query; never double-applies |
| `Unknown` | reply lost or worker died | query the same identity; never mint a fresh one, never assume rollback |

A retry after timeout is legal only for `NotAccepted` or as a query of the same
identity. A mutation whose service-assigned identity cannot be queried (loader
BEGIN) is resolved by the owner's lease retirement, and the client does not
retry it. A late reply to an expired caller is discarded by the kernel and
never revives the call (`abi/ipc.md`).

**R8 Overload is an interface.** Each class has a bounded queue and execution
limit; refusal is typed and cheaper than service; the limits are named
constants in the owner doc; a per-client share keeps one client from turning a
class into refusals for everyone
([SRE: handling overload](https://sre.google/sre-book/handling-overload/)). Work
whose deadline has passed at dequeue is dropped without side effects.

**R9 Call graph is a DAG.** A service makes no synchronous call to a service
that can transitively call it back (a server that calls back into a client
makes its availability depend on that client:
[Genode](https://genode.org/documentation/genode-foundations/); here the
`vfsd -> syscalld` cycle). Edges that cannot be removed are made asynchronous
(R2 Detachable) or one side is moved to its own receiver.

## 2. Work-class table

`Reply` is the authority of the SLOW path. Explicit exceptions in a row
are current limitations, not alternatives to the invariants above.

| Service | SHORT ops | SLOW ops | Receive capacity | Admission limit | Refusal | Reply | Owner doc |
|---|---|---|---|---|---|---|---|
| rootd | grants, registry, attestation, leases, provider ops | loader spawn and realm calls on one reusable worker | original supervisor always owns its receiver; `IPC_CONTROL_DRAIN_BUDGET`=32 per turn; kernel endpoint ceiling 64 | one private loader job and terminal result, no queue behind it | `EBUSY` before mailbox admission; kernel receive ceiling separate | ReceiveThread (peer replies); private result slot (worker) | `abi/core.md`, `abi/loader-scheduling.md` |
| runtimed | control requests, replay queries, watches | launch/terminate workers (off-loop), console parks | ingress thread (epoll) admits whole frames; control drain 32, sockets 8, launch progress 8 per turn; one wait point = bounded session-endpoint receive + `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY` | ACCEPT 16, LAUNCH queue 4, TERMINATE queue 4, QUERY 16, exec 2+1, `MAX_RUNTIME_WATCHERS`=8, 128 replay records | `EBUSY` at class limit or full table (NotAccepted, no record); watch past cap answered immediately | held socket / worker | `runtime-rpc-deadlines.md` |
| syscalld | live Win32 inline-eligible ops; `fork_lane.rs` (`PROCD_OP_FORK`); retained Linux receiver | fork, file-map, and Win32 offload lanes | short receive loop; detached executors for slow fork/file-map/Win32 requests; ordinary Linux memory/signals/wait4 execute in Ring 0 | `FORK_EXECUTORS`=4 (128 KiB stacks), `FILE_MAP_EXECUTORS`=4, `WIN32_COMPAT_EXECUTORS`=4 (queue 32); one MM policy lease per process | typed `NotAccepted` (`SLOW_CLASS_FULL`) on fork/file-map lane saturation; `STATUS_NO_MEMORY` on Win32 queue saturation | Detachable (fork, file-map, and non-inline Win32 lanes) | `lifecycle-contract.md`, `address-space-lifecycle-contract.md` |
| loaderd | POLL/CANCEL ticket handling | ELF image/interpreter staging, spawn, PE imports | receive-owned preparation driven by VFS hints or bounded backstop; legacy callers drive prepare through POLL; only the exact terminal POLL owns commit, and PE imports can still block | two image staging slots; up to `MAX_PARKED`=16 parked BEGIN replies; work leases | `BUSY` (EAGAIN, no progress), `EINPROGRESS` + id | held reply for parked BEGIN (bounded 16); no reply retained on POLL/CANCEL | `abi/loader-scheduling.md` |
| uiserver | input, frame, flush | Wayland dispatch, snapshots | ready-client dispatch; buffered requests explicitly requeued | 64 requests/turn, 16 per client slice, 64 clients, `WAYLAND_ACCEPT_QUEUE_CAPACITY`=16, `SNAPSHOT_MAX_WORKERS`=4 | yields and rearms on budget exhaustion; new connections above cap are closed | n/a | `abi/wayland.md` |
| vfsd | namespace, metadata, cursor settle, close, ACK (`VFS_STORAGE` short in-memory table only; media `FsVolume` I/O runs unlocked per mount) | bulk read (2), snapshot (2), fsync (2/32), read_lane (4/32), library_read (4 cold + 2 warm), lookup_lane (2/32), volume_watch | single receiver | `BULK_READ_WORKERS`=2, `SNAPSHOT_WORKERS`=2, `FSYNC`=2/32, `READ_LANE`=4/32, `LIBRARY_READ`=4+2, `LOOKUP_LANE`=2/32 | `EAGAIN` when bulk/snapshot/library slots saturate (fsync/read lanes still fall back inline on saturation) | Detachable (`FSYNC`, `PREAD64`, `LIBRARY_READ`, `BULK_READ`) | `abi/vfs-storage.md` |
| storaged | info, geometry, stage registration | block I/O (bounded ticket batches; completion `COMPLETION_TIMEOUT`=15 s) | `RECEIVE_THREADS`=9 (`READ_LIMIT`=4, `MUTATION_LIMIT`=4, 1 reserved control receiver) | up to 54 demand / 40 speculative tickets per DVM generation | `EAGAIN` for a stale-generation argument, before any ticket | ReceiveThread | `abi/vfs-storage.md`, `dvm-timeout-recovery.md` |
| netd | readiness, local poll, refs, inline TCP/UDP/netlink socket ops | blocking INET connect/send/recv, ICMP socket lifecycle | 1 request worker (1-shard) or `clamp(N, 2, 4)` RPC workers (multi-shard); Shard 0 owns INET packet turns with `Arc` flow-route snapshots | blocking: 8 workers, 32 pending; lifecycle: 2 workers, 16 pending; per-process half of a pool (`ClientSlots`) | `EAGAIN` before reservation or charge; expiry replies `ETIMEDOUT` | Detachable | `abi/policy-display.md` |
| devmgrd | lookup, open, routes | delegated ioctl: sessiond 4 workers, uiserver 1 worker; app_buffer 1 worker | one receiver | `IOCTL_WORKER_QUEUE_CAPACITY`=8 per worker (`IOCTL_PER_CALLER_LIMIT`=2), budget `IOCTL_POLICY_BUDGET_MS`=100; `app_buffer` queue 4 | `EAGAIN` when the queue is full | Detachable | `abi/input-console-device.md` |
| inputd | read, stats, session barrier | DVM ingestion (independent worker) | single endpoint, fused reply-receive | n/a | terminal `EINVAL` for malformed | ReceiveThread | `abi/input-console-device.md` |
| pagerd | fault policy, anonymous first-touch, control endpoint | library warm actor (vfsd reads); bounded cold file-fault VFS fallback | 4 fault/control workers; `COLD_VFS_MAX_CONCURRENT`=2 reserves at least 2 workers for control and anonymous faults | `PAGER_MAX_FAULT_SLOTS`=128, `COLD_VFS_MAX_CONCURRENT`=2 | `Retry`/`Refused` | n/a | `pager-protocol-contract.md` |

## 3. Outcome mapping

Every existing vocabulary maps onto R7. A cell names the wire word.

| Vocabulary | NotAccepted | Prepared | Committed | Unknown |
|---|---|---|---|---|
| runtime-control `MutationOutcome` | `Rejected(errno)` (`EBUSY` full table is the retryable one) | `Pending` | `Committed` | `Transport(errno)` (client lost the reply: query resolves it) and `Unknown(errno)` (owner cannot establish: a query returns it again; reconcile against the world, never re-launch) |
| loader ABI v4 | `LOADER_WORK_BUSY` (EAGAIN, `pid == -1`, zero progress) | `LOADER_WORK_PENDING` (EINPROGRESS, work id, monotone `completed_bytes`) | terminal status 0 (PID custody transfers) | transport error on BEGIN/POLL; resolved by lease expiry and Job retirement, not by query |
| VFS mutation (`operation_hi/lo`) | pre-dispatch errno | directory cursor `prepared` | `stable`, tombstone until `CHECKPOINT_ACK` | lost reply: same identity replayed from the ordered pending queue |
| pager | `Retry`, `Refused` | none | `Resident`, `Mapped` | none (re-fault re-queries) |
| netd | `EAGAIN` before reservation | reserved replay slot | recorded exact result | stream break on timeout |
| rootd provider ops | none | CHARGE reserved | receipt, idempotent by `(owner, token)` | transport failure replayed once on a fresh lookup, never after a timeout |
| fused IPC reply-receive | pre-commit errno | none | tagged post-commit errno (never retried) | none |
| DVM / storaged | none | none | none | quarantine; an unknown write is never replayed |

`EAGAIN` is `NotAccepted` only as a delivered typed refusal. A lost or timed-out
reply is never `EAGAIN`: a nonblocking byte-moving netd call (`sendto`,
`sendmsg`/writev, `recvfrom`, `recvmsg`) waits the state-mutation lease
(`netd_nonblocking_stream_reply_limit_ms`), netd itself answers `EAGAIN` when
the socket would block (nothing accepted), and a reply that never arrives is
`Unknown`, reported as `ETIMEDOUT` with the stream marked broken
(`record_stream_break`). `EINPROGRESS` is `Prepared`. `ETIMEDOUT`, `EOWNERDEAD` and
`ESTALE` (expired identity) are `Unknown`, not rollback. A service status
outside `1..=4095` (`check_ipc_status`) is a protocol violation and is reported
as `EPROTO`, never as a value that userspace could read as success. A user
buffer that cannot be read or written is `EFAULT` in every IPC syscall
(`user_pointer_error_to_linux_errno`); `EINVAL` is for the mapping requests
only. Allocation failure is `ENOMEM`, not `EIO`. Stale DVM generation has two layers on purpose: a request that names a
superseded generation is refused at storaged's request boundary with `EAGAIN`
before any ticket (vfsd treats it as transient and re-reads `INFO`); a
generation that changes after admission is `ESTALE` at the ticket and is never
retried blindly. `EBUSY` is a
retryable refusal where the owner says so (runtime table full) and a custody
conflict elsewhere (prepared directory cursor); the owner doc names which.

## 4. Deadlines and who owns them

`rustos_user_abi::performance` is the source of truth; an owner may use a
shorter limit, never a longer one.

| Constant | Value | Owner and use |
|---|---|---|
| `IPC_READINESS_QUERY_HARD_LIMIT_MS` | 16 ms | compat: non-consuming readiness queries |
| `IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS` | 100 ms | compat/inputd/devmgrd: policy-only calls; loader cancel cap |
| `IPC_STATE_MUTATION_HARD_LIMIT_MS` | 5 s | compat: close/dup/settle/ACK/epoll control, netd refs and stream send/recv, deferred replay |
| `IPC_BOOT_CONTROL_HARD_LIMIT_MS` | 5 s | initd/rootd boot and control transactions (and legacy `PROCD_OP_FORK` RPCs to `syscalld`) |
| `EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS` | 4 s | loader wire call cap (`loader_client::rpc`) |
| `DVM_STORAGE_BOOT_READY_HARD_LIMIT_MS` | 4 s | storaged boot readiness and first flush |
| `IPC_BULK_DATA_HARD_LIMIT_MS` | 30 s | bulk data; `SERVICE_IPC_TIMEOUT_MS`, bounded-call ceiling |
| `VFS_EXECUTABLE_SNAPSHOT_MAX_LEASE_MS` / `LOADER_APPLICATION_WORK_MAX_LEASE_MS` | 120 s / 180 s | work leases (not call timeouts) |
| `BOOT_TO_UI_TARGET_MS` / `_HARD_LIMIT_MS` | 3 s / 10 s | product target / qualification ceiling; initd's 120 s startup ceiling is diagnostic |
| `MAX_TRANSACTION_LIFETIME_NS` + `TRANSACTION_REPLAY_RETENTION_NS` | 180 s + 60 s | runtime-control identity lifetime + replay window |
| `RPC_IO_TIMEOUT`, `RUNTIME_WATCH_MAX_WAIT_MS` | 5 s, 2 s | runtime-control attempt and watch re-arm |
| `UPDATE_CALL_TIMEOUT_MS` (initd) | 100 ms | rootd `UPDATE_INSPECT` poll: read-only, retried next turn; the interactive-control limit itself |
| `STAGE_RELEASE_CALL_TIMEOUT_MS` (initd), `CALL_LIMIT_MS` (pagerd library read) | 15 s, 5 s | named sub-limits inside `IPC_BULK_DATA_HARD_LIMIT_MS` (const-asserted) |
| `heartbeat::CALL_LIMIT_MS` (svc-runtime; runtimed reuses it) | 250 ms | health pulse: a control call below `IPC_BOOT_CONTROL_HARD_LIMIT_MS` (tested) |
| `VFS_CURSOR_GATE_WAIT_MS` | 5 s (= `IPC_STATE_MUTATION_HARD_LIMIT_MS`) | compat cursor gate; expiry is `ETIMEDOUT`, never `EBUSY` |
| `COMPLETION_TIMEOUT` (storaged), relay watchdog | 15 s, 10 s | storaged completion; Linux relay supervisor |

Shared sub-limits (`COMPLETION_TIMEOUT` of storaged, the initd release-stage
call, the pagerd library read, the heartbeat interval and call limit, the rootd
health timeout, the vfsd→storaged call) are spelled once in
`libs/rustos-user-abi/src/timeouts.rs`, together with the declared orderings
(`NESTINGS`). An ordering that does not hold is listed there as open with its
closing phase; none is open. The two that were (storaged ticket vs the vfsd call
that waits for it, a vfsd chunk call vs the executable snapshot budget) are
closed by derivation, not by constants: vfsd stamps its wait end on the storaged
bulk read and storaged takes `min(ceiling, remaining)` (see `abi/vfs-storage.md`). The remaining
local timers and polls are inventoried by `cargo xtask timeouts`
([inventory](performance/timeout-inventory.md)); `cargo xtask check` fails on a
new untagged site. A site is accepted with
`// timing(<expiry|backoff|heartbeat|hardware|pace|park>): <reason>`.

**Diagnostic scale.** `RUSTOS_TIMEOUT_EXPOSE_SCALE=<1..100>` at build time
multiplies the IPC classes and the manifest limits by one factor (order is
preserved; the kernel and every service read the same value). A path that works
only because a timer expires then stalls for that many times longer. It scales
only what is routed through `timeouts.rs`, so unrouted local timers keep their
product value; evidence from a scaled build is not product evidence and
`formal-contracts evidence` refuses it from a scaled xtask.

An end instant that already exists (a wire `deadline_ns`, a parent
`end_ns()`) is wrapped with `AbsoluteDeadline::at(end_ns)`; passing it to
`after(now_ns, 0)` as `now_ns` is the misuse `at` replaces.

Current `AbsoluteDeadline` users: loader client, loaderd, runtimed spawn, vfsd,
inputd, devmgrd, and `syscalld`'s fork lane (`OperationPhase::NotAccepted` for saturation; standalone `procd` is retired). netd, storaged, rootd, initd, pagerd and
uiserver use their own `Duration`/`Instant` or wire `deadline_ns` and are
reconciled to R5 case by case.

Rules: a retry reuses the stamped remainder and never mints another class
budget; only an early transport break (`EPIPE`, `ENOSYS`) may retry inside a
foreground attempt, never a real timeout; a deadline bounds authority to wait,
not an uninterruptible device operation.

## 5. Cancellation

Cancel revokes the exact reply identity; the callee's work must observe it
([gRPC cancellation](https://grpc.io/docs/guides/cancellation/)). A consumed,
timely reply that already transferred custody (child PID, descriptor) is
honoured even if the caller is scheduled after its deadline. Cleanup consumes
only the remainder, additionally capped (loader CANCEL: remainder and 100 ms);
an expired lease is retired by its server, not by another RPC.

## 6. Anti-patterns (each is a defect)

1. Timeout then a fresh retry of a mutation (new identity after `Unknown`).
2. A receiver parked on a precondition owned by another request (R3).
3. Moving a reply cap off the receiving thread for a `ReceiveThread` (rendezvous
   fast-path) request. Moving it for a `Detachable` request is the design.
4. A timer that polls for completion (loader POLL sleep, supervisor sleep).
5. A fresh constant timeout in a nested call instead of the remaining budget.
6. An unbounded queue or an unbounded drain loop (for example, dispatching
   one Wayland client until `WouldBlock` without a message budget).
7. Mapping an expired reply of a mutation to `EAGAIN`.
8. A synchronous edge that closes a cycle (R9).
9. Slow I/O under an address-space or policy lock.

## 7. Known open defects against this contract

Tracked here until fixed; the evidence is in the cited code. Fixed since the
last revision: the unclassified 30 s literal in `call_vfs_ipc_request_impl`
(now the request class limit), nonblocking netd send/writev (now the
state-mutation lease, `ETIMEDOUT` for a lost reply), the initd/pagerd/runtimed
heartbeat call limits (classified above), existing deadlines now using
`AbsoluteDeadline::at`, and `execveat` rejecting unknown flags with `EINVAL`
while retaining `ENOSYS` for defined but unsupported flags (glibc fallback).
- Loader/VFS ticket clients still poll (up to 5 ms per backoff, clamped to the
  existing deadline); staged ELF storage reads no longer run in the ELF commit
  turn. A completion-driven protocol needs notification back to the ticket's
  exact owner across VFS and loaderd (R6).
- `kill(pid <= 0)` answers `ENOSYS` (no process-group table in ring0); there is
  no Linux errno for "unsupported group signal", so this is an honest refusal,
  not a conformance claim.
- See [the IPC audit](performance/ring3-ipc-audit.md) for remaining slow-path
  work, staging exceptions, and end-to-end proof gaps.

## 8. Verification

| Rule | Proof that must exist |
|---|---|
| R1 | with a SLOW dependency blocked, N SHORT requests are answered within their class deadline |
| R2 | a Detachable reply from a non-receiving thread succeeds once; a second reply and a reply after caller expiry return a typed non-error; a `ReceiveThread` reply from another task is refused |
| R3 | a request whose precondition is unmet returns `NotAccepted` in bounded time and the receiver answers another request meanwhile |
| R4 | mutate the address space or exec generation between prepare and commit: commit fails stale and leaves no residue; undo is idempotent |
| R5 | `deadline` unit tests (`child_timeout_*`, zero cap, exhaustion); a nested call after half the budget gets at most the remainder |
| R6 | with timers limited to deadlines, a completion wakes the waiter; a handler stopped by budget re-arms without an external event |
| R7 | `outcome` tests; drop the reply and repeat the identity: the effect happens once |
| R8 | flood beyond the limit: bounded memory, refusals immediate, SHORT latency unchanged; one client cannot take more than its share |
| R9 | declared-edge cycle check over service call sites; the `vfsd`/`syscalld` heap and affinity exemptions stay asserted |

Focused witnesses cover class admission, short service while a simulated
slow worker is blocked, deadline remainder, and bounded endpoint notification
(source-conformance and `EndpointReceiverWakeup` TLC). These do not prove
end-to-end latency, per-client isolation for every class, or an exhaustive
synchronous call-graph DAG. `cargo xtask check` is not proof of this table.
