# IPC transfer, wait and performance contracts

[Contract index](../contracts-abi.md).

## Handle Transfer

- Bounded cap-transfer via `kernel_ipc_runtime::api::KernelTransferredHandle` + `*_with_handles` endpoint APIs.
- `SYS_RUSTOS_IPC_ENDPOINT_CREATE_WITH_LIMITS` (`0x5255_0060`) takes the owner's immutable request-handle capacity in rdi (0..=16), retaining the existing process ownership, quotas and Job charge. Ring3 service owners declare zero for byte-only protocols; loaderd declares one matching both placement receive paths. Legacy generic endpoint creation still accepts the full transfer bound. The handle-call syscall checks shape before exporting descriptors, and runtime enqueue independently rejects an incompatible batch before message/reply publication, waiter consumption or scheduling-context transfer. Failure is EINVAL, not a silently dropped request. No named-service policy table is added in Ring0.
- Byte-only recv/take wrappers must fail with `BufferTooSmall` when a queued message contains transferred handles. Byte or handle capacity refusal preserves the exact queued request and caller-owned transfer custody, allowing a capable receiver to retry or the caller to cancel. Older paths must never silently drop capabilities.
- Transferred handles require nonzero transfer ticket + `HandleRights::allows_transfer()` true.
- The only Ring3 handle-transfer authority wire is exactly 24 little-endian
  bytes: nonzero `transfer_id: u64`, nonzero random `nonce: u64`, and nonzero
  kernel-minted `batch_generation: u64`.
  Ring3 bytes are never copied into `KernelTransferredHandle`, a Rust enum,
  padding, discriminants, references, or pointers. Decode produces the typed
  ticket only after exact-length and nonzero checks; malformed bytes return a
  bounded ABI error without constructing or consuming authority.
- The registry matches ID, nonce, and batch generation and consumes the whole
  batch exactly once. A forged, stale, zero, or replayed ticket cannot remove
  the live entry. The Kani harnesses cover the 192-bit ticket input partition
  and canonical round-trip; `ipc-handle-transfer` separately models typed
  registry lifetime. Harness coverage is not itself evidence that a
  verification run passed.
- Pending transferred-handle entries are owned by the process-handle substrate,
  not an isolated compat cache. An endpoint message that is cancelled,
  peer-closed before receive, rejected after receive-output validation, or
  abandoned by caller task exit must return every opaque descriptor for exactly
  one substrate drop. Successful receive installs the whole validated batch;
  duplicate/stale descriptors and partial installation must fail closed.
- `AF_UNIX` sockets (including `SCM_RIGHTS` descriptor passing and
  `SCM_CREDENTIALS`/`SO_PEERCRED` peer credentials) are handled in Ring0 by
  `UnixSocketHandle` (see [Unix Socket ABI](unix-socket.md)). Initial netd
  `AF_INET`/`AF_INET6`/`AF_NETLINK` socket references use version-2 reply-bound
  publication, never direct target-process fd installation. The exact timely
  reply take owns a validated one-entry batch; invisible slot reservation and
  the final deadline check precede atomic fd commit. Failed binding leaves
  discard with netd; successful binding transfers abandonment cleanup to the
  kernel transfer-drop owner. See [Network Surface](policy-display.md#network-surface-netd).
- Supervisor services draining independent brokers must use `SYS_RUSTOS_IPC_TRY_RECV`, not blocking `SYS_RUSTOS_IPC_RECV`. Their *idle* wait is `SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED`, not a timer; see the IPC Wait Discipline section.
- FD-table transfer goes through `kernel_ps::api::TransferredHandleEntry::from_entry` + `HandleTable::install_transferred`. Source class + rights must permit descriptor transfer; directory FDs are file capabilities and transferable for VFS migration.
- Userspace handle-aware IPC: `SYS_RUSTOS_IPC_{CALL,RECV,REPLY}_WITH_HANDLES` with `Ipc*WithHandlesArgs`. Send handles = Linux fd arrays; received handles install into receiver fd table and return as `i32` fd arrays + `u16` count. `recv_fd_count_ptr` mandatory even when no handles returned. Counts bounded by `IPC_MAX_TRANSFER_HANDLES`.
- Explicit authenticated descriptor receive uses `SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER` (`0x5255_0058`, 80-byte versioned args) or `SYS_RUSTOS_IPC_REPLY_RECV_WITH_HANDLES_AND_SENDER` (`0x5255_0059`, 112-byte args with the legacy fused envelope as its prefix). Both return kernel-stamped sender PID/TID alongside descriptors. The 56-byte legacy handle-only and 88-byte legacy fused layouts are unchanged. All request/reply/sender/fd outputs copy out under one retained MM before exact descriptor publication; byte-only messages write a zero fd count without reserving slots.

## Register short-message ABI

Opt-in `SYS_RUSTOS_IPC_REGISTER_{CALL,RECV,REPLY_RECV,REPLY}` (`0x5255_0052..55`)
in default mode (`R9=0`) passes at most 16 bytes in GPRs without user pointers,
argument blocks, or handle transfer. The exact input/output register map, shape validator and
compiler-clobber-aware wrapper live in
`libs/rustos-user-abi/src/syscall/ipc_registers.rs` (re-exported through `syscall`).
CALL requests are 1..=16 bytes; replies may be empty. RECV has a fixed 16-byte
capacity. Oversized/handle-bearing traffic keeps the existing buffer/grant
semantics through the buffer slow mode below.

### Common service fastcall entry and buffer slow mode

`rustos-svc-runtime::syscall::{syscall0..syscall6}` routes IPC data operations
through these same four fastcall entries. Services with local syscall wrappers
use its `try_fast_ipc` bridge; libc-based data calls in initd/runtimed use the
common native wrappers directly. Ordinary Linux syscalls, endpoint registration,
lookup/wait and other control/broker operations retain their original entry.
The bridge returns raw `-errno`, never libc's `-1` plus thread-local errno.

`R9=IPC_REGISTER_BUFFER_MODE` (1) selects the buffer slow mode: RDI points to
`IpcRegisterBufferArgs` (56 bytes: operation followed by six u64 argument words),
and RSI/RDX/R10/R8 must be zero. Only CALL, bounded CALL, handle CALL variants,
RECV/TRY_RECV (including sender/bounded/handle variants), REPLY/handle REPLY and
fused REPLY_RECV are allowlisted, in their exact matching entry family.
Linux syscalls, control operations and recursive fastcalls are forbidden.
`kernel/compat/src/user/syscall/linux/ipc_ops/registers/buffer.rs` fault-revalidates
and snapshots the block before dispatch, validates the family, then executes the
original handler **once**. The block and closed allowlist are defined in
`libs/rustos-user-abi/src/syscall/ipc_fast_buffer.rs`. User-copy validation,
capability ownership, handle tickets, deadline budgets and pre/post-commit
error tags remain unchanged. Buffer mode returns only RAX; all register
payload/metadata outputs are zero on success and failure. It uses the same
opt-in FP/control-state contract and finalizers as the short mode.

Buffer-mode selection does not imply queued transport: bounded byte-only CALLs
may attempt the same inline rendezvous as ordinary CALLs. The absolute deadline
is fixed before transport selection and capped across rollback/fallback; expiry
before or during response observation wins over returning a response. Register
CALLs share one inline reply-wait protocol for queued and rendezvous replies,
including direct syscall-frame parking on initial and spurious waits. Plain
register RECV also parks directly; its errors remain ordinary errno, while
REPLY_RECV retains the reply-committed tag. Both queued and rendezvous byte-only
REPLY_RECV completions carry exact reply/context custody into the same deferred
settlement-and-receive path. Handle-bearing operations retain their owning
transfer cleanup; remote peers retain remote wake/IPI scheduling.

A refused reply-wait arm is not by itself a permanent failure. A previous
refused reply wake can still own the slot's publication phase until its retry
runs at a scheduler entry, and every arm is refused meanwhile. The request is
already enqueued, so the waiter yields and re-samples the deadline instead of
cancelling; the fast-call path rolls back and falls through to this bounded
retry (`FallbackDeadlineArm`). Refusals never acquire a turn-count ceiling:
256 scheduler entries are neither a duration nor proof of an invalid argument.
The retained exact caller and original absolute deadline authorize every retry;
loss of that subject returns `ESRCH`, and expiry returns `ETIMEDOUT`. Yielding
enters the scheduler that services the deferred publication; no new call or
reply deadline is created. A fast call whose
receiver already owns the request still cancels exactly as the slow path does.

The typed `ipc::{call,recv_with_sender,reply,reply_recv_with_sender}` helpers
select pure registers when the exact shape fits, through
`libs/rustos-svc-runtime/src/ipc/fastcall.rs`. Receive capacity must be
**exactly 16**, not merely at most/at least 16: smaller buffers must not consume
an oversized request; larger buffers promise to accept traffic beyond the short
image. Other shapes, finite deadlines and handles select the buffer ABI mode
before execution; an eligible byte-only call may still use kernel rendezvous. A syscall error or committed reply is never retried in another mode.
The unsafe typed helpers require their own input/output ranges to remain valid;
raw syscall helpers retain kernel fault validation of arbitrary user pointers.
Large protocols are not silently truncated or migrated to a new wire format.

The register ABI preserves process endpoint authorization, exact reply
generation/rights, deadlines/cancellation, funding custody, fairness and
arm/register/recheck/commit invariants. For `<= 16` B fast-hit calls,
`kernel-ipc-runtime` uses an objectless virtual rendezvous slot
(`virtual_rendezvous.rs`, virtual token low 16 bits zero, strictly disjoint
from `REPLIES` slab handles, falling back transparently to the `REPLIES` slab
on virtual-slot saturation), and `kernel-ps` switches eligible same-CPU pairs
via per-CPU `RunOwnerState::Paired` custody (`scheduler/pair.rs`) and
`DirectSwitchResult` without fabricating a 432 B synthetic `SavedContext`.
A fast reservation decline rolls back before the existing queued fallback;
remote/unparked peers still work. REPLY_RECV authenticates the next endpoint
before consuming the old capability, and uses the existing post-commit errno
tag. Receive metadata is kernel-authenticated; error outputs and unused payload
bytes are zero. Both buffer/register interoperability directions are supported.
The buffer ABI retains its fault-recoverable user-access validation unchanged.
Pointer-free short handlers obtain `(task, exact live process identity)` from
`kernel_ps::api::current_user_ipc_identity`: IRQ-stable installed Current binding
plus the generation-bound live process publication, with the existing lifecycle
fallback for a missing publication. They acquire no retained MM/process
allocation loan and do not bind or walk user pages. This snapshot permits IPC
identity/owner checks only, never user-memory access. Exec/exit/stale-slot
refusals remain mandatory; diagnostic PID/TID publications are not authority.

A rendezvous frame carries up to one maximum IPC message (64 KiB) each way.
Messages above the 256-byte inline image use one shared **ownership slot**,
not shared user memory. `RequestReady` holds the entire request payload;
`RequestTaken` has moved it to the receiver; only then can `ResponseReady`
hold the entire response. A large user CALL copies once into a fallibly reserved pooled payload while
validating the full declared reply range under the same retained-MM access
(`copy_from_retained_user_uninit_and_validate_write`). Refusal before
publication leaves it with the sender; only exact `RequestReady` rollback
returns it for queued retry, reusing the fixed absolute service deadline
without renewing it (`UserCall::Queue`). A receiver that
already took the request forbids resubmission. REPLY and fused REPLY_RECV
move their snapshot only after checking the live reply, receiver, state and
capacity. A non-rendezvous reply retains that snapshot for process-authorized
queued completion. Borrowed spills are prepared outside slot locks. A larger
declared reply capacity is still preflighted in full but capped for transport.

After a blocking receive resumes, a non-enrolling take checks the addressed
frame and the priority queue under one endpoint guard. It cannot consume an
owner notification. A miss still arms the exact wait and rechecks under the
endpoint guard before blocking. Capacity refusals preserve the request. An unfused `REPLY` holds its caller's wake until
the same task's next blocking receive (or its next syscall or scheduler entry).

The transport still owns its existing fixed frame, but short request/response
return images are specialized to 16 bytes, rather than copying 256-byte arrays
through every Rust layer. Exact object-slot or virtual-rendezvous transactions,
caller/receiver checks, receive capacity refusal before consume, terminal
response overflow retirement, and queued/large-message fallback preserve the
same ABI semantics. The scheduler's resident lane, per-CPU paired custody
(`scheduler/pair.rs`), `DirectSwitchResult` fast switch, and `take_inline_reply`
direct syscall-frame resume switch eligible peers cleanly; see [IPC lane](../performance/ipc-lane.md)
and [IPC rendezvous](../performance/ipc-rendezvous.md). Formal custody and
token-disjointness invariants are registered in `ipc-register-rendezvous/IpcRegisterRendezvous`
and `scheduler-owner-word/SchedulerOwnerWord`.

Only these four opt-in syscalls declare all enabled FP/vector **data**
(x87/MMX/XMM/YMM and, when enabled, ZMM/opmask) caller-clobbered; x87
status/stack state is reset. The entering
x87 control word and MXCSR remain preserved. Entry retains those controls and
an immutable mode marker beyond the normalized scheduler frame, omitting the
ordinary XMM stack image only for these four Linux operations. A GS-private ABI
selector is installed with the exact retained architecture's kernel stack on
initial/current/generic/lane returns. Rust checks it against the entering ABI
and operation before dispatch; the unused legacy GS task pointer is not a
selector. Other ABIs/operations still save their entering XMM before Rust.
The exact-task
SIMD image owns the active marker across blocking/migration; image replacement
and terminal release clear it. Only admitted IPC lane save/restore may omit the
full image while that marker is active. The interrupt prefix still preserves
all kernel-continuation XMM. Ordinary/asynchronous scheduler transitions still
save/restore full state, including preemption inside a wide-SIMD bracket; no
wide bracket may span an admitted IPC lane yield.

Both SYSRET and deferred saved-user IRET finalize before exposing a user image:
mask IRQs, clear enabled vector data and all eight physical x87/MMX registers,
restore entering controls, retire the exact-task marker. Deferred IRET also
zeros its explicit XMM image before the generic scheduler capture. FNINIT alone
does not clear physical data. The linked-image audit permits only these named
custody instructions, not general x87/FP arithmetic. Ordinary syscall data
preservation is unchanged. Resident lane switches and direct parked-register
resumes leave through the same finalized syscall return boundary; generic
saved-user IRET remains available where direct return is not admitted.
`syscall-simd-lifecycle` distinguishes lane elision, full asynchronous custody,
marker retirement/rebinding and both finalized return routes.

References: [AMD64 psABI](https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/master/low-level-sys-info.tex),
[Rust clobber_abi](https://doc.rust-lang.org/reference/inline-assembly.html#abi-clobbers),
and [Intel FNINIT semantics](https://www.felixcloutier.com/x86/finit:fninit).

The isolated `ipc_rt_intra_process_register_reply_recv` probe keeps the buffer
control's 16-byte echo, ordered TSC stamps, 2,000 warmups, all 20,000 samples,
STOP/join checks and CPUID anchor. Its untimed preflight checks 1..=16-byte
padding, malformed input, queued fallback, rejected fused endpoint without reply
consumption, duplicate reply refusal and mixed-ABI peers. Untimed assembly
witnesses seed x87/vector data, capture immediately after SYSCALL and check
sanitization plus distinct preserved controls on caller/server, including
blocking/error paths; an ordinary syscall checks the preservation control.
`apps/ipcbench/src/ipc_service.rs` also preflights the buffer slow mode: bad
pointer/non-IPC rejection, 16/32-byte exact echoes with untouched destination
tails, authenticated PID/TID, finite deadlines, fused receive and large reply,
and physical FP clearing/control preservation through all four entry families.
These preflights are untimed, not additional measured probes.
It is a same-address-
space measurement, not evidence of a cross-process/CR3 cost reduction. Existing
IPC models cover the unchanged transport/custody transitions; this wrapper adds
no cell/epoch state to refine.

## IPC Wait Discipline

- Kernel-originated byte-only service calls first try the same rendezvous
  (direct-switch) transport that user `SYS_RUSTOS_IPC_CALL` uses, with the reply
  deadline computed once up front, and fall back to the queued transport with
  that same deadline when the rendezvous is refused (no parked receiver at the
  front of an idle endpoint, empty or over-64 KiB request, preemption disabled
  or a spinlock held, no user identity, scheduler refusal). Reply authority is a
  per-call property, `ReplyAuthority` (`ipc_ops.rs`), chosen at the call site:
  `ReceiveThread` is eligible for the rendezvous, whose frame is pinned to the
  receiving task, so the service must answer that request on the thread that
  received it (a reply from another thread of the process is refused with
  `EPERM`); `Detachable` never uses the rendezvous, so the queued transport lets
  any thread of the receiving process complete the reply and the receiver may
  hand the reply capability to an executor. A caller timeout cancels the reply
  capability, so a late executor reply fails typed (`-EINVAL`/`-EPIPE`, which
  `rustos_svc_runtime::ipc::reply_detached` reports as `ReplyOutcome::CallerGone`,
  not an error). A call site that does not choose gets the service default
  (`ReplyAuthority::service_default`: `VFSD`, `LOADERD`, `STORAGED`, `INPUTD`,
  `ROOTD`, and `UISERVER` default to `ReceiveThread`; `VFSD` explicitly overrides
  `FSYNC` and cold `LIBRARY_READ` to `Detachable`). Services with mixed inline
  and worker-delegated operations choose `ReplyAuthority` per call:
  - `LINUX_SYSCALLD`: `ReceiveThread` except `fork_lane`, `file_map`, and
    non-eligible `Win32CompatBulkHeader` ops (`PROCD_OP_FORK`, legacy
    `procd_op_is_slow` wire constants; standalone `procd` is retired).
  - `NETD`: `netd_reply_authority` for byte-only ops and
    `netd_prepared_socket_reply_authority` for prepared-handle ops (non-ICMP
    `SOCKET` and nonblocking `ACCEPT` use `ReceiveThread` when
    `netd_release_lane_clear()`, aligned to `closes.len() < CLOSES_PER_TURN`
    (8); ICMP `SOCKET` and blocking `ACCEPT` stay `Detachable`).
  - `DEVMGRD`: `devmgrd_ioctl_reply_authority` uses shared
    `devmgrd_ioctl_delegates_to_worker` (`libs/rustos-user-abi/src/syscall.rs`);
    `authorize_render_open` / `release_render_lease` use `ReceiveThread`; `OPEN`
    (`SYS_RUSTOS_IPC_REPLY_WITH_HANDLES`), `app_buffers`, and the 7 delegated
    ioctls stay `Detachable`.
  - `SESSIOND` (`runtimed`): `sessiond_reply_authority` keeps
    `SPAWN_WIN32_CHILD`, `ACTIVATE_CHILD`, and waitable console
    `READ`/`GRAPH_READINESS` (`arg1 != 0`) `Detachable`; other ops use
    `ReceiveThread`.
  - `PAGERD` blocks in `pager_rendezvous::fault_wait` and only polls its generic
    endpoint with `try_recv`; `INITD` owns only a notification endpoint; neither
    is in `service_replies_on_receive_thread`.
  Rendezvous frames also carry optional `prepared_reply_handles`
  (`FastCallFrame`, taken via `take_fast_endpoint_response_with_handles` /
  `api::endpoint::take_fast_response_with_handles`). `bind_prepared_reply_handles_for_process`
  binds onto a `RequestTaken` fast frame (rejecting virtual tokens cleanly and
  retaining caller handles on failure); `take_fast_endpoint_response_inline<N>`
  refuses (`BufferTooSmall`) without retiring when prepared handles are attached;
  and `cancel_endpoint_call_with_transfers` / `cancel_endpoint_calls_for_task`
  reclaim attached handles on caller cancellation/exit.
  Rendezvous calls skip the Job `IpcMessage` charge, as other fast calls do.
- Idle server workers parked in `EndpointObject::waiting_receivers` are pushed
  to the front (`push_front`, LIFO) so sequential calls keep hitting the
  warmest paired worker on the same CPU; queued requests in `pending_messages`
  and `pending_system_messages` remain strictly FIFO.
- A user-created endpoint and every reply capability queued through it are
  owned by the creating **process**, not a single creating task. Any worker in
  that process may receive/reply; a different process must receive `EPERM`
  without consuming the request or reply. Process exit closes all of its
  process-owned endpoints and wakes pending callers; individual task exit only
  removes that task's waiter/caller state. Do not weaken this to globally
  guessable endpoint or reply IDs, and do not regress service worker threads
  such as `uiserver-display-policy` to creator-task-only ownership.
- Endpoint creation reserves its fixed owner ledger before queue allocation or
  slab publication. A process owns at most 32 endpoints, a task-owned substrate
  endpoint owner at most 8, and 64 of the 512 global endpoint slots remain
  unavailable to process/task owners. Allocation or publication failure returns
  the exact reservation; process exit returns it only after the owned endpoint
  has been removed and its waiters have been settled.
- Shared-region admission is charged to the creating process through display
  and DRM surface creation. One object is at most 256 MiB, global admitted bytes
  are at most 512 MiB, and one process owns at most 64 objects and 128 MiB.
  Handle close transfers the object to deferred backing reclaim without
  returning object or byte quota. Only completed physical reclaim returns that
  charge. The process table separately caps one process at 128 attached tasks,
  so a single subject cannot consume more than half of the 256 scheduler slots.
- Public `SYS_RUSTOS_IPC_CALL` and handle-transfer call syscalls keep blocking
  Send/Receive/Reply semantics. Do not add a public timeout ABI for generic
  Linux ELF or Windows PE callers.
- Kernel compat calls into policy services may use a bounded internal deadline.
  On timeout, compat cancels the reply cap so queued and already-received
  endpoint calls cannot be completed by a late reply. Timeout cancellation
  records an `ipc-reply-timeout` milestone with the reply cap, caller task, and
  cancellation status. This high-frequency milestone stays in the bounded
  in-kernel milestone ring and appears in an explicit postmortem dump; it must
  not emit a synchronous debugcon line for every readiness timeout.
- Endpoint process-owner teardown wakes both pending callers and tasks blocked
  in receive on that endpoint. Task exit must also prune stale receiver
  waiters owned by the exiting task from every endpoint.
- A single-endpoint service may block in `SYS_RUSTOS_IPC_RECV`. Supervisors
  with multiple independent event sources must still *drain* with
  `SYS_RUSTOS_IPC_TRY_RECV` / `rustos_svc_runtime::ipc::try_recv`, because a
  drain pass has other sources to visit and may not block on any one of them.
- A supervisor that has finished a drain pass with no work must idle in
  `SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED` on its endpoint, not in a timer.
  The deadline is the soonest of its own pending deadlines, while a request
  that does arrive is serviced on arrival. A source that is not the endpoint
  (a socket, a worker thread) ends the same wait with
  `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY` below instead of shortening the deadline to
  a polling interval. A flat sleep between drain passes is
  no longer acceptable: it places the whole idle interval in front of every
  synchronous caller, which is how a 10 ms supervisor sleep became the dominant
  term in keystroke latency. `EAGAIN` from the bounded receive means the budget
  expired with nothing queued and is the same "no work" answer `try_recv` gives.
- `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY` (`0x5255_0069`, `rdi` = endpoint) is the
  Ring0 mechanism that lets one wait point observe events that are not IPC
  requests. Only a thread of the endpoint's **owning process** may call it
  (`EPERM` otherwise, `EINVAL` for a dead endpoint, `EINVAL` with no user
  process). It never blocks, owes no reply and does not call the endpoint, so a
  worker can never deadlock against the loop it wakes. It latches one
  coalescing bit on the endpoint and wakes any parked receiver. The bit is
  consumed only by a *bounded* receive (the deadline form), which reports it as
  `EAGAIN` (the same "no request" answer an expired budget gives) after first
  offering any queued request, so a notification can never hide a request or
  be delivered ahead of one. An unbounded `SYS_RUSTOS_IPC_RECV` neither
  consumes nor observes it. The protocol is: the producer publishes its result
  on its own channel first, then notifies; the loop reads the channel on its next
  turn, so a lost or coalesced notification costs at most the loop's backstop
  wait, never a result. The notification is policy-free and carries no data.
- `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW` (`0x5255_006a`, `rdi` = endpoint,
  `rsi` = service id) lets a *provider* end a client's wait. The endpoint's
  owning process (`EPERM` otherwise; `EINVAL` for a dead handle or a service id
  of 16 or more) records the service in a 64-bit set on the endpoint, and
  `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY` then also accepts a caller that currently
  owns that service (judged from the registry's stable publication tuple, so a
  publish in flight fails closed). The grant names the *service*, not a pid: a
  restarted provider keeps it, and a process that stops owning the service
  loses it with no revoke call. It is idempotent, never cleared before the
  endpoint dies, and grants nothing beyond that one early return. The client
  side is `rustos_svc_runtime::completion_wait::CompletionWait`, a bounded pool
  (32) of private wait endpoints, one per concurrent waiter because the latch is
  per endpoint. The wait is a hint: the result is always re-read through the
  request path, and `None` (no slot, grant refused) falls back to the caller's
  own fixed delay.
  `CompletionPacer` wraps it for a "wait for the provider, then re-read" loop:
  park, read once, park again, bounded by
  `timeouts::COMPLETION_WAIT_BACKSTOP_MS` (and the request deadline). A
  park ending near its deadline followed by a ready result cannot distinguish
  scheduler delay, actual expiry, or a producer publishing between the two.
  It does not disable a later request's notifications.
- A service that answers a request the caller is blocked on may hold the reply
  capability instead of answering "not yet", provided the wait budget it honours
  is statically below the caller's own IPC class deadline, the number of held
  capabilities is bounded, and every held capability's deadline is folded into
  the service's idle wait. Netd's deferred local polls and runtimed's parked
  console reads are the two kernel-IPC instances; both consume request state
  into the reply before it is sent, so a budget above the caller's class
  deadline would hand consumed bytes to a capability compat had already
  cancelled.
- The same discipline applies where the reply capability is a held AF_UNIX
  connection rather than a kernel reply cap, with one difference: there is no
  compat-side cancellation, so the bound that matters is the *caller's* socket
  deadline. Runtimed's `OP_WATCH_RUNNING_PROGRAMS` is the instance. A held
  socket and a hung server are indistinguishable to the caller, so a parked
  watch must re-arm on a budget the client's I/O deadline comfortably exceeds
  (`RUNTIME_WATCH_MAX_WAIT_MS`, asserted at no more than half of `RPC_IO_TIMEOUT`),
  and the number of parked connections is capped by `MAX_RUNTIME_WATCHERS`.
  Past that cap the server answers immediately, which degrades a watcher to the
  poller it replaced instead of pinning descriptors.
- devmgrd's ioctl **routing** answer is memoized in compat; its **authorization**
  answer never is. `ioctl_route(request_number)` is a pure total function of the
  request number - no fd, pid, credentials, or session reach the decision - so
  asking per call spends a broker round trip deriving a constant.
  `DEVMGRD_IPC_OP_IOCTL_AUTHORIZE` is the opposite: it reads the caller, and the
  forwarded path pays it on every call. The memo is keyed by devmgrd's service
  registration epoch, because the routing table is compiled into that service
  and a restart may be a different binary. Measured at 8 vCPU, the uncached
  query was half of roughly ten broker round trips per keystroke, and those
  round trips were 98% of a 36 ms median key-to-pixel latency - time invisible
  to every phase uiserver times, because it is spent waiting for the echo rather
  than doing work.
- A console has two observers with opposite interests, and each needs its own
  readiness subject. A shell waits to *read its own session*; a compositor waits
  for *anything it draws* to change. Only the first existed, so the second ran a
  fixed-interval snapshot loop - the last timer between a shell writing and a
  pixel changing. `COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS` is the
  second subject, published on the wait set under
  `SESSIOND_CONSOLE_GRAPH_OBJECT_ID` (zero, which no live session handle can
  be). This is the object-signal shape commercial microkernels use for exactly
  this problem: Genode's `Terminal::Session::read_avail_sigh`, a Zircon readable
  signal observed through a port, a QNX `ionotify` armed pulse.
- The graph token must advance in `advance_graph_generation` and nowhere else,
  and every compositor-visible mutation must go through it - session create and
  remove as well as output and echoed keys. A publication forgotten at a call
  site is silent, and it strands a waiter that has deliberately stopped polling.
- `CONSOLE_IOCTL_WAIT_GRAPH` takes the direct console-broker rail rather than
  the devmgrd forward every other console ioctl uses. devmgrd serves its clients
  from one loop, so a reply held there would stall every unrelated device ioctl
  for the whole park; console read, write, and per-session readiness already
  route direct for the same reason. Compat authorizes it instead, on the console
  handle itself, since a manager view is not session-bound.
- `SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS` is a re-arm interval, not a latency. The
  edge answers every parked wait in the pass that produced it; the bound only
  decides how often an idle compositor asks again, and it must stay statically
  below `IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS`, the class deadline that carries
  the call.
- A change token must not change when it is observed. Reporting one is a read:
  a handler that advances the value it reports tells every caller that
  everything changed, every time, and a caller that reacts to change then
  reacts continuously. `CONSOLE_IOCTL_SNAPSHOT_SESSIONS` violated this by
  raising its reported `output_generation` to a counter the handler itself
  incremented, which put uiserver's console-refresh worker and the render loop
  into a permanent spin against the endpoint carrying shell keystrokes. Bump a
  token where the state changes - `write_to_session`, an accepted key event -
  and nowhere else.
- A change edge must be derived from the bytes the reply would carry, not from a
  counter bumped at each mutation site. A counter has to be incremented
  everywhere the watched state is touched, and forgetting one site fails
  silently: the watcher parks straight through the change it asked about.
  `running_programs_digest` hashes the reply itself, so a mutation that does not
  alter the reply is correctly not an edge, and one that does cannot be missed.
  The digest never travels - server and client compute it over identical bytes.
- Rootd and runtimed use the shared `IPC_CONTROL_DRAIN_BUDGET` to process at
  most 32 already-queued control requests before returning to lifecycle,
  launch, catalog, and socket work. The kernel's 64-call endpoint admission
  ceiling is compile-time required to retain two such bursts. Do not sleep or
  run unrelated policy after every single ready request, and do not replace
  this bound with an unbounded drain; both changes can violate a synchronous
  caller's 100 ms interactive-control rail under SMP contention.
- Blocking receive has one endpoint-slot linearization point for the
  poll/arm/register race. If a message is already pending when receiver
  registration acquires that slot, the syscall re-polls without publishing a
  waiter. A waiter may exist only while the queue is empty; retaining one on
  the pending fast path creates stale wake and synchronous-handoff authority
  for a task that never blocked. The executable refinement is
  `formal/endpoint-receiver-wakeup/EndpointReceiverWakeup.tla`.
  A fast frame pinned to another authenticated receiver is not work for this
  receiver: combined receive skips that frame and may take queued work or
  register its own waiter, without consuming or unpinning the frame. The
  standalone exact fast-frame take still rejects a foreign receiver with
  `PermissionDenied`. Capacity rejection publishes no waiter for its caller.
  A timer/ordinary wake may withdraw the exact typed receive phase before
  resumption removes its runtime waiter. Popping that stale waiter must not
  cancel an otherwise valid original queued reply: cold publication retains
  only the SAME donor's live `AwaitingReceiver` custody for an already runnable,
  unarmed/unblocked receiver. It grants no generic wake, early worker funding,
  FIFO or execution right; only actual later receive binds the worker. A foreign
  typed arm or absent/wrong reply reservation still refuses the handoff.
  `ReceiverMismatch` returns before any scheduler effect, so while the exact
  receiver still holds its receive phase on that endpoint the cold call retries
  the same handoff a bounded number of times (`RECEIVER_REFUSAL_RETRIES`)
  before failing with ENOSPC.
  A refused cold call wake must not strand the receiver it popped: after the
  caller cancels its request, a receiver that still holds its typed receive
  phase for that endpoint is republished at the waiter front with capacity 0
  (as the fast-path rollback does), so the next call can wake it. Without this
  an armed receiver commits its block outside the waiter list and every later
  call to the service times out (8-vCPU boot stall, 2026-10-20).
  A cold producer's own funding bind is not evidence of request delivery:
  frame/queue admission can still refuse after that bind. The late
  already-dispatched exception is allowed only when this producer did not bind
  funding. Its own failed wake still returns failure. The adapter may retain
  the SAME reply only if it independently completed, or earlier admission
  succeeded and runtime confirms actual nonempty-request consumption plus the
  exact live message/reply/immediate-caller custody under Message -> Reply
  leaves. A queued, uncustodied, mismatched, consumed or recycled edge cannot
  certify receipt. This observation grants no wake or replacement budget;
  otherwise the sender cancels the exact request/custody rather than sleeping
  on an unserved request.
- A single-endpoint byte-only policy service may complete its current reply and
  enter the next sender-authenticated receive through
  `SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER`. The syscall accepts only the exact
  versioned `IpcReplyRecvWithSenderArgs` shape. Endpoint ownership, response
  input, request capacity, and every next-request output range are validated
  before the old one-shot reply is consumed. A normal negative errno is
  therefore pre-commit. A receive error after reply completion is encoded
  below Linux's `-4095` errno range with
  `IPC_REPLY_RECV_COMMITTED_ERROR_BASE`. The admitted raw partitions are
  non-negative success, `-1..=-4095` pre-commit errno, and
  `-4097..=-8191` post-commit errno; `-4096`, `<= -8192`, and `i64::MIN` are
  fail-closed ABI violations rather than retry states. Ring3 may retry the old
  cap only after a decoded pre-commit errno and must never retry it after a
  tagged post-commit result. A non-negative result both proves reply completion and
  reports the next request length. The receive half reuses the endpoint
  check-arm-recheck waiter protocol and retains the exact awakened caller's
  bounded synchronous scheduler custody. Handle-bearing reply/receive remains
  on explicit syscalls; the byte-only fused path may not drop, infer,
  or partially install handles. The explicit handle+sender fused extension
  validates fd-array/count outputs before reply consumption and carries the
  same exact deferred reply custody into the shared receive state machine.
  It never falls back to a handle-unaware register receive. The executable transaction is
  `formal/ipc-reply-recv-transaction/IpcReplyRecvTransaction.tla`.
- root-supervisor services that authorize subjects may use
  `SYS_RUSTOS_IPC_{TRY_RECV,RECV}_WITH_SENDER` to receive the caller PID/TID
  stamped by the kernel. Payload subject fields are not trusted unless they
  match this sender identity. Use the blocking variant only when the supervisor
  has no independent event source that must be polled before the next IPC.
- Sender binding is mandatory for every published policy-service ingress, not
  only rootd. Direct user requests require a nonzero exact PID/TID match.
  Kernel maintenance uses `(0, exact_live_kernel_task_id)`, obtained only from
  an exact live task pin with no user process/ABI binding. Ordinary, register
  and handle-bearing queued receives attest the same identity. A missing,
  stale or incomplete task remains `(0,0)` and is never kernel authority.
  Each service explicitly admits its supported kernel operations; netd limits
  this namespace to CLOSE/ACK/ACK_BATCH, while pagerd admits its region-edit
  maintenance contract. VFS maintenance stamps the executing kernel task too.
  Service-to-service delegation is explicit: the receiver rechecks
  `SYS_RUSTOS_IPC_VALIDATE_SERVICE_OWNER` for the kernel-stamped sender PID on
  every delegated request and never caches the result across exit, revoke, or
  endpoint republish. Sender identity, lookup admission, object rights, object
  generation, and exact response binding are cumulative checks. The complete
  ingress registry is `formal/trust-boundaries.tsv`.
- IPC stability changes are substrate only. Service restart, admission, routing,
  and policy decisions stay in `rootd`/`syscalld`/`vfsd`/`loaderd`/other owning
  services, not in new ring0 policy tables.

## IPC Performance Acceptance

- Kernel entry to the first completed private-compositor frame has a 3-second
  optimization target (`BOOT_TO_UI_TARGET_MS`). Interactive-desktop acceptance is
  the 10-second `BOOT_TO_UI_HARD_LIMIT_MS` ceiling, with the mutable-volume
  readiness rail at 4 seconds (`DVM_STORAGE_BOOT_READY_HARD_LIMIT_MS`). The
  current KVM smoke runner does not enforce a separate first-frame deadline: when
  GUI surfaces are requested it includes `uiserver: gpu-compositor active
  contract=3` in the markers checked against the configurable overall readiness
  deadline, whose clock starts after both guest processes exist. Therefore a
  passing smoke alone does not prove the 3-second target or the 10-second ceiling. The required first
  retained-scene gradient is published by a bounded `uiserver` bootstrap
  worker before that worker self-demotes for the optional full background;
  the GPU marker may not be synthesized from a CPU-only frame. Storage-only
  validation is excluded because it intentionally launches no UI.
- A service dependency is checked once per publication epoch. Supervisors use
  deferred-start plus exact-PID endpoint wait when they own the child. A child
  activated behind an already-proven dependency performs at most one admitted
  lookup and lets its bounded supervisor retry own transient failure; it may
  not wrap a synchronous lookup in a yield/sleep retry loop.
- A frame/present turn permits zero synchronous policy-service IPC. Display
  submit is a direct capability-checked broker operation; provider policy,
  catalog reads, console routing, filesystem access, and logging run outside
  that turn. The CPU-side frame target is 8 ms and the completed frame limit is
  16,667 us. Input arrival to visible cursor progress is capped at 50 ms.
- Readiness check-arm-recheck may perform one query per distinct provider in
  each scan. Duplicate FDs sharing one provider observation are deduplicated,
  and every query uses the shorter of the remaining application deadline and
  16 ms. A timeout cannot restart the whole scan or hide readiness already
  found elsewhere.
- Deferred VFS checkpoint/replay maintenance and Ring3 provider cleanup run
  only in the dedicated `nucleus_service_cleanup_task` (separate from
  `nucleus_housekeeping_task`, which runs only pure non-blocking kernel
  materialization/reaping so Ring3 service IPC can never deadlock thread
  spawning or slot reclamation). Deferred replay consumes at most one bounded
  transaction per yielded turn, under the 5 s state-mutation lease
  (`IPC_STATE_MUTATION_HARD_LIMIT_MS`, `ServiceIpcClass::StateMutation`): the
  replayed request keeps its original operation identity, and a lost reply is
  `Unknown`, answered by replaying the same identity, never a fresh one
  ([service concurrency contract](../service-concurrency-contract.md)). It
  cannot drain a backlog in an eight-request burst or synchronously chain a
  second checkpoint ACK; successful replay enqueues that idempotent ACK for a
  later turn. No recovery wait is charged to foreground I/O, and the deadline
  must exceed a normal SMP IPC round trip so cancellation cannot amplify retries
  into revoked-reply queue pressure.
- Deferred netd reference reconciliation is one-attempt and
  service-cleanup-owned. Descriptor DUP and final CLOSE are local reference
  transitions; one netd v12 `REF_MAINTENANCE` call runs per nonempty turn. It
  pipelines acknowledgements of earlier confirmed releases ahead of new CLOSEs
  for the same publication epoch. Each slot keeps its own operation and retry
  state. The exact envelope and independent results are described in
  [policy-display](policy-display.md). The executor's
  single absolute deadline is `MAINTENANCE_TURN_MS` =
  `IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS` (100 ms) from the turn start. Each call
  is classed `StateMutation` (5 s ceiling) but spends only the remainder of that
  turn. Only early transport failures may retry within the remaining time, never
  a real timeout; a timeout leaves the operation `Unknown` and the same
  operation identity is replayed in a later turn. Exact operation replay and
  acknowledgement are separate cleanup turns. The 16 ms rail is for
  non-consuming readiness queries, not reference mutations. Eight-entry
  operation-plus-ack RPC bursts or retries that restart the deadline are forbidden.
- Descriptor transfers, byte-service and register fallbacks share the owned
  queue publication and receipt with user CALLs. Rejections return the payload;
  only the exact attempt's queue-full rejection permits retry. A transient earlier
  saturation or a peer's counter cannot turn a Job refusal into a retry.
  Netd may hand off to the reserved receiver **after publication** when the
  kernel final-release queue was empty at admission. A claimed turn can overlap
  creation, but queued CLOSEs suppress producer acceleration. This is only a
  scheduling hint: no wait for cleanup, admission failure or authority change.
  Other transfer services use ordinary wake. This does not grant byte rendezvous or
  change process reply ownership. Fallback waits on the same reply, absolute
  end and handle capacity. The descriptor-call send stamp follows publication,
  before either handoff or ordinary wake; transfer extraction is separate.
  Borrowed byte requests with no reservation retain process hints and pager
  wake; a reserved receiver needs no additional reply owner lookup.
- Performance diagnostics are bounded evidence: early-call samples and
  threshold crossings only. They may not print per request, hold a policy
  lock, allocate an unbounded record, or become a prerequisite for forward
  progress.
- A hot single-endpoint service loop must use the fused reply-receive primitive
  only when it has no independent event source that must run between phases.
  This removes the reply return-to-ring3 plus the following receive trap while
  preserving one exact scheduler handoff. `inputd` is the first admitted user:
  its DVM ingestion remains an independent worker, every dequeued malformed
  request receives terminal `EINVAL`, a pre-commit failure makes one immediate
  standalone attempt with the proven-live reply cap, and a tagged post-commit
  receive failure falls back to a fresh receive without replaying the completed
  reply. Any value outside the three exact result partitions terminates the
  service as an ABI contract violation instead of guessing whether to retry.

