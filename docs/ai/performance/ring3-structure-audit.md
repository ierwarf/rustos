# Ring 3 structure audit — `a225cf8a` (2026-11-29)

Scope: all 14 named service binaries under `services/`, including the indirect
Linux syscall, ioctl and provider paths they depend on. Static source audit,
plus one archived interactive 16-vCPU boot. This is a replacement plan for
remaining structural problems, not a claim that every proposed change is a
measured bottleneck. Prior IPC changes and unchanged authority boundaries are
indexed in [the IPC audit](ring3-ipc-audit.md) and the
[service concurrency contract](../service-concurrency-contract.md).

## What happened in the live boot

`cargo xtask kvm-run --build --rustos-vcpus 16` was running. Read-only logs:
`build/ring3-structure-audit/interactive-16v.{debugcon,dvm}.log`.

- Icon input and runtime admission worked: `chrome.desktop` was launched as
  PID 243 (debugcon lines 1060–1063), PID 1507 (1493–1496), and later PID 2297
  (2312–2315). Therefore "no window" was not an icon click being dropped.
- PID 243 reported a failed zygote-child handshake (1561). A Chrome child,
  PID 1879, hit syscall 257 (`openat`) with `EBUSY` and exited after `libdl.so.2`
  failed to open with errno 16 (1568–1582). Chrome retried GPU child launch,
  emitted `GPU process isn't usable`, trapped, exited, and its unpainted
  surface was removed (1583–1612). This is not evidence of a missing libdl
  file or broken physical GPU. The source of the `EBUSY` and its relationship
  to the other failed child launches are not joined by request identity.
- PID 2297 negotiated Wayland and later emitted page console logs. The UI
  later reported live Wayland windows; this was not a permanent UI failure.
  The log does not certify the first pixel time of that exact launch. There
  were MM admission refusals for PID 2297 (2478 onward) and a syscalld thread
  publication `EAGAIN` (2508). A refusal that is retried is not a timeout or
  necessarily an app error. Short IPC timeouts appear in the log, but no
  event ties those entries to the child `openat` failure. Earlier 8-vCPU
  procd/Chrome timeout evidence is separate.

## Follow-up implementation status

The GPT-6.1 Terra worktrees produced partial changes. The integrated batch
preserves exact VFS open diagnostic IDs and no longer retries an ambiguous
block write on provider replacement; separates file-map prepare failure from
fallback; moves the optional initd release-stage probe off its supervisor and
avoids ambiguous retry; and bounds each devmgrd caller per delegation pool.
Rootd now retains its receiver and state while one reusable worker executes
loader jobs; the worker publishes the result via a private mailbox and a
coalescing wake. The cross-lane review did not accept the entire conversion.
The launch-lane patch is held outside the integration: it retained Unknown
without a visible outcome or a way to query its original transaction.

The table below records the audited baseline and the acceptance criteria,
not complete closure. See [session handoff](../session-handoff.md) for
verification and remaining work.

### DVM session boundary follow-up

The L0 relay mints the network epoch after authenticating the DVM and writes
it only into the ordered RDI1 input lifecycle stream. Inputd consumes that
one-shot marker; netd alone can admit the epoch to the packet broker. The
existing aperture headers and wake bits cannot authorize a network peer.
Netd now replays a lost, exact revoke ACK without mutating transport state,
but leaving the batch on an asynchronous worker would still leave input
liveness dependent on netd as long as its ACK is the publication barrier.

Actual separation requires a versioned, independently readable L0-authenticated
lifecycle source, with exact transport-incarnation and epoch continuity. The
boundary must synchronously fence old packet I/O at revoke (including staged
egress) before local input progresses into a new epoch. Netd can later reconcile
and grant the fenced generation; failure must only keep networking closed.
RDI1 validation, key release ordering and input authorization remain in
inputd. Qualify superseding a stuck grant, owner death, transport replacement,
duplicate/reordered markers and absent netd before changing the ABI contract.

## Replacement order

1. **P0 / A — file open and image I/O.** Fix the VFS admission identity and
   `NotAccepted`/busy distinction first; simultaneously attribute `openat`
   end to end. Split namespace/control capacity from device/volume wait in
   VFS and storaged. Do not retry a possibly committed `O_CREAT` under a new
   operation ID. This is the seam closest to the live `libdl.so.2` failure;
   the trace does not yet say which code branch produced its `EBUSY`.
2. **P0 / B — process, image, and MM preparation.** Move from transient
   thread-per-work and multi-layer poll/sleep to reusable bounded executors
   and exact completion. Prepare all storage before commit; pin the prepared
   identity/range rather than asking a later commit to rediscover it. No more
   synchronous peer waits in receiver turns or commit while a process MM
   lease is held. Keep the original synchronous Linux return semantics.
3. **P0 / C — launch outcome.** Distinguish intent admitted, PID recorded,
   child exited, and window with first buffer. The launcher must show a
   terminal failure reason or Unknown, not report success from PID creation
   alone or silently enqueue another launch of the same intent. Headless
   applications do not need a window to reach a valid running state.
4. **P1 / D — supervisor and session ownership.** Replace arbitrary handoffs
   of receiver and state, per-lease polling, and duplicated launch plans with
   one policy owner per state machine, bounded completions and generation
   watches. Preserve rootd's boot ordering and runtimed's single wake point.
5. **P1 / E — UI/data-plane isolation.** Keep protocol progress, input
   delivery and GPU completion independent; remove actual cross-service
   waits and metadata batches before introducing more workers or new rings.
   Apply the narrower input/net/device/pager changes only at the measured
   owner seam. Do not rebuild those services merely to make them uniform.

## Coverage by binary

| Service | Keep | Remaining structure to replace or finish; evidence | Prove before removing the old path |
|---|---|---|---|
| **vfsd — A, P0, replace** | Namespace policy, exact remote descriptions, shared cursor semantics, ordered durable replay; existing bulk/snapshot workers | `vfs_openat` resolves paths and performs `open_remote_checkpointed` on the control owner; `lock_vfs_storage` is one service-wide CAS gate with spin then 1 ms sleep. Snapshot bulk read already releases it (do not misattribute all I/O to the guard). Split per-mount/namespace preparation from generation-checked publication; drive open billing/checkpoints through typed admission and completion, not by waiting in control turns. Separate refusal from object conflict and from ambiguous replay. For AF_UNIX, pin identity with authorization and return newly bound identity without a fresh path probe. See `services/vfsd/src/{main.rs:406,state_files.rs:171,storage_owner.rs:156,open_billing.rs,state_checkpoint.rs}`; `kernel/compat/src/user/syscall/linux/service_ops/local_unix.rs`. | Pause storage and rootd responses independently while cached metadata and unrelated namespace/control proceed. Exercise library `openat`, rename/remount races, `O_CREAT` and copyout/reply loss with exact outcome. |
| **storaged — A, P0, replace I/O receive path** | Sole block/geometry policy, DVM generation checks, read engine and write quarantine | The four `serve` receivers run bulk read/write and respond after block completion; the same entry paths serve INFO/control. Give control an independent available lane and let ticket submission/completion be separate, with bounded request/buffer custody and per-device fairness. Keep write/flush ordering and do not replay an unknown write. See `services/storaged/src/{main.rs:35,main.rs:310,main.rs:584,read_engine.rs,block.rs}`. | Fill bulk slots or stall a write and observe independent INFO, generation change and quarantine/recovery. |
| **loaderd — B, P0, finish/replace legacy** | Exact sender/owner, two staged image slots, ELF main/`PT_INTERP` prepare, W^X and Job policy | Current staged state advances via caller POLL; VFS tickets are PID/TID-bound; `loader_client::call` and legacy `snapshot_client::open` can each sleep up to 5 ms between polls. PE imports, release and legacy callers still do storage work. Give the prepared job/its snapshot ticket a stable execution owner, with exact completion/cancel, separate staging and admission/commit, and bounded per-class capacity. A generic wake bit is not evidence that a particular job committed. See `services/loaderd/src/{image_staging.rs,snapshot_client.rs:115,pe_runtime.rs:837,main.rs:1062}`; `libs/rustos-svc-runtime/src/loader_client.rs:126`. | Stop a snapshot provider; unrelated status/admission still progresses. Validate ELF and PE, recipient-thread constraints, cancellation/owner death, and terminal PID custody once. |
| **syscalld — B, P0, replace fallback** | Fast ordinary policy path, detached file map lane, exact MM generation checks | `drive_file_map` can still wait on the worker under a per-process MM lease in fallback; `prepare_file_map(...).is_ok()` collapses prepare outcomes into a boolean. This lets unrelated operations on the same MM be refused while I/O is in progress. Stage/pin backing for bound, eager and shared paths; carry typed prepare failure vs `NotPrepared`; commit without VFS/storage. Replace repeated transient `clone` with reusable bounded execution (size using real occupancy and scheduler slots); eliminate bootstrap inline only after safe worker admission exists. See `services/syscalld/src/{linux_policy.rs:1496,file_map.rs,slow_lane.rs,mm_table.rs}`; `kernel/compat/src/user/syscall/linux/{mm_broker_ops.rs,syscalld_ops.rs}`. | Delay storage, then concurrently map/protect unrelated ranges in one PID; force eviction, fd reuse, exec, exit and timeout at the prepare/commit boundary. Reject stale and leave no mappings or leases behind. |
| **procd — B, P0, finish** | Dedicated short receiver, detachable fork/exec, exact inheritance fence and one-shot reply, refusal of unstarted work on spawn failure | The receive turn still tries to create transient executors (`ensure_executors`), and fork inheritance makes callers retry while waiting on a parent-wide condition. Use reusable/admitted executors without inline spawning on the signal receive path; consider an exact child/birth progress wake rather than parent-wide timed retries. Separate compact signal envelopes from the full exec/fork wire only with exact reply-affinity rules. Do not park the receiver or let child policy run before inheritance. Resolve `kill(-pgid)` as a process-group ownership feature with syscalld, not a timeout workaround. See `services/procd/src/{main.rs:330,main.rs:837,main.rs:961,admission.rs}`; `kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers/procd_call.rs`. | Block fork/exec and exhaust worker admission while unrelated `sigaction` still completes; verify child inheritance, caller death, and independent process-group signal authorization. |
| **runtimed — C/D, P0 outcome / P1 ownership** | One wait point for IPC/accept/completion, bounded class queues, off-loop launch/terminate, exact replay | Adopt a queryable application lifecycle separate from one launch RPC's result: admitted, spawned, exited, visible/ready when applicable. Restart uses exact intent and process identity. Keep session control available during reconciliation, defer post-bootstrap storage/replay probes and use exact exit events where the reaper still uses an idle backstop; preserve the synchronous uiserver manifest bootstrap per `services/AGENTS.md`. See `services/runtimed/src/{main.rs:384,catalog.rs,spawn.rs:1067,launch_worker.rs,session.rs:814}`. | Crash Chrome before first frame, lose a launch response, and duplicate-click; one intent, known dead vs Unknown, no duplicate child, console traffic unaffected. |
| **sessiond — D, P1, consolidate policy** | Session/login and signed startup policy as a Ring 3 boundary; exact runtime transaction identity | The binary is a runtime client, not the `SESSIOND` endpoint server; `main.rs:135` reads launch entries and serializes through `pending_rpc`/`pending_launch`, while runtimed independently converges its catalog. Define which owner makes startup/restart decisions for each signed entry (don’t make both launch the same thing); consume runtime exit/completion and membership generations instead of sleeping/querying serially while one entry settles. See `services/sessiond/src/main.rs:135,471,506` and `services/runtimed/src/socket.rs` (`ensure_policy_launches`). This is an ownership overlap to remove, not evidence of a duplicate Chrome autostart. | A blocked dependency cannot delay an independent startup entry; one restart/delete policy works after runtime restart and lost reply. |
| **rootd — D, P1, replace handoff** | Bootstrap authority, exact one-shot suspended grants, recovery/checkpoint custody | `with_loader_supervision` moves receiver and borrowed lease/checkpoint state to a worker. Completion does self-IPC and waits by yielding for `EXITED` before reusing pointers. Keep rootd receiver and state permanently owned by supervisor, run slow launch/realm prep on a bounded transaction worker, and consume completion against exact service incarnation. Make checkpoint/lease reconciliations bounded without weakening their single authority. See `services/rootd/src/main.rs:3438,3465,3502,3651` and `loader_transaction.rs`. | Block loaderd and deliver valid callbacks, checkpoint and health traffic; cancel and replace an incarnation with no stale publish or state aliasing. |
| **initd — D, P1, replace steady polling** | Ordered bootstrap and atomic activation, exact endpoint owner readiness | Steady supervision scans and sleeps; lease/update inspection and roll-forward/retry are mixed into one cadence. Use a rootd versioned lease snapshot plus change watch and independent update/staging tasks, leaving timers only for expiry/backoff. Keep cold bootstrap waits that have an exact owner. See `services/initd/src/{main.rs:493,lease_reconciliation.rs,update_control.rs,update_supervisor.rs}`. | Inject slow update/storage while a service exits/re-registers; health and restart observe exact generation once. Zero empty polling IPC in a settled system aside from explicit health policy. |
| **uiserver — C/E, P0 outcome / P1 frame path** | Input reader, Wayland ready-only message budget and explicit requeue, independent snapshot worker, exact buffer and callback custody | `app/launch.rs` reports runtime outcome in diagnostics but does not make first frame/early exit visible on the desktop. Main UI turn still shares input, protocol, damage/render, GPU submit and callback pacing; message count does not bound one handler or slow flush. Use separate present/completion ownership and bounded immutable commit/damage handoff; message/time/byte budgets for expensive handlers, without withholding frame callbacks on GPU backpressure. Batch console graph plus changed output instead of graph wake then per-session fetches. See `services/uiserver/src/{app/launch.rs:113,app/runtime.rs:531,main.rs:316,main.rs:956,wayland.rs:310,wayland/commit.rs}`. Do not prime console surfaces inside `apply_runtime_state`. | Hold GPU/completion and flood a client separately; input, ready second client and callbacks advance. Measure relay→consume→first submit→completion separately from physical scanout. |
| **inputd — E, P1 transition / otherwise keep** | One authenticated READ, existing reader backpressure, ordered session barrier, no peer IPC under queue lock | Netd ACK still gates ingress beyond an epoch barrier: bounded and intentional, but a network control delay must not gate ingestion for longer than the epoch transaction requires. Use a separate exact-generation completion state machine, fail closed on revocation and reset, and keep input reads independent. Only redesign the shared queue into per-subscriber delivery if multi-reader device semantics require it; retain overflow/key-release ordering. See `services/inputd/src/{dvm_session_sync.rs:53,service_loop.rs:141,main.rs:1590}`. | Stall netd grant/revoke: old events do not cross the epoch; independent input/status still progresses and no key release is lost on recovery. |
| **netd — E, P1, targeted** | Existing blocking/lifecycle pools, per-client admission, byte-moving timeout vs socket would-block semantics, packet doorbell | Multiple receivers still contend on global `NetState`; readiness worker polls stack under that lock and local held polls are serviced from receiver turns. Put stack mutation under one bounded owner and publish readiness generations/deltas to fast reads; avoid per-lookup interface refresh where generation is unchanged and isolate accounting/held poll scanning. Do not route AF_UNIX Wayland traffic through netd. See `services/netd/src/{main.rs:522,service_loop.rs:84,blocking.rs,netlink.rs:948,provider_accounting.rs}`. | RX plus blocking traffic and link reconfiguration: readiness/control remains bounded, no stale subscriptions or replay of ambiguous byte-moving calls. |
| **devmgrd — E, P2, keep and tighten** | Policy owner stays in Ring 3; separate bounded workers for delegated UI/session ioctls and a checked uiserver self path | No full rewrite justified. Freeze route answers by provider generation (existing memo); for operations still relayed, evaluate typed direct delegation to the exact owning service against current capabilities, only if it removes a real call. Bound per-caller usage and propagate an original deadline/cancel on any retained delegation, never merge provider queues back into lookup/open. See `services/devmgrd/src/main.rs:198,209,857,956`. | Pause one provider; another provider, lookup and open still progress. Replacement provider cannot use stale grants. |
| **pagerd — E, P2, keep fault path** | Fault receiver is independent of storage; kernel owns mapping mechanism; warm actor verifies file identity and never stands in the fault lane | No full rewrite justified. Give background warm/reclaim bounded generation-driven work, batching VFS reads/completion under measured memory pressure where useful. Do not put VFS/RPC under fault policy or reintroduce per-anonymous-fault storage. See `services/pagerd/src/{main.rs:174,main.rs:631,main.rs:711,library_warm.rs:175}`. | Stall/preempt the warm actor; anonymous fault progress and revocation still hold, and stale warm frames are not published. |

## Shared mechanisms and finish criteria

- Standardize bounded admission/reply ownership, an absolute end and exact
  continuation ID, coalesced readiness, and cancellation/undo on the existing
  service runtime. A receive-thread reply must never migrate; use detachable
  transports only where the wire and capability rules already allow it or
  change both sides explicitly. Do not add a central IPC bus.
- Model event loss and service restart explicitly: generation watchers need
  resnapshot after loss; finite replay tables need bounded reconciliation,
  not fabricated rollback. Share only plumbing. Namespace, loader, launch,
  network, device and signal policy remain with their Ring 3 owners.
- Attribute anonymous timeout/busy events before targeting the scheduler:
  join request ID + owner generation + PID/TID/op across admission, receive,
  dependency wait, commit, reply, caller resume and first buffer. Include
  queue occupancy and worker creation/retirement. Use sampled tracing off
  the hot path. A bare `ETIMEDOUT`, typed refusal or `status=0` is not an
  end-to-end explanation.
- Validate with injected slow/failed providers and exact one-shot ownership
  witnesses before enabling production routing. Re-run matched 8/16-vCPU
  manual-launch and loaded Chrome smoke with latency distributions; include
  first launch, duplicate clicks, helper re-exec, open/mmap under concurrent
  load, and namespace/reply loss. A single pass and a PR formal seal do not
  establish liveness or user-perceived latency under load.
