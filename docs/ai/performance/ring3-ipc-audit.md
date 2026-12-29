# Ring 3 IPC static audit (2026-11-29)

> Historical audit: the optional standalone sessiond launcher and standalone
> `procd` service (service ID 9) were later retired. The stable session policy
> endpoint still belongs to runtimed; fork policy lives in `syscalld/src/fork_lane.rs`,
> `execve` calls `loaderd` directly with a Ring 0 `exec_ticket`, and signals /
> `wait4` run in Ring 0.

Scope: named production services, provider/runtime clients, and their indirect
Linux syscall/ioctl edges. A syscall into a Ring 0 broker is not a peer RPC;
a syscall that blocks awaiting a named service is. This is a service/operation
inventory, not a count of IPC source lines or a trace of every runtime branch.
For service identity and routing policy see [core ABI](../abi/core.md).

## Connected production paths

| Owner and traffic | Direct and transitive dependencies | Important source anchors |
| --- | --- | --- |
| `rootd`: bootstrap, replacement and supervisor policy | Boot starts core services through the kernel; later stages through loaderd. The original rootd supervisor dispatches loaderd/vfsd callbacks while a private worker owns only the loader call. The worker posts the exact terminal result to a one-slot mailbox and notifies rootd without a self-RPC. Rootd issues typed service/Job/kernel grants, serves incarnation-bound personality authorization, scheduling, accounting and replay/checkpoint requests. | `services/rootd/src/{main,loader_transaction,loader_realm,jobs,kernel_policy,service_checkpoint}.rs` |
| `initd`: startup and operator updates | Loaderd spawn, atomic activation batch, then exact-PID kernel endpoint waits; rootd grants, registers, reconciles and retires leases. Update loop queries rootd or asks loaderd to stage a release. | `services/initd/src/{main,activation,lease_reconciliation,scheduling_context,update_control,update_supervisor}.rs` |
| `runtimed`: launch, console and control | `runtimed` owns the stable endpoint; the historical `SESSIOND` spelling is an alias. External clients use local AF_UNIX `RuntimeClient` requests. Runtime calls rootd for scheduling grants, deferred service admission and session debit/refund; loaderd for spawn, activation and opt-in image probe. UI console graph get, input, focus and output reach runtimed via compat ioctl, some through devmgrd. | `services/runtimed/src/{main,socket,spawn,launch_worker,session_accounting,scheduling_context}.rs`, `libs/runtime-control/src/lib.rs` |
| `loaderd`: executable admission | Main snapshot, interpreter and PE imports: thread-bound `BEGIN/POLL/CANCEL` with vfsd, ultimately storaged for volume reads. ELF/PE admission and Job placement stay in loaderd; rootd personality/resource or release attestation remains an explicit policy call. Process construction/activation brokers in Ring 0 are not procd IPC. | `services/loaderd/src/{main,image_staging,snapshot_client,personality_gate,release_attestation,elf,pe_runtime}.rs`, `libs/rustos-svc-runtime/src/loader_client.rs` |
| `procd` (retired): exec, fork, wait and signals | Historical row: standalone `procd` was later retired. `fork` now routes to `services/syscalld/src/fork_lane.rs` (`Detachable`, `FORK_EXECUTORS`=4), `execve` calls `loaderd` directly with a Ring 0 `exec_ticket`, and signals/`wait4`/thread admission run in Ring 0. | `services/syscalld/src/fork_lane.rs`, `services/loaderd/src/main.rs`, `kernel/compat/src/user/syscall/linux/{support,proc_broker_ops,service_ops/ipc_helpers}.rs` |
| `syscalld`: syscall, memory, credential policy | Compat dispatches ordinary and fast wire variants; syscalld calls kernel brokers. A file-backed MM transaction can synchronously traverse broker → vfsd for identity, copy or backing; vfsd can wait on storaged. VFS heap/affinity exemptions already break the known reverse wait `vfsd → syscalld`; do not reintroduce it through an allocator, mmap or page fault. | `services/syscalld/src/{main,linux_policy}.rs`, `kernel/compat/src/user/syscall/linux/{syscalld_ops,memory_ops,mm_broker_ops,offload_ops}.rs` |
| `pagerd`: faults and library warmup | Kernel uses the exact live pager for fault policy; eligible anonymous realization does not call a policy service each fault. The separate warm actor calls vfsd per read window, verifies content and registers sealed frame ownership. Do not add VFS to the fault worker. | `services/pagerd/src/{main,library_warm}.rs`, `kernel/compat/src/{pager.rs,user/syscall/linux/pager_fault_ops.rs}` |
| `vfsd` / `storaged`: namespace, files, block transfer | VFS receive/control, bulk and image workers; DVM volume operations call storaged with typed bounded transfer, and storaged brokers DVM tickets/ranges. VFS also calls devmgrd for `/dev` lookup/readdir and rootd for open billing, durability and bounded replay. Cursor settlement and authoritative epoch/identity checks are not redundant visibility ACKs. | `services/vfsd/src/{main,block,storage_owner,devmgrd,state_files,state_checkpoint,open_billing}.rs`, `services/storaged/src/{main,read_engine}.rs`, `kernel/compat/src/user/syscall/linux/{block_broker_ops,service_ops/ipc_helpers}.rs` |
| `netd`: inet/netlink, socket lifecycle | Compat brokers INET/netlink payloads, readiness and exact reference cleanup to netd; netd calls kernel packet transport and rootd accounting. Inputd's ordered DVM session barrier calls netd. AF_UNIX data is kernel-local, but pathname bind/lookup can cross syscalld and VFS for umask, namespace and authorization. | `services/netd/src/{service_loop,blocking,provider_accounting,netlink,poll}.rs`, `services/inputd/src/{main,dvm_session_sync}.rs`, `kernel/compat/src/user/syscall/linux/{service_ops/local_unix,service_ops/ipc_helpers,net_broker_ops}.rs` |
| `inputd` / `uiserver` / `devmgrd`: input, display and routing | DVM ingress and frame submission use kernel transports; inputd queues and translates in Ring 3. Input read is an `inputd` RPC; readiness generation is usually local, explicit STATS is the fallback. Wayland AF_UNIX is not netd traffic. Devmgrd handles device metadata/open/routes and delegates some session/UI ioctls; common GPU submit/completion stay direct. Console graph wait and device-route epoch memoization already avoid a per-turn devmgrd call. | `services/inputd/src/{main,service_loop}.rs`, `services/uiserver/src/{main,input_loop,wayland,app/runtime}.rs`, `services/devmgrd/src/main.rs`, `kernel/compat/src/user/syscall/linux/service_ops/{vfs_meta,poll_epoll,ipc_helpers}.rs` |
| Cross-cutting health, authentication and durability | Heartbeat/provider clients call rootd off the critical receiver where available. Registry lookup and sender/epoch attestations are kernel transitions, not callbacks. ACK of a committed mutation only releases replay custody, but ACK loss must still be reconciled. | `libs/rustos-svc-runtime/src/{ipc,heartbeat,provider_client}.rs`, `kernel/compat/src/user/syscall/linux/ipc_ops.rs` |

## Implemented in this batch

- Rootd activates its exact own deferred grant directly; an arbitrary PID is
  not authority. This removes the blocking reverse edge to loaderd after
  rootd has recorded the suspended child. Realm provisioning is bounded.
- Lifecycle notification uses the actual shipping build cfg. Syscalld
  no longer issues empty lifecycle broker calls when the kernel's
  read-only sequence is unchanged (standalone `procd` was later retired). Full batches/errors leave a retry, and
  producers never allocate on this path.
- A syscall return checks Ring 0 pending/mask state directly (standalone `procd` was later retired). SIGCHLD
  cause bits in a complete snapshot no longer prevent another signal from
  being selected, and are only returned when the chosen signal is SIGCHLD.
- Confirmed VFS close and eligible epoll tombstones queue the exact visibility
  ACK in the existing ordered maintenance queue and kick its cleanup owner;
  foreground settlement under queue pressure remains. Durable mutation and
  cursor settlement are unchanged.
- Input read sends one RPC, with live fd verification before queue consumption;
  stats and the expiring one-transaction grant cache are removed from the data
  path. The wire sends only the used reply bytes. Uiserver no longer re-polls
  after epoll, and applies backpressure instead of discarding a pulled batch.
- Accept and snapshot wakeups no longer make Wayland scan client sockets.
  A socket wake dispatches only ready or requeued clients under a per-turn
  request budget (see `docs/ai/abi/wayland.md`, "Protocol work budget") and
  combines its client flush with pending callback work.
- Devmgrd sends delegated display policy to a separate bounded worker, not
  its lookup/open/route receiver or the sessiond worker pool. Each delegated
  call uses one budget from admission through queueing and nested RPC. The
  verified uiserver self path stays on the receiver to avoid a worker cycle.
- Queued Linux syscall slow logs report measured round-trip time and caller
  PID/TID, not invented send time. Sampled `ipc-reply-expiry-endpoint` and
  `ipc-reply-expiry-state` share the exact reply token with
  `ipc-service-reply-timeout`. They observe endpoint and state before
  cancellation erases the call, on the first eight and then power-of-two
  cancellations. State bit `0x4` means a terminal response was already
  observable at the sample; its absence does not distinguish receiver queue
  delay from handler delay. A concurrent peer can advance before cancellation,
  and a response already observed at expiry does not by itself prove a lost wake.
  With `RUSTOS_IPC_PHASE_PROFILE=true`, queued calls add
  `ipc-expired-{enqueue,receive,reply,wake-return,observe}-tsc` for the same
  reply token. The runtime stores enqueue/receive/reply stamps in the exact
  live message under its existing lock, with no field or clock reads in a
  normal build. On queued netd calls from the typed kernel clients,
  `ipc-expired-netd-op` joins the request opcode to that same reply token
  (including descriptor-bearing calls). It does not log the socket token or
  request body, nor prove that the netd handler ran. The wake-return stamp
  is the return from compat's publisher,
  not proof that the caller ran. Missing stages can mean an unpublished stage,
  already-consumed message, fast/virtual layout, or a different reply route.
  Compare TSC deltas only on a guest with admitted comparable CPU clocks.

## Ready-path round trips removed

- Level-triggered TCP epoll skips a netd batch if every queried interest
  can already be satisfied by its live stream ring. In mixed sets it sends
  only unresolved interests. Empty/partial observations, urgent/half-close
  state and edge/one-shot reporting still use the provider. This does not
  eliminate idle readiness queries or change their deadlines.
- Pathname AF_UNIX bind on vfsd mounts uses one create reply instead of
  create + stat. Connect and addressed sends use one lookup instead of
  stat + access; vfsd decides permissions and returns the matching identity.
  Kernel tmpfs uses one local observation for the same decisions.
- `poll`, `select` and `epoll` share one successful console-readiness reply
  across matching descriptors in a scan (same session and provider epoch).
  No reply is reused across the wait-set arm/recheck or a service restart.

These are request-count reductions on the stated paths, not elapsed-time
measurements or proof that the sampled Chrome stalls used those paths.

## Netd receive-turn bookkeeping

The empty local-poll path no longer enters the serialized pass or locks the
queue. The detached batch's oldest deadline remains visible when a blocking
executor runs the pass. `POLL_BATCH` settles one labelling of dirty readiness
under the socket lock after evaluating the batch, not one per credit query;
a route-subscriber batch refreshes the interface view at most once. Pure
TCP and unicast netlink snapshots no longer notify the packet owner. A
listener, datagram staging, route refresh, or lazy stack installation keeps
that notification, independently of readiness publication.

Native release microbenchmarks (seven samples per case, median, same host,
no injected host pressure) in `build/service-turns/`: empty local poll
bookkeeping 59.7 → 4.0 ns/turn with one worker and 84.6 → 1.23 ns/turn
with four workers (aggregate throughput). Synthetic attached-socket poll
batches with duplicated descriptors: 145 → 149 ns at 1 entry (no win),
2.12 → 0.86 µs at 16, and 8.61 → 3.00 µs at 64. The empty case contains two pass calls plus
one budget lookup; the TCP test includes the native handler and validates
all `POLLOUT` results. Neither workload includes guest IPC or a NIC, and
neither is evidence of lower desktop latency.

## Integrated follow-up

For a per-service replacement plan, see the redesign plan (`ring3-redesign-plan.md`); the earlier `a225cf8a` structure audit (`ring3-structure-audit.md`) was removed 2026-12-29 (see git history).

See the [service concurrency contract](../service-concurrency-contract.md) for
current class limits and the [errno audit](../abi/ipc-errno-audit.md) for the
boundary decisions. See below for what still needs work.

1. **Storage isolation.** File-backed mmap now has a detachable bounded
   executor lane. ELF main/interpreter snapshots stage before commit. PE
   imports and legacy snapshot callers remain; if resident preparation is
   evicted repeatedly mmap can still wait on its worker in the commit path.
   Replace periodic polling with exact-owner completion without weakening
   ticket or generation checks. Instrument VFS storage-owner lock wait and
   storaged receiver occupancy.
2. **Isolation under load.** `syscalld`'s fork lane (replacing retired `procd`) has a separate executor class;
   `runtimed` wakes on accept and worker completion without self-RPC. Exercise
   these with a blocked worker, real fork/exec and otherwise unrelated guest
   interactive traffic. Preserve the reply, fork inheritance and PID custody
   rules.
3. **Typed batching.** Combine VFS socket pathname identity and authorization
   around one pinned inode, and return the exact created identity from bind.
   Batch sessiond graph + changed console output and initd lease snapshots;
   maintain per-target generations and partial outcomes. Make netlink refresh
   generation-driven and preserve subscription/revoke semantics. The shared
   TCP stream ring now consumes an armed TX-space notification on any positive
   drain or close, matching the compatibility layer's positive-space
   `POLLOUT` predicate. No extra wake syscall occurs without an arm; do not
   gate edge notification on a separate bulk-throughput threshold.
4. **Wayland work budget (implemented, unverified under load).** The pinned
   backend's `dispatch_single_client` drains until `WouldBlock`, so the backend
   is patched (`vendor/wayland-backend`) with a limited
   dispatch and a non-consuming readiness query. Uiserver dispatches at most 64
   requests per turn in 16-request slices over ready or requeued clients and
   requeues clients whose requests are buffered in memory. Still open: a loaded
   Chrome input-to-present distribution (recipe in `docs/ai/abi/wayland.md`
   profile fields `its_*`, `wl_turn_max_us`).
5. **Exact end-to-end timing.** Bind the same Chrome operation to send, receive,
   service-side completion, reply and caller-running times and to the input
   or navigation event. Earlier `send_ms` labelled the entire syscalld slow
   path. Standalone IPC and UI smoke are not substitutes for a loaded Chrome
   input latency distribution. See [session handoff](../session-handoff.md).
