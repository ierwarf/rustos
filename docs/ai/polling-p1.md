# Polling removal, lane p1 (rootd, initd, sessiond, devmgrd, pagerd, procd, loaderd, driver-domain-host)

Scope: `services/{rootd,initd,sessiond,devmgrd,pagerd,procd,loaderd}`,
`libs/{observability-client,driver-domain-host,driver-domain-protocol,runtime-control,session-profile}`.
Contract references: `docs/ai/service-concurrency-contract.md`,
`docs/ai/performance/ring3-redesign-plan.md` (I2: no poll where an owner can wake).

## Converted to events

| Site | Before | Now |
| --- | --- | --- |
| initd supervisor idle turn (`services/initd/src/main.rs`) | `thread::sleep(10 ms)` every pass | `ChildHub::wait_for_exit(epoch, supervisor_wait(..))`: parks on a futex epoch word until a child exit is published or the nearest deadline it owns (startup deadline, 100 ms lease reconciliation, update poll, retry backoffs, secondary-service defer) |
| initd child reaping | `wait4(WNOHANG)` on every 10 ms pass | `initd-reaper` thread blocks in `wait4(-1, 0)`, publishes `(pid, status)` then bumps the exit epoch; parks on the spawn epoch while no child exists (`child_events.rs`, `child_signals.rs`) |
| sessiond pending launch (`services/sessiond/src/main.rs`) | full `snapshot_running_programs` round trip + `sleep(8 ms)` per pass while a launch was pending | the runtimed change watch carries the digest across passes; the wait is bounded by the launch's own deadline (`watch_wait`: settle once seen running, start timeout before that) |
| driver-domain-host ivshmem broker (`ivshmem.rs`) | nonblocking accept/peek + `sleep(100 ms)` loop; `wait_for_peer_count` slept 10 ms slices | `poll(listener, shutdown eventfd, peer sockets)` with no timeout; peer count published under a mutex/condvar that the waiters park on; shutdown writes an eventfd |

Protocol notes (lost-wake rules): the producer publishes data first, then bumps the
epoch and wakes; the sleeper reads the epoch before it looks at the data and parks only
while the epoch is unchanged, with compare-then-sleep inside the futex. A leftover bump
costs one spurious pass. Wrapping `u32` epochs are safe because a sleeper cannot miss
2^32 bumps between its snapshot and its park (checked at the wrap in
`p1-child-signals-wrap`). Proofs: `formal/ring-proofs.d/p1.tsv` (`p1-child-signals-*`).

## Retained, annotated `// timing(<kind>)`

Kinds used: `expiry`, `backoff`, `heartbeat`, `hardware`, `progress` (bounded spin or
single yield over a few instructions, not a wait on another party), `terminal` (fail-closed
park), and one proposed kind, `reconcile`, which stands for "re-read because the peer has
no change event" and should disappear once the rootd change watch below exists.

## Needs a kernel primitive (not implemented: lives in owned directories)

1. **Lifecycle exit evidence to an endpoint** (rootd idle receive, `ROOTD_SUPERVISOR_IDLE_POLL_MS = 10`,
   post-init loop and bootstrap readiness loop). The kernel lifecycle queue publishes a
   sequence word (`DrainCursor` notify mapping) but wakes nothing, so rootd bounds its
   endpoint receive to 10 ms to see an exit. Design: extend `LIFECYCLE_BROKER_MODE_MAP_NOTIFY`
   (or a new mode) so a consumer may register one endpoint; where the exit event is
   enqueued (kernel/ps lifecycle publish) call the existing latched endpoint notify for each
   registered consumer after the enqueue. rootd then receives on its supervisor endpoint with
   a timeout of `min(next deadline)` (restart backoff, readiness 250 ms, update deadlines,
   health) and the 10 ms tick disappears. Same primitive serves procd's lifecycle drain.
   Cheaper experiment first: log whether `wait4(-1)` in a rootd helper thread sees the
   rootd-spawned core services (if they are rootd's children the initd reaper pattern
   applies directly); not tried because it needs a KVM run.
2. **Kernel memory-pressure notification** (rootd pressure thread samples census every
   20 ms; pagerd custodian reads `library_pressure` every 100 ms). Design: a latched
   endpoint notification raised when free pages cross `min_free_pages` upward or
   downward, registered through the existing rootd memory broker; consumers re-read the
   counters on notify and keep a long backstop.
3. **App-buffer broker completion** (devmgrd `TAKE` 1 ms, `REAP` 2 ms, idle reap 250 ms): the
   kernel retires and scrubs asynchronously with no completion signal. Design: broker
   `BEGIN` takes a notify endpoint, completion/retire notifies it.
4. **Any-owner service-endpoint wait** (pagerd waiting for vfsd every 250 ms):
   `SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT` rejects `expected_pid == 0`
   (`kernel/compat/src/user/syscall/linux/ipc_ops.rs`, argument check in
   `syscall_linux_rustos_ipc_wait_service_endpoint`). Design: a flag
   `IPC_WAIT_SERVICE_ENDPOINT_FLAG_ANY_OWNER` that skips the owner check in
   `service_endpoint_for_expected_process` and makes
   `wake_registered_service_endpoint_waiters` match `expected_pid == 0`. Left unimplemented:
   it edits existing kernel logic and the shared ABI crate.
5. **Consumer-advance and arm doorbells on the DVM input ring** (driver-domain-host
   credit wait 1 ms, arm wait 1 to 10 ms): RustOS ring0 input receiver rings no doorbell
   when it advances the consumer cursor or arms; L0 re-reads the shared header.
6. **procd inheritance wait** (`call_until_accepted`, `kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers/procd_call.rs`):
   yield, then 1/2/4/8 ms backoff, immediate when the fork epoch advanced. A kernel waiter
   would need a procd-owned event the kernel can park on. Preferred Ring 3 design that needs
   no kernel waiter: for requests with detachable reply authority procd parks an
   inherit-refused request in a bounded table keyed by parent and re-queues it from
   `ForkInFlight::drop` (the existing completion point), keeping the NOT_ACCEPTED refusal
   only for a full table. Not implemented: it changes the "never park a receiver" admission
   rule and needs its own proof.

## Needs a rootd change watch (protocol work, designed only)

initd re-reads rootd every 100 ms (`rootd_lease_recovery.reconcile`, one query per
rootd-managed startup entry) and every 250 ms (`UpdateReconciler::poll`, rotating over
children). Design: new rootd supervisor op `SUPERVISION_WATCH_REGISTER` carrying a notify
endpoint created by initd (`allow_notify_service(endpoint, IPC_SERVICE_ROOTD)`); rootd stores
it and calls `ipc::notify_endpoint` after every lease state transition
(`drain_lifecycle_events`, `restart_failed_leases`, lease report) and every update phase
change; initd runs one receiver thread that bumps a `ChildHub` epoch (a third word in
`ChildSignals`), re-queries on notify, and keeps a 5 s backstop with a missed-wake counter.
Touches the shared ABI crate and the formal rootd-op tables, so it is left for a
coordinated batch.
