# Polling ownership: vfsd, storaged, syscalld and runtimed (p2)

The Ring 3 owner decides what work is ready and how long a request may live. A wake is a hint, not success or permission to consume work. The park predicate must be sampled before sleep admission; the producer publishes before waking. No policy moves into Ring 0.

## Inventory

These are production wait families, not individual grep hits. Totals: 16 families — 4 event conversions, 8 retained for the stated reason, 3 need kernel support, and 1 needs a Ring 3 protocol change. Test-only timeouts, unreachable exit loops, finite optimistic spins and leaf critical sections are not separate wait families.

| Site | Old pacing or condition | Current behavior / disposition |
| --- | --- | --- |
| `libs/storage-fat/src/park_mutex.rs`, `services/vfsd/src/mount_table.rs`, `services/vfsd/src/state_storage.rs` | FAT locks repeatedly tried acquisition and slept 1 ms, or spun across device IPC | **Converted in overlay.** The mount supplies one private futex backend for the filesystem, disk and shared transport locks. The holder releases then wakes one when marked contended. Only host/explicit callers opt into spin. The guard is not `Sync` for `!Sync` data; futex callbacks must not mutate or retain ownership words. |
| `services/vfsd/src/bulk_lanes.rs`, `services/vfsd/src/pool_start.rs` | A second caller slept 1 ms while the helper pool started | **Converted in overlay.** `PoolStart` publishes the partial or full count once, then wakes all. Start failure still chooses sequential reads; nobody retries an already published decision. |
| `services/storaged/src/read_engine.rs`, `services/storaged/src/read_pump_wake.rs` | Empty read pump used a one-second condition-variable timeout | **Converted.** Submit installs the window and increments the in-flight count under the same mutex the pump waits on. Spurious wakes recheck under that mutex; there is no idle deadline. |
| `services/runtimed/src/spawn.rs`, `services/runtimed/src/session_accounting.rs` | Deferred cleanup insertion could wait for an unrelated turn | **Converted to existing wake.** New PID/session debt is queued and unlocked before a latched broker wake. A failed cleanup already owns a retry deadline; this wake is not confirmation that cleanup succeeded. |
| `services/vfsd/src/bulk_plan.rs`, `services/vfsd/src/bulk_lanes.rs` | Bulk helpers, last chunk, retiring pins and stage joins already use futexes | **Retained event waits, fixed last-chunk race.** The finish test and futex expected value now come from the same sample. Otherwise the final publication could land between those loads and the owner would sleep on the terminal count until the 100 ms backstop. Publication and last-chunk wake are exercised together in the source model. |
| `services/vfsd/src/snapshot_worker.rs`, `services/vfsd/src/snapshot_sessions.rs`, `services/vfsd/src/bulk_read_worker.rs`, `services/vfsd/src/storage_gate.rs` | Slot work publication, lease expiry, warm-worker retirement and storage-owner acquisition | **Retained.** The work epoch, slot state and gate word are already wakeable. Timers enforce expiry/retirement or bound a missed wake. The snapshot worker shares vfsd's private futex backend, which now counts rejected wait/wake syscalls and reports each class once. |
| `services/vfsd/src/main.rs`, `services/storaged/src/main.rs`, `services/syscalld/src/main.rs` | Retry after failed IPC receive | **Retained fault backoff.** Ordinary receive blocks. Failed receives double from 1 to 100 ms; the first good receive resets the backoff. |
| `services/runtimed/src/main.rs`, `services/runtimed/src/ingress.rs`, `services/runtimed/src/dbus.rs` | Broker idle, ingress and D-Bus | **Retained.** The broker parks on the session endpoint, audited 1 s backstop or earlier actual deadline. Ingress and D-Bus block on readiness; their sleeps are post-syscall-error backoffs. |
| `libs/rustos-svc-runtime/src/heartbeat.rs`, `services/storaged/src/main.rs`, `services/runtimed/src/heartbeat.rs` | Supervisor heartbeats | **Retained clock.** A quiet service must continue producing pulses; these timers do not probe an external predicate. |
| `services/runtimed/src/catalog.rs`, `services/runtimed/src/socket.rs`, `services/runtimed/src/main.rs` | DVM-backed qualification and policy launch retry | **Converted for the volume-not-ready case.** `volume_ready` enrols a latch with vfsd (`COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH`) and wakes the broker on each verdict change. An `EAGAIN` while vfsd confirms the boot volume not mounted parks the launch in `volume_waiting` with no timer; the qualification-contract read is not attempted while confirmed not ready. An `EAGAIN` on a ready volume (application budget) or while the feed is not live keeps the exponential failure backoff; a refusal that predates the ready verdict (dispatch epoch differs) is eligible at once. Non-storage errors, worker spawn, admission pressure, UI-bootstrap failures and request deadlines remain real retries/deadlines. |
| `libs/rustos-svc-runtime/src/completion_wait.rs`, `libs/rustos-svc-runtime/src/loader_client.rs` | Ticket waiting and pre-admission `BUSY` | **Retained.** Admitted work already notifies a latched per-waiter endpoint; the reread delay exists only without a granted slot or after a diagnosed wake failure. `BUSY` occurs before a work ticket exists and therefore owns a bounded failure backoff within the original deadline. A capacity wake would need the loaderd owner to publish availability separately. |
| `libs/rustos-svc-runtime/src/ipc.rs` | Full diagnostic console retries with yield | **Retained bounded failure path.** The diagnostic attempts cap at 64 yields and count abandoned bytes; the console ABI exposes no writable notification. Not a service progress mechanism. |
| `services/vfsd/src/open_billing.rs`, `services/vfsd/src/locks.rs`, `services/runtimed/src/session.rs` | Open-billing retry attempts; lock evidence TTL and parked console expiry | **Retained.** Attempt limits and request-owned expiry are not an event-discovery cadence. |
| `services/storaged/src/main.rs`, `services/storaged/src/block.rs` | DVM generation revalidation on common event or timeout; nominal 30 s park was clamped to 1 s | **Needs kernel readiness-change wait.** The current transport wait now honors the 30 s cap independently of ticket collection. Ordinary startup waits for an event, hard proof/park errors back off, but a completion level can still wake the generation watcher unnecessarily. |
| `services/storaged/src/block.rs` | Shared completion/fault wait; speculative prefix sweep used a 2 ms timeout | **Partially converted.** Single-ticket write/flush collection uses a non-consuming exact-ticket kernel predicate with check-arm-recheck; cancellation and finish wake waiters. The read pump snapshots all in-flight tickets and waits on the exact set without collecting; the earliest actual ticket expiry bounds the wait. A new read submission publishes its ticket under the transport lock and wakes the selected-set waiter. A read newer than the snapshot's same-generation high-water mark causes a resnapshot, not collection of an unowned ticket. Per-ticket deadlines remain terminal safety bounds, not success or readiness. |
| `services/runtimed/src/spawn.rs`, `services/runtimed/src/exit_watch.rs` | 20 ms process exit discovery (`wait4` sweep plus `kill(pid, 0)` probe) | **Converted: kernel-published exit evidence.** The creator enrolls an exact-generation watch (`SYS_RUSTOS_PROC_EXIT_WATCH`, `docs/ai/abi/loader-scheduling.md`) while the child is still suspended; both retirement paths publish `(pid, generation, wait status)` and then notify runtimed's session endpoint; the loop takes the records, so the real status replaces the old `status unavailable`. The only retry clock left (`CLEANUP_RETRY_INTERVAL`) is armed by a cleanup that already failed. |

## Kernel contracts ready for implementation

1. **DVM readiness-change wait.** Add a block-broker observation returning an opaque monotonic change cookie plus availability (`absent`, `starting`, `ready`, `terminal`) and exact signed generation if applicable. Wait with the observed cookie and an absolute deadline; park only while equal, with recheck after waiter admission. Advance on installation, peer-ready publication, revoke/fault and detach, including a successor and recovery in the same generation. Publish under the transport owner before waking and wake all relevant watchers. Do not advance on an ordinary completion. Storaged's supervisor must sample before its info/barrier work, pass that cookie when parking, invalidate the old proof on transition, and only publish after the generation-specific flush succeeds. Keep existing block-broker authority; no new raw transport access. Defensively test transition before registration, between registration and park, during the flush, and rollback to absent.
2. **DVM completion wait selection.** The all-completions mode remains for old callers; the broker now also exposes a non-consuming exact-ticket wait for single-ticket collection. A bounded multi-ticket wait for the pump remains to be implemented. Match `(generation, request_id, slot)`, including uncollected completions already drained from the shared ring. Completion, cancellation, fault/revoke and actual deadline must distinguish outcome and not consume the collect right. Publish the result before waking selected waiters. Replacing the user's wait must not restore a one-waiter bottleneck. Pump captures its current in-flight tickets and earliest expiry before park; new relevant work must either change its sampled set/wake it or be covered by an already selected in-flight completion. Test wrong-ticket wake, out-of-order delivery, buffered completion, slot reuse, and cancellation racing wait registration and collection.
3. **Runtimed exact process-exit watch.** Extend the existing lifecycle channel or provide an equivalent process-exit handle. Bind enrollment to the loader's successful process custody handoff, using `(pid, process incarnation)` or an exact process capability — not a numeric PID supplied by an arbitrary caller. Listen under the broker's existing session endpoint (or an offload waiter forwarding its wake), and retain terminal evidence if the process exits before/while enrolling. Kernel publishes after process-wide exit/status determination; signal only after evidence is reachable. Define consumer restart/unsubscribe and an overflow result with exact-incarnation reconciliation rather than a periodic full scan. Keep policy (restarts and token refunds) in runtimed; keep wait4 consumption for actual children. The existing lifecycle notification mapping is a sequence hint scoped to rootd/syscalld/vfsd (standalone `procd` is retired), not a subscription with this authority or a wake source for the session broker.

## Ring 3 DVM readiness (connected)

Producer chain, each hop publish-then-signal: storaged proves a generation
(media barrier) or revokes it, bumps its availability sequence under the book
lock, then notifies the one enrolled latch (`readiness_subscription.rs`:
`publish_proven_generation` / `revoke_proven_generation`; enrolment is
`COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH`, vfsd-owner only, valid while
unready, returns `(generation, sequence)` sampled under the enrolment). vfsd's
`volume_watch` thread re-enrols on every wake and reconciles on a changed
*sequence* (new generation, revoke and same-generation recovery alike; a
coalesced revoke+republish is still a sequence change): it drops every
volume-backed mount (`invalidate_volume_mounts`: mount generation bump, caches
and shared mappings purged, memory filesystems untouched, open handles fail
`ESTALE`), mounts the proven generation, and publishes a per-mount verdict
(`mount_ready::ready_flags`) only if the mount was admitted against exactly the
generation storaged proves. Consumers enrol their own latch and read the
snapshot through the single authenticated vfsd endpoint
(`COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH`; admitted only for the live owner of
`IPC_SERVICE_UISERVER` or `IPC_SERVICE_SESSIOND`, which rootd's routing manifest
now allows to look vfsd up). Enrolment registers and samples under one lock, so
a publish either precedes the sample or notifies the new subscriber.

Remaining clocks (all audited): storaged's 30 s and vfsd's and consumers' 5 s
park audits (a change found only by an audit is a lost wake), failure backoff
for refused enrolments or a failed reconcile, and runtimed's capacity `EAGAIN`
backoff. Not event-driven: a vfsd restart while consumers are enrolled is
repaired by their 5 s audit re-enrolment (enrolment is idempotent per
pid+endpoint). vfsd baseline adoption: the first observation after a vfsd start
adopts a mount already admitted against the same generation instead of dropping
it.

## Evidence

`formal/ring-proofs.d/p2.tsv` names the production pool, FAT mutex, direct class admission, SLOW executor, drain, pump idle and last-chunk models. The shared source registry already covers the snapshot handoff and storage gate; no duplicate state-machine copy is needed. The FAT guard compile-fail test checks the `Sync` boundary. Model backends substitute only scheduler/notification primitives; host tests do not exercise RustOS syscall delivery.
