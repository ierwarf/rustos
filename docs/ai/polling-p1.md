# Polling removal, lane p1 (rootd, initd, sessiond, devmgrd, pagerd, procd, loaderd, driver-domain-host)

> Historical audit: the optional standalone sessiond launcher and standalone
> `procd` service (service ID 9) were later retired. The stable session policy
> endpoint still belongs to runtimed; fork policy lives in `syscalld/src/fork_lane.rs`,
> `execve` calls `loaderd` directly with a Ring 0 `exec_ticket`, and signals /
> `wait4` run in Ring 0.

Scope: `services/{rootd,initd,sessiond,devmgrd,pagerd,procd,loaderd}`,
`libs/{observability-client,driver-domain-host,driver-domain-protocol,runtime-control,session-profile}`.
Contract references: `docs/ai/service-concurrency-contract.md`,
`docs/ai/performance/ring3-redesign-plan.md` (I2: no poll where an owner can wake).

## Converted to events

| Site | Before | Now |
| --- | --- | --- |
| initd supervisor idle turn (`services/initd/src/main.rs`) | `thread::sleep(10 ms)` every pass | `ChildHub::wait_for_exit(epoch, supervisor_wait(..))`: parks on a futex epoch word until a child exit is published or the nearest deadline it owns (startup deadline, 100 ms lease reconciliation, update poll, retry backoffs, secondary-service defer) |
| rootd post-init supervisor | 10 ms receive slices to look for process exits | The kernel queues lifecycle evidence, releases the queue lock, then notifies the live rootd endpoint. The receive deadline is the minimum of restart, health, update, orphan, readiness, pressure watchdog/census fallback, and realm retry due times. Bootstrap keeps its separate readiness cadence. |
| initd child reaping | `wait4(WNOHANG)` on every 10 ms pass | `initd-reaper` thread blocks in `wait4(-1, 0)`, publishes `(pid, status)` then bumps the exit epoch; parks on the spawn epoch while no child exists (`child_events.rs`, `child_signals.rs`) |
| Retired standalone launcher (historical) | full `snapshot_running_programs` round trip + `sleep(8 ms)` per pass while a launch was pending | It switched to the `runtimed` change watch before retirement; the signed automatic policy is now supervised directly in `runtimed`. |
| driver-domain-host ivshmem broker (`ivshmem.rs`) | nonblocking accept/peek + `sleep(100 ms)` loop; `wait_for_peer_count` slept 10 ms slices | `poll(listener, shutdown eventfd, peer sockets)` with no timeout; peer count published under a mutex/condvar that the waiters park on; shutdown writes an eventfd |
| rootd pressure thread (`services/rootd/src/main.rs`) | `sleep(20 ms)` census loop | parks on a private endpoint that the kernel latches on every free-page edge at the reserve (`SYS_RUSTOS_ROOTD_MEMORY_BROKER` with `FLAG_SUBSCRIBE_PRESSURE`). Idle waits end on the edge or the 250 ms watchdog beat; while pressure is engaged (kernel latch low, free at/below the reserve, a kill settling, the env-gated limit probe, a failed census or no subscription) it keeps the 20 ms pace the governor's settle windows need |
| pagerd library custodian (`services/pagerd/src/main.rs`) | `library_pressure` read every 100 ms | subscribes with `LIBRARY_OBJECT_OP_PRESSURE_SUBSCRIBE` at its 32x-reserve high water and parks on the latched endpoint with a 30 s re-read backstop; objects remaining while still short are retired at a 100 ms pace |

Memory-pressure edge (`kernel/compat/src/memory_pressure.rs`, vocabulary from Linux PSI
triggers and kswapd watermark wakeups): the allocator publishes nothing new and wakes
nothing. The normal-context fault-frame producer task, which already runs every tick
and reads the aggregated free mirrors, applies each subscription's state machine
(latch low at `free <= threshold`, release at `memory_pressure_release_pages`, a
quarter-threshold band of at least 64 pages, so a counter hovering on the threshold
reports one edge), publishes the state under a leaf lock, drops it, then latches the
subscriber endpoint through the IPC runtime. Consumers read the counters (the reply
carries the kernel's `low` flag, read before the counters) and only then receive, so an
edge after the read leaves the latch set. Re-subscription replaces the registration
(restart/provider replacement); a stale endpoint or dead owner fails the notify closed
and is counted. Rootd with no endpoint or a rejected subscription logs once and stays on
the 20 ms pace; it never idles without a wake source.

Protocol notes (lost-wake rules): the producer publishes data first, then bumps the
epoch and wakes; the sleeper reads the epoch before it looks at the data and parks only
while the epoch is unchanged, with compare-then-sleep inside the futex. A leftover bump
costs one spurious pass. Wrapping `u32` epochs are safe because a sleeper cannot miss
2^32 bumps between its snapshot and its park (checked at the wrap in
`p1-child-signals-wrap`). Proofs: `formal/ring-proofs.d/p1.tsv` (`p1-child-signals-*`).

## Retained, annotated `// timing(<kind>)`

Kinds used: `expiry`, `backoff`, `heartbeat`, `hardware`, `progress` (bounded spin or
single yield over a few instructions, not a wait on another party), `terminal` (fail-closed
park). The proposed `reconcile` kind is retired: initd's update re-read is driven by the
rootd change watch below, and its remaining 250 ms intervals are a failure retry (`backoff`)
and the KVM release-probe wait for a late-mounting volume (`hardware`).

## Needs a kernel primitive (not implemented: lives in owned directories)

1. **Lifecycle exit evidence (connected).** Rootd's lifecycle queue already rang
   its latched endpoint after publication (`record_process_exit` ->
   `notify_rootd_supervisor`), and service registration rings it too. The
   post-init receive was already due-time driven; the bootstrap readiness
   boundary now waits until the nearest deadline rootd owns (`bootstrap_idle_ms`:
   core readiness charge or restart backoff) instead of a fixed 10 ms slice, so
   `ROOTD_SUPERVISOR_IDLE_POLL_MS` is gone. Procd has no timer at all: it drains
   its own queue before every request it interprets, so a missing endpoint wake
   there only delays eviction of dead-process state, never a decision (overflow
   rebases). Runtimed needed a different contract, now built: exact
   process-incarnation evidence bound to spawn custody, `proc_exit_watch`
   (see `docs/ai/abi/loader-scheduling.md`), not the rootd queue of numeric PIDs.
2. **Kernel memory-pressure notification (connected; see the table above)**: the
   remaining timers are the governor's own settle windows and a liveness beat, not
   discovery of a crossing.
3. **App-buffer broker completion**: exact-sequence TAKE now uses a bounded,
   non-consuming kernel wait on the provider's display interrupt; TAKE remains
   the sole consumer. REAP is event-driven too: `WAIT_RETIRE` parks on the
   provider interrupt while a retirement is in flight, and a devmgrd watcher
   parks on a kernel teardown epoch published after every app-buffer
   capability/mapping reference release (`device_buffer.rs`); the 2 ms sleep
   and 250 ms idle timer are gone. Only a 250 ms failure backoff remains,
   armed after a REAP that failed or ran out of budget.
4. **Any-owner service-endpoint wait (connected)**: pagerd's warm worker
   parks for vfsd within its existing 60-second budget. Uiserver's former
   inputd pointer-surface handshake used the same wait before the now-removed
   geometry mirror. `IPC_WAIT_SERVICE_ENDPOINT_FLAG_ANY_OWNER`
   requires `expected_pid == 0`; publication wakes both exact matching PID
   and any-owner waiters. The recheck and grant still bind to the exact live
   endpoint and owner; the grant is published for its service epoch. An
   exiting publisher does not satisfy an any-owner wait. Exact-PID behavior
   is unchanged. The updated consumers and kernel must ship together.
5. **Consumer-advance and arm doorbells on the DVM input ring** (driver-domain-host
   credit wait 1 ms, arm wait 1 to 10 ms): RustOS ring0 input receiver rings no doorbell
   when it advances the consumer cursor or arms; L0 re-reads the shared header.
   The fixed one-vector broker does allocate peer 1's receive eventfd and announce it
   to peer 0 (`input_broker_announces_the_reverse_eventfd_to_peer_zero` verifies the
   broker edge), but the input kernel does not map/ring BAR0 and the L0 producer drops
   its own eventfd. The test does not establish QEMU MMIO delivery. In particular,
   peer 1's announcement is asynchronous: a shared-header update and attempted ring
   before QEMU processes that announcement cannot be assumed to wake L0. Removing
   the bounded polls requires an end-to-end admission handshake that covers that
   window, publication-before-notification and provider replacement/teardown.
6. **Procd inheritance wait (connected).** The receiver retains the original
   detachable reply in a bounded parent-keyed queue and continues handling other
   requests. The last `ForkInFlight` owner resumes that request after inheritance;
   absolute ABI deadline expiry refuses before execution. Full admission still
   returns a definite `NOT_ACCEPTED` for bounded overload backoff.

## Rootd change watch

`SUPERVISION_WATCH` admits one exact live initd lease and a private endpoint
with delegated rootd notify authority. Rootd publishes lease/update state
before ringing the latch; service registration also wakes rootd so late
endpoint admission is observed. Initd's receiver publishes a change bit and
advances the existing supervisor futex epoch. It reconciles after enrollment
and notification, with genuine query/adoption deadlines separate from a 5 s
audit/re-enrollment backstop. The existing bounded receive ABI reports both
notification and timeout as `EAGAIN`, so an expiry race always reconciles.
The initd identity-only publication remains requestless.
