# Polling ownership: netd, inputd and uiserver

## Event paths

- netd's refund worker snapshots `RefundWake` before inspecting the accounting
  book. Producers publish the refund or ACK under the accounting lock, drop
  that lock, then advance the wake epoch. An empty book parks indefinitely;
  failed work has a bounded exponential retry. The actual epoch implementation
  in `services/netd/src/epoch_wake.rs` runs against Loom and Shuttle mutexes
  and condvars in `p3-refund-publication` (no timer to hide a lost wake).
  Socket waiters use the same epoch with broadcast enabled. Publication
  advances the epoch even with no sleepers; it only calls the condvar if a
  waiter enrolled under the same lock (`p3-readiness-broadcast`). The stack
  owner work sequence, worker reply custody, and TX-credit versus lease
  retirement are also covered in the production-source `lane_p3` models.
- uiserver no longer gates runtime or console work on a 16 ms idle tick. Input,
  Wayland, console, runtime sync, launcher, UI assets, background and GPU-init
  workers publish before waking the compositor. An early producer before
  waker installation is read during the initial loop turn. The idle wait uses
  the nearest owned deadline, plus a 250 ms health/summary backstop. Console
  queue saturation uses blocking send after waking the owner. Startup expiry
  and frame/animation pacing are clocks, not readiness notifications.
- uiserver and sessiond reconcile ambiguous launch/terminate delivery by
  parking on the original authenticated transaction, not on a running-set
  digest. Runtimed publishes the terminal result before servicing the held
  reply. Expiring a reply lease permits re-enrollment, not re-submission;
  only failed transport or watch admission gets client-side backoff.
- The initial uiserver/inputd pointer-surface handshake was removed. Only
  uiserver owns desktop geometry; inputd forwards device coordinates.
- inputd's initial DVM aperture admission parks in `SYS_RUSTOS_INPUT_WAIT_BROKER`
  (argument: startup expiry in ns) on the transport's admission-readiness epoch.
  The kernel snapshots the epoch before inspecting admission state, registers on
  the input waiter list, rechecks the epoch, and parks only while unchanged.
  Producers publish state first, then bump the epoch and sweep waiters: install
  commit, sticky install rejection (waiter fails closed with `ENODEV`), revoke
  quiescence, withdraw request and reactivation, and any driver-domain doorbell
  arriving while no aperture is installed (the republished-aperture edge; the
  MSI-X vector stays registered across revoke). The park uses the generic waiter
  list, so a predecessor still holding the single ingestion slot cannot strand
  a replacement; its teardown publishes. The 30 s budget is an expiry clock
  handed to the broker (`ETIMEDOUT`), not a retry interval; the 10 ms to 250 ms
  backoff sleep is gone. Revocation now also rings the L0 peer after clearing
  the ready flags (it previously relied on the relay's 50 ms credit deadline).
  Not covered: an aperture whose header is unpublished before the first MSI-X
  arm has no in-kernel producer, since nothing can ring a vector that is not
  armed yet. In-tree the launcher writes the header before QEMU starts, so this
  only expires fail-closed at the deadline. BAR0 doorbell delivery is not
  KVM-verified; the 25 ms ingestion watchdog and the relay's bounded startup
  probe stay as negotiated recovery.
- Receive and input-read failures use capped backoff. Ordinary syscalls block;
  a failed receive is not a normal progress source.

## Remaining producer edges

| Wait | Missing contract |
| --- | --- |
| uiserver GPU fences | **Converted.** The DVM control/offline IRQ bumps `GPU_WAKE_EPOCH` and wakes the single armed waiter (SeqCst fences pair arm and publish; install and revoke also publish). `SYS_RUSTOS_DISPLAY_GPU_WAIT` snapshots the epoch, arms, rechecks, parks with a 1 s authority-revalidation deadline and takes no handle-table lock. uiserver's `uiserver-gpu-control` worker relays the epoch to the UI wake; the exact completion query stays the consumer. The 16 ms re-query timer is gone; a stalled frame is re-queried only after `GPU_COMPLETION_TIMEOUT` and then every 1 s (the kernel's elapsed-time re-doorbell). Frame pacing remains timer driven. |
| uiserver composed GPU/UI wake | **Comparison only** (`RUSTOS_UI_COMPOSED_WAIT=1` in the private signed build). The first eventfd/general-waitset candidate had mixed p99/max results and its private syscall is retired. The replacement shares the existing exact uiserver waiter between device and software notifications: producers publish their work then kick only if the UI armed, the UI rechecks its userspace work generation after arming, and the kernel compares the previously observed hint before parking. A software kick is admitted under the live uiserver publication, and scheduler wake happens after that lock is dropped. The IRQ/soft hint has mixed provenance; only `QUERY_COMPLETION` settles a frame. The legacy forwarding worker is still the production default. Accept the replacement only after signed KVM with both `composed software kick accepted` and `composed shared hint observed`, full input/completion evidence, and p99/max checks. |
| uiserver application-budget / dependency retries | **Dependency availability converted.** A launch RPC whose catalog `runtime_deps` are neither running nor launched-once is parked in runtimed's bounded launch queue (still `EINPROGRESS` on the same transaction) and becomes runnable on the broker turn where the dependency's own launch finishes or the reaper changes the running set; it is no longer refused `EAGAIN` for uiserver to re-ask, and an absent dependency ends `ETIMEDOUT` at the transaction deadline (final). Runnable queued entries keep FIFO order and a waiting one never blocks the others. **Application-budget wake hints.** uiserver enrols one of four reusable private latches before launching. Kernel task/process reclamation and successful loaderd/rootd Job release or realm/limit changes latch opted-in loaderd clients. Each wake triggers a fresh admission attempt; loaderd still collects demand-driven and decides the grant. The retry window is 90 s and at most 90 retries. A 5 s audit remains for memory-only changes and ambiguous EAGAIN; an unavailable latch falls back to that audit. |

Converted: uiserver's boot-volume asset load and acceptance-contract/selector
reads (`boot_volume::read_when_ready`: no read before vfsd's ready snapshot, one
fresh read after it, one more only if the ready epoch moved under a failed read;
see `docs/ai/polling-p2.md`, "Ring 3 DVM readiness"). The acceptance selector is
no longer read once at startup, where an early negative could be cached.

These waits are not claimed converted. Replace each timer only once the
producer and consumer are connected and can reconcile publication before
registration, teardown, and provider replacement.

The netd stack owner waits on its service IPC endpoint, with DVM RX enrolled
as an additional wake source only for a doorbell attachment and an initialized
stack. After arming the scheduler, the kernel publishes the one-shot RX arm
and rechecks the ring; the IRQ wakes the enrolled receiver, not a relay
thread. Revocation and predecessor retirement advance the lease wake sequence
and end the wait; the sequence is a hint, not packet authority. The owner
also observes endpoint notifications from non-owner work and the protocol or
closing deadline. A full turn gives IPC a nonblocking receive opportunity
before draining again. The ordinary bounded-receive ceiling also covers late
mode discovery; a polling-only attachment uses the explicit cadence below.

Current network transport matrix (not a negotiated compatibility contract):

| PCI/relay mode | Current behavior | Eventless exception |
| --- | --- | --- |
| Valid single-vector MSI-X, matching doorbell relay | Declared `DOORBELL`; RX can end `NET_RECV_WITH_SENDER_BOUNDED` | None. |
| No MSI-X | Declared `POLLING_ONLY` by `PACKET_RX_MODE`; ordinary bounded IPC receive | Explicit, named cadence `PACKET_POLLING_ONLY_CADENCE` (10 ms, only while an INET stack exists). Not an event conversion. |
| Present but invalid MSI-X or invalid doorbell registers | Installation rejected | No silent polling fallback for this case. |

netd socket admission now snapshots its state wake epoch before querying the
broker, and authenticated inputd session transitions publish the broker lease
and local epoch before advancing that wake. The admission wait is bounded by
its request and lifecycle deadlines. Socket admission and packet readiness remain distinct predicates.
