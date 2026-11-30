# Ring 3 redesign plan: waits, deadlines, admission, supervision (2026-11-29)

Status: **Phase 0 (inventory part), Phase 1 and the vfsd→storaged part of Phase 2
are implemented; the rest of Phase 0 and 2 and Phases K, 3 to 8 and R are proposal.** See [Phase 0 and 1 status](#phase-0-and-1-status). Static reading of
the tree at `a225cf8a` plus its uncommitted changes, and public design references. It
extends [the structure audit](ring3-structure-audit.md) (per-service defects)
and [the IPC audit](ring3-ipc-audit.md) (what is connected). Owner rules stay in
the [service concurrency contract](../service-concurrency-contract.md) and
[timeout recovery](../timeout-recovery.md); this file only says how to make the
code conform to them and keep it conforming.

No design makes a later rewrite impossible. What this plan does is make the
four properties that keep forcing rewrites (deadline, wait, capacity, ownership)
**mechanically checked**, so a replacement of any one service stays local.

## 1. Premise, corrected

The rules already exist: one operation has one admitted deadline and child
limits "can shorten it, never renew it" (`timeout-recovery.md`); the call graph
is a DAG (R9); idle supervisors park on one wait point (runtimed, rootd). The
shared `AbsoluteDeadline` type exists (`libs/rustos-user-abi/src/deadline.rs`)
and is used by loaderd, inputd, devmgrd, vfsd, procd.

The defect is **conformance, not absence of a rule**. Nothing checks it, and
code written before or beside the rule still ignores it. Evidence read this
session:

| Rule | Counter-example in the tree |
|---|---|
| Child limit never renews | `services/storaged/src/read_engine.rs:696` starts `Instant::now() + COMPLETION_TIMEOUT` (15 s) for each read; it is not derived from the request. `services/vfsd/src/block.rs:466` calls storaged with the constant `IPC_BOOT_CONTROL_HARD_LIMIT_MS` (5 s), not the snapshot ticket's remaining time. The caller gives up at 5 s; the owner may keep the ticket up to 15 s. |
| No poll where an owner can wake | `libs/rustos-svc-runtime/src/loader_client.rs:140,165` and `services/loaderd/src/snapshot_client.rs:126` sleep 5 ms between BEGIN/POLL; `services/vfsd/src/storage_owner.rs:181` sleeps 1 ms in a CAS loop. |
| Bounds are bounds | `STORAGE_ACQUIRE_SPIN_LIMIT = 1 << 24` with a 1 ms sleep after 4096 spins is hours, not a diagnostic bound. |
| Sizes come from measurement | `SLOW_EXECUTORS=4`, `SLOW_QUEUE_DEPTH=4`, `FILE_MAP_EXECUTORS=4`, `BULK_READ_WORKERS=2`; the contract itself says storaged slot occupancy is "not yet measured". |
| Timeouts are classes | Four shared classes (16 ms / 100 ms / 5 s / 30 s) in `libs/rustos-user-abi/src/performance.rs`, but `cargo xtask timeouts` finds 223 untagged line-level sites in production code (uiserver 80, rootd 21, netd 21, runtimed 18, vfsd 16, initd 15; test code excluded), each a sleep, a duration literal or a literal-valued timing constant. |

Not verified: that these are the causes of the live Chrome failures. The
structure audit says no log event ties an IPC timeout to the child `openat`
`EBUSY`. Phase 0 exists to settle that before any larger move.

## 2. What the references contribute

Used as design input only; no ABI is copied. Search coverage was thin for some
topics, noted below.

- **Deadline propagation** ([gRPC deadlines](https://grpc.io/docs/guides/deadlines/),
  [ASP.NET Core gRPC](https://learn.microsoft.com/aspnet/core/grpc/deadlines-cancellation)):
  the remaining budget goes to every downstream call instead of a fresh timeout
  per hop; the deadline covers all retries; the smallest applicable deadline
  wins; when propagation breaks, callers give up while downstream keeps working
  on abandoned requests (exactly the storaged 15 s vs 5 s case). Absolute stamps
  need a shared clock; here all Ring 3 services share `CLOCK_MONOTONIC`, but DVM
  and L0 do not, so those boundaries keep a local remaining-time contract (as
  `timeout-recovery.md` already states).
- **Timeouts, retries, jitter** ([AWS Builders' Library](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/)):
  retry at one owned layer, cap backoff, add jitter, and choose timeouts from a
  stated acceptable false-timeout rate against measured latency, not by feel.
  The article's percentile method did not appear in the search snippets; read it
  before fixing numbers.
- **Overload** ([SRE book ch. 21](https://sre.google/sre-book/handling-overload/),
  [ch. 22](https://sre.google/sre-book/addressing-cascading-failures/)): per-client
  quota, shed at the head of the queue when the deadline already passed, rank
  work by criticality and cost, do not treat all requests as equal. The
  deadline-at-dequeue point is the part RustOS lacks in storaged/vfsd.
- **Event-driven completion** ([Zircon `zx_object_wait_async`](https://fuchsia.googlesource.com/fuchsia/+/5e786c3/docs/reference/syscalls/object_wait_async.md)):
  subscribe to a signal on a port, one-shot or repeating, level-triggered by
  default so a signal already asserted is not lost, cancel removes the queued
  packet. This is the semantics the loader/vfs completion wake needs; the
  existing `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY` plus bounded receive is the
  RustOS-native carrier and needs a level-triggered rule, not a new syscall.
  The search did not explain Fuchsia's rationale; this is the mechanism only.
- **CPU budget vs response deadline** ([seL4 MCS](https://docs.sel4.systems/Tutorials/mcs.html)):
  scheduling contexts, donation over IPC, passive servers. This is a separate
  axis from a response deadline and the repo already says so. Adopt only as a
  later question (should a vfsd worker run on the caller's budget?); the search
  did not establish how overrun is reported, so no commitment here.
- **Other microkernels** (checked against their documentation; none is copied):
  [L4Re](https://os.inf.tu-dresden.de/L4Re/doc/l4re_concepts_ipc.html) takes a
  timeout per IPC phase, relative or absolute; [Zircon `channel_call`](https://fuchsia.googlesource.com/fuchsia/+/5e786c3/docs/reference/syscalls/channel_call.md)
  takes one absolute deadline and a transaction id so a late reply is not taken
  for a newer request; [QNX `TimerTimeout`](https://www.qnx.com/developers/docs/7.1/com.qnx.doc.neutrino.lib_ref/topic/t/timertimeout.html)
  arms the timer on the kernel blocking state (SEND, REPLY, RECEIVE) and can
  notify the server when a REPLY-blocked client times out; L4-family IPC
  dropped finite timeouts in discussion
  ([2005 thread](https://os.inf.tu-dresden.de/pipermail/l4-hackers/2005/009702.html))
  in favour of timer events; [MINIX 3](https://mameli.docenti.di.unimi.it/solab/export/25/tags/minix3.1.2a-orig/minix/servers/rs/main.c)
  detects failure by heartbeat and recovers by policy rather than by call
  timeout. What RustOS takes from them: one absolute deadline from the origin,
  enforcement in the kernel wait (`SYS_RUSTOS_IPC_CALL_BOUNDED`), a request
  identity for late replies (already the one-shot reply rule), and **telling
  the server when the caller gives up**, which the plan did not yet say.
- **Supervision** ([Erlang OTP supervisor](https://www.erlang.org/docs/24/design_principles/sup_princ)):
  restart intensity per period, escalate to the parent when exceeded, and limits
  multiply across levels so do not copy one value to every level. RustOS shares
  one `SERVICE_HEALTHY_FORGIVENESS_MS` between rootd and initd; per-level
  intensity and the multiplicative effect are not written down.
- **VFS server concurrency** ([MINIX 3 VFS](https://src.rcs.uwaterloo.ca/xref/minix3/minix/servers/vfs/README)
  has per-vmnt and per-vnode locks with an ordering rule; the
  [CrossFS paper](https://par.nsf.gov//servlets/purl/10297981) argues for
  finer concurrency control than one lock). Search did not reach Genode's VFS
  locking. Direction supported: per-mount or per-object locks with a documented
  order, not one service-wide gate.

## 3. Five invariants, each mechanically checked

**I1 Deadline.** Every cross-service request carries an end instant (or, across
a non-shared clock, a remaining-time budget). A callee derives its own limit as
`min(own class limit, caller remaining)`; it never creates a fresh one. Zero is
never "unlimited". Expired at dequeue means dropped with no side effect.
*Check:* one `timeouts` module owns all class values; `cargo xtask check` fails
on a raw duration literal outside it (allow-list for test code and hardware
protocol constants); a unit test asserts every declared nested pair has
`inner < outer` (storaged ticket < vfs call < loader lease < exec caller).

**I2 No poll where an owner can wake.** Completion of work one service owns is
delivered by an exact-owner wake (generation + request id), level-triggered so
a missed edge cannot strand a waiter. Timers remain only for expiry, backoff
with jitter, and heartbeat. Each service has one wait point.
*Check:* an xtask scan lists every `sleep`/`yield` in production code; each must
carry a justification tag from a small set (`expiry`, `backoff`, `heartbeat`,
`hardware`), otherwise the check fails.

**I3 Capacity is declared and measured.** Per class: concurrent workers, queue
depth, per-client share, refusal word. Values live in one manifest consumed by
both the service and the contract table, and each carries the measured occupancy
it was sized from. Every class exports occupancy and refusal counters.
*Check:* the contract table is generated from the manifest, not hand-edited;
a class with no counter fails the check.

**I4 Wait-for graph is declared and acyclic, including locks.** R9 covers
synchronous calls. Extend it to blocking lock holds that span a call and to
detached completions that a receiver later waits on. Each edge has a deadline
class.
*Check:* the declared edge list is compared against call sites (R9 already does
part of this); a service-wide lock held across a peer call is an error.

**I5 One policy owner and explicit supervision.** Each state machine
(application launch, restart, service lease, update) has one owner; others
consume generations. Restart intensity/period is stated per supervision level
and total restarts before escalation is computed, not assumed. Watchdog kills
are a policy with a stated recovery, not a hard-coded 3 s exit.

## 4. Target shape per service (delta from the structure audit)

Only what changes the shared structure; per-service detail stays in the audit.

- **vfsd.** Replace `lock_vfs_storage` with per-mount/namespace state behind
  parking locks with a written order; no lock held across a storaged call.
  Receiver stays small; open/billing/checkpoint run through typed admission and
  completion. Split control from device wait so a stalled volume does not stop
  unrelated namespace work.
- **storaged.** Control lane independent of bulk; ticket submit and completion
  separate; every ticket carries the request deadline and is dropped at dequeue
  when expired; `COMPLETION_TIMEOUT` becomes the class ceiling, not a fresh
  timer. Unknown write is quarantined as today, never replayed.
- **loaderd / loader client / snapshot client.** BEGIN returns a ticket; the
  wake arrives through the I2 mechanism; POLL becomes a fallback query on
  resnapshot. Staging, admission and commit are separate; prepared state is
  pinned, not rediscovered.
- **syscalld / procd.** Reusable bounded executors sized from occupancy
  counters; no transient `clone` on a receive path; commit takes no VFS or
  storage call while a process MM lease is held.
- **runtimed / sessiond.** One launch-policy owner (decision recorded in
  Phase 6); lifecycle states admitted → spawned → exited → visible/ready are
  queryable and survive a lost reply.
- **rootd / initd.** Versioned lease snapshot plus change watch replaces
  steady polling; supervision intensity per level documented.
- **uiserver.** Frame, input, protocol, GPU completion are separate owners with
  bounded immutable handoffs; the 3 s/7 s watchdog is re-derived from I1 classes
  and its `NETD_STREAM_LEASE` exception is removed or justified (the audit says
  Wayland AF_UNIX is not netd traffic; unverified here).
- **netd / inputd / devmgrd / pagerd.** Targeted only, per the audit: one owner
  for stack mutation in netd, an exact-generation completion for inputd's netd
  barrier, no merging of provider queues in devmgrd, no VFS in the pager fault
  path.

## 5. Phases

Each phase ends with its old path deleted (AGENTS.md: no compatibility layers)
and its owner contract updated. ABI breaks are made across all producers and
consumers in the same batch.

**Phase 0: attribute before moving.** Join request id + owner generation +
PID/TID/op across admission, receive, dependency wait, commit, reply and caller
resume (audit "shared mechanisms"). Add occupancy and refusal counters to every
class in I3. Generate the timeout/poll inventory automatically (not by hand).
*Exit:* a reproduced Chrome child `openat` `EBUSY` is attributed to one branch,
or shown not to be a Ring 3 wait at all; every class has measured occupancy.
Without this, later sizes are guesses.

*Added scope (2026-11-29):* the request-id join and the per-class occupancy and
refusal counters are the unfinished half of this phase and gate Phase 5. Also
attribute, with one KVM matrix (4, 8 and 16 vCPU, loaded Chrome), the three
live unknowns: the thread-clone `EAGAIN` origin (`thread-publication-refused`
reasons; reason 4 `MembershipGrant` appears 0 to 3 times per run), the DVM
`gpu-frame-present-fences errno=110` failure, and netd late-reply rejections.
Each is closed as "Ring 3 wait", "kernel refusal" or "not a defect" with the
log row that shows it.

**Phase 1: timeout manifest and checks (no behavior change).** Create the
`timeouts` module, route all constants through it, add the nesting test and the
literal/sleep checks (I1, I2 tags). Fix the violations that are pure constants,
e.g. storaged ceiling vs vfs call limit.
Also in this phase: a build-time diagnostic scale
(`RUSTOS_TIMEOUT_EXPOSE_SCALE`) that multiplies every manifest limit together, so
a path that survives only through a short timer becomes a long stall that can be
seen and attributed. It covers only what is routed through the manifest.
*Exit:* `cargo xtask check` fails on a new raw literal; nesting test green;
`check` passes at scale 1 and at a scale above 1.

**Phase K: kernel wake and publication protocol (before Phase 2).** The
2026-11-29 stranded-receiver stall (procd, once vfsd, at 16 vCPU; 7 of 8 runs)
was a kernel protocol defect, not a Ring 3 wait: `enqueue` pops the parked
receiver, tries to wake it, and on refusal a caller-side predicate decides
whether to push it back. That predicate listed wait states by hand and missed
`Paired`. A structure that needs a per-state restore rule will repeat the bug
each time a state is added. Replace it:

- K1 *Reserve, then commit.* The endpoint keeps the receiver in its waiter list
  until the wake is committed; enqueue takes a reservation that either commits
  (entry removed) or aborts (entry untouched). Delete `recover_unwoken_receiver`,
  `restore_refused_receiver`, `retry_transient_receiver_refusal` and the
  rollback-after-pop paths once nothing pops early.
- K2 *One typed receiver-wait state* exported by the scheduler (armed, committed
  block, paired, runnable, gone) instead of boolean predicates per caller; a
  refused wake of a paired task is recorded for replay by `wake_retry`.
- K3 *Endpoint invariant, checked.* A queued request with a committed receiver
  absent from the waiter list is unreachable; keep the wake history ring and
  make the stall report and a debug assertion test it. The TLA+ witness for the
  endpoint protocol (register, enqueue, reserve, commit, abort, pair, exit) and
  its source-conformance row are part of this phase, not Phase 8.
- K4 *Absent publication is not failure.* Audit every lock-free process-identity
  reader (`with_current_user_copy_mm`, `current_pager_vma_snapshot`, and any
  other); each needs a locked fallback or a typed retry, and any republish path
  keeps the "unchanged, no write" rule.
- K5 *Masked failures become typed.* `SHARED_LOCK_SPINS = 100_000_000` (three
  copies, `frame_descriptor_ledger.rs`) hides the `retirement.rs:84` panic;
  replace with a diagnostic bound and a typed result. `monotonic_nanos()` failure
  must degrade per service, not `exit_group(125)` for the whole service.
- K6 *Thread publication.* Every `thread-publication-refused` reason maps to its
  own errno; `EAGAIN` only for a resource refusal. Settle whether `poll` can
  report `EAGAIN` for a thread that was created after slot reuse (nonce
  mismatch); fix by binding the receipt to the creation generation. Fix the
  open TLB-shootdown lockdep panic at about 1000 threads
  (`kvm-smoke --fault-probe` `thread-storm`).
*Exit:* fault scenario that refuses the wake at every receiver state leaves no
stranded receiver; 16-vCPU Chrome x16 has zero `long-blocked` rows and zero
anomalous history events; `ipcbench` shows no regression beyond noise (the
reserve/commit change is on the IPC hot path, so measure before accepting).

**Phase 2: deadline on the wire where missing.** Add a deadline/remaining-time
field to the vfsd↔storaged request and any other hop found by Phase 1's graph;
drop-at-dequeue in vfsd and storaged. Version-bump the wire; update both sides.
When the caller's wait ends, the server is told (QNX unblock pulse, gRPC
cancellation) and checks the deadline and cancel state at dequeue and between
steps of long work. A caller that only stops waiting leaves the server working
for nobody.
*Exit:* injected slow block: caller times out and storaged releases the ticket
within the caller's budget; no orphan work.

*Added scope:* the remaining hops: vfsd to storaged INFO, flush, write and the
plain control call; the file-map bulk path (it has no operation end today);
loaderd to vfsd snapshot POLL; procd and syscalld edges. Cancellation reaches the
transport: a window already in flight is withdrawn when its requester gives up.
netd replies carry the requester's end and a reply to an expired caller is
dropped without an error row; the 1 ms zero-timeout poll deadlines in netd
callers are replaced by the Phase 3 wake.

**Phase 3: completion wake replaces polling.** Implement the level-triggered
completion wake on the existing endpoint-notify carrier; convert loader client,
snapshot client, vfs storage wait, syscalld file-map worker wait, procd
inheritance wait, in that order (largest user-visible path first).
*Exit:* zero production `sleep` tagged neither expiry/backoff/heartbeat/hardware
in those paths; empty-poll IPC count in a settled system is zero.

**Phase 4: vfsd and storaged structure.** Per-mount state and lock order,
control/bulk lane split, ticket submit/complete split, per-device fairness.
*Exit:* stalling one volume or the bulk lane leaves INFO, generation change and
unrelated namespace operations moving (audit validation column).

*Added scope:* split vfsd (about 26.5k lines in one service: tmpfs, proc,
inotify, locks, mounts, snapshot pipeline, bulk lanes) into library targets per
owner with a written lock order, so one owner is testable and replaceable alone.
Service crates that are bin-only today (rootd, netd, runtimed, uiserver) move
their logic to lib targets so `cargo test -p <svc>` links. The declared call
graph forbids vfsd to syscalld (the 30 s single-receiver cycle); the R9 edge
check enforces it and milestone `vfsd-syscalld-call` stays 0.

**Phase 5: capacity manifest and executors.** Generate the concurrency
contract table from the manifest; resize every class from Phase 0 numbers;
replace transient thread-per-work with reusable bounded executors. Per-client
share enforced everywhere a pool is shared.
*Exit:* occupancy under 8/16-vCPU Chrome load shows no class pinned at its
limit; refusals are typed and counted.

*Added scope:* helper threads that run on 128 KiB static stacks without guard
pages (vfsd bulk/stage, procd transient workers) move to executors whose stacks
are guard-paged; no resident one-shot thread (runtimed leaked three). Per-job
thread grants stay derived from RAM and the job model; no fixed task ceiling is
reintroduced.

**Phase 6: ownership and supervision.** Decide launch/restart owner between
runtimed and sessiond; write per-level restart intensity and the computed
escalation total; replace initd steady polling with the rootd watch; uiserver
watchdog policy per I5. A watchdog judges progress of the main loop; a pulse
from a separate thread proves only that the thread lives (MINIX 3 heartbeats
and systemd's startup, ready and watchdog states are the reference).
*Exit:* kill/restart tests: one restart per generation, no duplicate child, lost
reply resolved by query.

*Added scope:* uiserver gets the same treatment as a supervised service: bounded
per-client Wayland dispatch (the vendored wayland-backend loop is unbounded), a
first-frame path that never blocks the loop for seconds, a bounded viewport
mapping, and a recovery path that is not always `ECANCELED` (the `Display`
dependency is terminal today). `DvmGpuTimeline::admit` accounts for outputs held
by unpresented frames (`OutputBusy`).

**Phase 7: UI frame path.** Separate present/completion ownership, budgets for
expensive handlers, console graph batching. Depends on 1 and 5.
*Exit:* input-to-present distribution under loaded Chrome meets
`UI_INPUT_TO_PRESENT_HARD_LIMIT_US`.

*Added scope:* a Wayland surface-role model (cursor surface is a plain surface
today; no `set_cursor`), text-input-v3 so input methods and Korean composition
work, and a keymap that is not US-only.

**Phase R: structural debt backlog (policy placement and service internals).**
Items from the 2026-11-24 audit that no earlier phase touches. Each is
re-verified against the tree before work starts; the ones resting on agent
reading only are marked.

- R1 AF_UNIX: named sockets (path namespace, backlog and buffer limits,
  credentials, socket-file creation) move to a Ring 3 owner; on connect the
  service creates a connected pair and hands each end to a process, so
  send/recv/poll never pay an IPC. Anonymous `socketpair` stays kernel-local.
  netd's unused `unix_stream.rs`, `unix_seqpacket.rs` and `path_namespace.rs`
  are candidates for the namespace part. Delete the duplicate kernel-local
  named-socket policy afterwards. Measure Chrome sendmsg/recvmsg/connect counts
  first (never measured).
- R2 `brk` policy lives in one place (`bootstrap_brk` still keeps pages on
  shrink).
- R3 Executable load copies the 306 MB Chrome into a vfsd snapshot (0.46 to
  1.4 s); replace with a shared read-only page cache in pagerd, mapped
  copy-on-write. Depends on Phase 4 and the pager contract in
  `docs/ai/pager/library-cache.md`.
- R4 netd TCP has no accept queue and pre-arms `backlog` sockets (up to 16 x
  256 KiB, lazy commit unverified); ICMPv6 58 is rejected while ICMP 1 is
  accepted in `net_broker_inet_socket_shape_valid` (marked: agent reading).
- R5 Image library staging follows the DT_NEEDED closure plus hand lists for
  dlopen (Qt tsv, NSS constant); derive the list from the manifest and add an
  NSS-initialising case to the harness.
- R6 Fake success and unimplemented paths: console ioctls CREATE, CLOSE, BIND,
  SET_SESSION_STATE (runtimed `session.rs`); FAT rename deletes the destination
  first and case-only rename is a no-op; D-Bus emulation ignores RequestName
  flags and accepts Hello twice. Each becomes a real implementation or a typed
  refusal (AGENTS: no fake success paths).
*Exit:* each item has a test that fails on the old behavior; the superseded
code is deleted.

**Phase 8: retire and prove.** Delete superseded paths and stale comments,
regenerate contracts, extend formal witnesses for I1, I2 and I4 (the endpoint
witness already exists from Phase K).
- Audit the tag set: every `// timing(<tag>)` is justified in review, the
  allow-list stays small, and a site tagged `hardware` names the device
  protocol that sets the value. No tag is applied in bulk.
- Liveness evidence, not a single pass: 4, 8 and 16 vCPU Chrome matrices with
  latency distributions, injected slow/failed provider per edge, kill/restart
  per supervised service, then the nightly profile (`--profile nightly`).
- The PR gate (`formal/verify-all.sh --profile pr`) runs once on the final tree.
- Re-open rule: a number (pool size, class ceiling) may change by editing the
  manifest only. A change that needs a new invariant, a new wire field outside
  the deadline/id/generation set, or a second owner for a state machine is a
  design change and returns to this plan first.

Order rationale: 0 and 1 are cheap and make every later step checkable; K
removes the kernel protocol hazard the live failures actually hit and sits
below every service change; 2 removes a known orphan-work hazard; 3 removes the
polling that dominates the exec path; 4 and 5 only make sense once 0 supplies
numbers. Phases 6 and 7 are largely independent of 3 to 5 and may run in
parallel sessions with disjoint write ownership; R follows 4 (vfsd split) and 5.
Execution order: 0, 1, K, 2, 3, 4, 5, then 6, 7 and R, then 8.

## 6. Validation

Per AGENTS.md tiers: inner loop `cargo xtask check`, focused `cargo test -p`,
1-vCPU `kvm-smoke`; the PR gate once per batch; nightly re-audit before closing
a phase. Add: injected slow/failed provider per edge using
`libs/rustos-fault-injection`; matched 8- and 16-vCPU manual-launch and loaded
Chrome runs with latency distributions; first launch, duplicate click, helper
re-exec, open/mmap under load, reply loss. A single pass and a formal seal do
not establish liveness or latency.

## Phase 0 and 1 status

Implemented in this batch (verified: `cargo test -p rustos-user-abi timeouts`,
`cargo test -p xtask timeout_audit`, `cargo xtask check` at scale 1 and at
`RUSTOS_TIMEOUT_EXPOSE_SCALE=40`; no KVM run):

- `libs/rustos-user-abi/src/timeouts.rs` and `build.rs`: the manifest of shared
  sub-limits, eight declared orderings checked at compile time, and the build
  scale. Seven IPC class ceilings in `performance.rs` and
  `IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS` now go through `scaled_ms`.
- Six shared limits now read from the manifest: storaged completion ceiling,
  initd release-stage call, pagerd library read, heartbeat interval and call
  limit, rootd health timeout, and the vfsd→storaged call.
- Two orderings are recorded as **open**, not fixed: the storaged ticket (15 s)
  outlives the vfsd call that waits for it (5 s), and a vfsd chunk call (5 s)
  can outlast the executable snapshot budget (4 s). Both close in Phase 2.
- `cargo xtask timeouts`: inventory (`timeout-inventory.md`) and ratchet
  (`timeout-baseline.tsv`, 223 untagged sites), wired into `cargo xtask check`.
  Sites are accepted with `// timing(<tag>): <reason>`; none is tagged yet.
- `formal-contracts evidence` refuses a scaled xtask.

Not done, and why it matters:

- **Phase 0 attribution and counters.** No request-id join and no per-class
  occupancy or refusal counters exist yet. Pool sizes are still guesses and the
  Chrome `openat` `EBUSY` is still unattributed. This needs runtime
  instrumentation and a KVM run, which this batch did not do.
- **Coverage of the scale.** Only manifest limits scale. The 223 inventoried
  sites, such as the 5 ms loader poll and the vfsd 1 ms lock loop, keep their
  product values, so a scaled run exposes less than the full set until they are
  routed. `evidence` cannot detect artifacts built earlier under another scale.
- **Tagging.** No site is tagged; the baseline is debt, not approval.

## Phase 2 status (vfsd to storaged bulk read)

Implemented (verified: `cargo test -p rustos-user-abi/-p storaged/-p vfsd`; no KVM
run at the time of writing):

- The storaged bulk-read request carries the requester's end in `arg3`
  (`CLOCK_MONOTONIC` ns, 0 = none). vfsd stamps
  `caller_wait_end_ns(now, operation_end, VFS_STORAGED_CALL_LIMIT_MS)` once per
  call and waits on that instant across retries instead of a fresh 5 s per
  attempt. The operation end is the executable snapshot request's `deadline_ns`,
  recorded per worker thread (`services/vfsd/src/operation_end.rs`) and carried
  into the parallel lanes.
- storaged answers `ETIMEDOUT` before any device work when the end has passed,
  and bounds a started read by `callee_budget_ns` (`min(ceiling, remaining)`).
  `read_engine::Engine::read_before` takes the deadline; the 15 s is now only the
  ceiling for a request that carries no end.
- The two open orderings in `timeouts::NESTINGS` are closed by derivation, with
  tests that a ticket never ends after the wait that stamped it.

Added afterwards (verified: unit tests, `cargo xtask check`, three 16/4/16-vCPU
Chrome `kvm-smoke` boots with zero long-blocked milestones): storaged INFO, FLUSH
and bulk write carry the requester end too (arg3 / `end_ns`), and storaged drops
them at dequeue when late. Phase 0 `ClassLimit` occupancy counters, a registry
and a heartbeat-thread reporter exist; procd and syscalld register their
classes and the heartbeat prints `occupancy class=...` lines (4 per boot seen).

Not done in Phase 2: `vfsd`'s plain `SYS_RUSTOS_IPC_CALL` control call and the
legacy WRITE/READ frames still carry no end; the file-map bulk path has no
operation end in vfsd and is bounded only by the 5 s call limit; a window already in flight is not cancelled at the transport when its
requester gives up; the same derivation is not applied to the loader→vfsd
snapshot POLL, procd or syscalld edges. Phase 3 (event-driven completion) is
unchanged.

## Phase 3 status (completion wake, first edge)

Chosen design (user decision, 2026-11-30): a cross-service notify grant, not a
long-poll. `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW` lets the owner of an endpoint
name a *service* whose owner may notify it; the wake stays the existing
level-triggered latch consumed by a bounded receive. Details in
`docs/ai/abi/ipc.md`.

Implemented (verified: unit tests in ipc-runtime/kernel-compat/svc-runtime,
`cargo xtask check`; KVM below):

- Kernel grant and notify authorization, the svc-runtime wrapper, and the pooled
  `CompletionWait` waiter.
- The vfsd snapshot job notifies the requester's endpoint after publishing its
  terminal state (`VfsExecutableSnapshotRequest.notify_endpoint`).
- The loader client (`loader_client::call`, used by procd/syscalld/initd paths
  that go through it) and loaderd's own `snapshot_client::open` wait on a pooled
  endpoint instead of sleeping; loader request ABI v6 carries the endpoint to
  vfsd for the main image and interpreter stages.

Second step (2026-11-30): the loader client and loaderd's `snapshot_client::open`
are event-driven through `completion_wait::CompletionPacer`. A pending
`POLL_WORK` reply always means loaderd waits on exactly one vfsd job (admission,
prepare and commit all complete inside one POLL turn), so the client parks on
its wait endpoint and reads once after vfsd's notification. The park is bounded
by `timeouts::COMPLETION_WAIT_BACKSTOP_MS` (250 ms, scaled). A wait that ran the
full backstop and whose next read finds the work finished counts as a lost wake;
three of them in a process make new pacers poll on the old 5 ms cadence, and each
is logged. A legitimately long job just re-reads once per backstop.

Measured (KVM Chrome, 16/4/16 vCPU): loaderd logs `staging polls=32
pending_polls=0 committed=16 begun=16`, i.e. exactly two POLLs per exec (main
image, interpreter) and no poll that found the job still running, where the old
cadence sent at least one per stage plus one per 5 ms of staging. No lost-wake
line appeared.

Third step (2026-11-30), remaining paths:

- vfsd storage owner: the acquire loop slept 1 ms between attempts. It is now a
  futex mutex (`vfsd::storage_gate::Gate`: FREE/HELD/HELD_CONTENDED, release
  wakes one only when contended) with a time-based overhold bound
  (`IPC_BULK_DATA_HARD_LIMIT_MS`) that still fails loudly. Tested for mutual
  exclusion under four contending threads.
- vfsd snapshot worker: the idle futex wait was 1 ms (1000 wakeups per second
  per idle worker). It now parks until the next lease end a worker must act on,
  at most `COMPLETION_WAIT_BACKSTOP_MS`; publication and cancellation still wake
  it through the futex word (`snapshot_sessions::idle_wait_ns`,
  `SnapshotSessions::next_lease_end`).
- Fixed a defect in the previous step: `CompletionWait` had lost its `Drop`, so
  every request leaked a pool slot and, after 32 requests, every pacer silently
  degraded to the 5 ms cadence. A test now drops waits repeatedly and checks the
  pool is whole. The earlier KVM figures (`pending_polls=0`) covered at most 16
  execs per boot, so they could not have shown the leak.

Examined and deliberately not converted:

- syscalld file-map executor: it blocks in kernel IPC calls bounded by the
  caller's deadline and contains no sleep or poll; there is nothing to convert.
  Its executor-stack spin is a few instructions between an idle decision and
  stack release.
- procd inheritance wait: this is the kernel's `call_until_accepted` retry of a
  `NOT_ACCEPTED` reply (yield for the first retries, then 1/2/4/8 ms, immediate
  when the fork epoch advanced). Event-driven would need the kernel to park the
  caller on a procd-owned event, which `NOTIFY_ALLOW` does not provide (it
  notifies a user endpoint, not a kernel waiter). Left as is, bounded by the
  caller's deadline; it is progress-driven when forks complete.
- Tagged as backoff or hardware with reasons: receive-error back-offs (syscalld,
  procd, vfsd), the loaderd capacity-busy retry, the pool-spawn wait, and the
  FAT admission retry while the block provider comes up.

### Fourth step: supervisor, storage and UI wait ownership

- initd's child reaper publishes exits to a futex hub instead of 10 ms
  `wait4(WNOHANG)` polling. Its 100 ms lease and 250 ms update reconciliation
  still need a rootd change watch. Sessiond's pending launch waits on the
  running-set digest until the launch deadline; the host ivshmem broker waits
  on sockets and its shutdown event.
- Vfsd parks FAT lock contenders and publishes worker-pool readiness. The
  bulk owner now uses one completion sample for both the terminal test and
  futex expected value. Storaged's idle read pump parks without a spare tick;
  device readiness and exact ticket completion still need separate broker
  predicates. Runtimed cleanup insertion wakes its session broker but exit
  discovery still needs exact process-lifetime evidence.
- Netd refund custody and uiserver background completions wake their owners.
  Watchdog heartbeats, compositor pacing, and bounded failure backoffs remain
  time-driven. Annotations for missing producer edges do not count as removals.

Detailed retained waits and producer contracts: [supervisors](../polling-p1.md),
[storage/runtime](../polling-p2.md), and [network/input/UI](../polling-p3.md).
The refreshed timeout inventory has 113 untagged sites (211 after step three).
That count is a source ratchet, not a claim that all remaining sites are polls
or that all unnecessary polling has been eliminated.

## 7. Risks and open decisions

- Phase 2 and the wake primitive change wire formats and a kernel-visible
  contract. They are routine here by AGENTS.md but need all call sites in one
  batch; the compat copies in `kernel/compat` are consumers too.
- A level-triggered wake can still lose a waiter if resnapshot after loss is
  omitted; every watcher needs a resnapshot rule (the audit already requires
  it).
- Lint-style checks can be satisfied by tagging everything `hardware`. Review
  the tag set and keep the allow-list small and reviewed.
- Phase 0 may show that the Chrome failures are not Ring 3 waits, which would
  change phase priority but not the invariants.
- Phase 0 already showed one such case: the 16-vCPU stall was a kernel wake
  protocol defect (Phase K), found by the endpoint wake history, not by any
  timeout. Expect more kernel-side causes; Phase K comes before the Ring 3 moves
  for that reason.
- Unverified assumptions and where each is settled: Chrome failures are Ring 3
  waits (Phase 0); the uiserver `NETD_STREAM_LEASE` exception (Phase 6, read the
  Wayland AF_UNIX path); launch policy in runtimed (Phase 6, the user's call);
  R3 to R6 items that rest on agent reading (re-verify before work).
- The reserve/commit change in Phase K is on the IPC hot path; accept it only
  with `ipcbench` before and after on the same session.
- Decisions that are the user's: whether wire/ABI breaks are acceptable now
  (assumed yes), and whether launch policy lives in runtimed or sessiond
  (recommendation: runtimed, since it already owns the endpoint and catalog).
