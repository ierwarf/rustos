# SMP scheduler and handoff contract

[Contract index](../smp-contract.md).

## 7. Scheduler and task ownership

Each online CPU owns one run queue, one remote-wake mailbox, and at most one
current task. The owner word is the queue/execution authority. The global
`Scheduler` catalog, guard, and consumers are deleted; lifecycle, frame,
funding, and cleanup custody belong to independent owners (see
`ownership/execution.md` in the AI docs). This source boundary does not close
hardware, performance, or full-matrix qualification. Each live task is in
exactly one state:

```text
Running(cpu, generation)
Ready(queue_cpu, queue_generation)
Armed(cpu, arm_epoch)
Blocked(wait_owner, block_epoch)
Migrating(source_cpu, target_cpu, migration_epoch)
Retired(task_generation)
```

The dense runnable mirror is published under its original queue lock.
Dirty-slot scratch is ordinary mutable lock-owned data, while the mirror and
its epoch remain atomic for remote readers. An opening AcqRel epoch increment
makes the sequence odd before payload edits; one closing Release store
publishes the next checked even sequence. No second writer may update the
epoch outside that queue lock, and wrap is a fail-stop invariant rather than
ABA. Queue membership, owner CAS, fair ordering and reader revalidation are
unchanged by this reduction in locked operations.

The transition and its ownership transfer linearize together. A task cannot
be current on two CPUs, appear in two queues, or be both queued and current.
Wake-before-block retains the existing arm/recheck/commit guarantee across
CPUs. Migration uses an exact epoch; a stale dequeue, wake, timer, IPI, or
retirement event cannot revive or duplicate a task.

One acquire snapshot authorizes a local dispatch only when it says
`Local(exact_cpu) && runnable`. `claim_dispatch` applies the same predicate
before touching queue membership or attempting an owner CAS, so a blocked task
that temporarily retains local queue custody cannot consume a dispatch turn.
Pick hints may narrow policy order but cannot create execution authority. A
foreign idle-steal scan uses a distinct source-migration predicate: it requires `Local(source_cpu) && runnable`, no current or
transition execution owner, target task-and-process affinity, handoff
admission, and a valid immutable frame before the existing source-owner CAS
publishes the target mailbox. Applying the local target-dispatch predicate to a
foreign source is forbidden because it would reject every valid steal.
Idle steal and periodic balancing are speculative: while the original physical
frame reader is live with IRQs masked, source admission uses one nonblocking
runqueue acquisition. A busy queue rejects this opportunity before the owner
CAS, without moving membership or publishing a mailbox. Mandatory affinity
changes and committed migration duties do not use that refusal path.

A stable affinity snapshot's pending-migration intent is not an in-progress
mask publication. It forbids retaining `Current` on the old CPU, but must not
veto selecting a fresh continuation on an included destination CPU. Zero-mask
or overlapping snapshots remain unknown and abort selection. Selection neither
clears the intent nor grants execution: the exact mask/UID/owner claim and
captured-version architecture/RSP placement ACK remain mandatory. Otherwise a
queued destination would wait for an ACK that only its own dispatch can produce.
The born-resource native witness covers both destination admission and retained
Current refusal; an actual 1/2/4/8-CPU qualification is separate runtime evidence.
This matches the excluded-running-thread migration requirement in Linux
[`sched_setaffinity(2)`](https://man7.org/linux/man-pages/man2/sched_setaffinity.2.html).

Per-CPU load balancing is introduced conservatively:

- enqueue locally when affinity and capacity allow;
- wake on the last CPU when it is online and permitted;
- otherwise preserve the slot-spread target while it is at most one queued
  continuation above the least-loaded permitted queue, and override it only
  for an actual greater-than-one imbalance;
- rebalance only at bounded points, never by a global scan in every tick;
- preserve existing System/User fairness and donation semantics globally;
- affinity masks are validated against the admitted online set.

Placement obtains its Online bitmap directly from the lifecycle registry's
acquire-loaded state bytes. An unpublished registry yields no Online CPU;
partial startup membership is only a placement observation and is not the
complete-topology `admitted_online_mask` acceptance proof. Task/process masks
and exact owner/placement admission still apply. A reschedule IPI addresses a
directly indexed, generation-checked Online lifecycle descriptor, without
copying or locking the ACPI topology. Repeated reschedule admission reads the
immutable admitted generation before falling back to its first-writer CAS.
Empty deferred-notification drains avoid a global exchange, and nonempty
drains visit only set target bits; request sequences and 0-to-1 notification
custody retain the existing protocol.

During the serialized-dispatch transition, the exact last CPU is already
retained as scheduler policy metadata. Ordinary fair picks may prefer a
same-class candidate local to the invoking CPU only while its virtual runtime
is within one minimum-granularity unit of the class-global minimum. A larger
lag forces the global minimum. Strict ready-age recovery, exact activation and
IPC handoffs, affinity, idle ownership, and foreign-running-owner exclusion
precede this tie-break. Slot retirement clears the history; profiler locality
state is separate and can never become scheduling authority.

The serialized ready scanner excludes a slot owned by `Current(cpu)` or
`Transition(cpu)` on any CPU before reading or restoring its saved frame. A
same-CPU current-slot exception is not sufficient: a foreign CPU owns that
stack and register image just as exclusively. Exec keeps its current target
non-ready until the matching process and scheduler generations are published.

Until the per-CPU run-queue transition is complete, the serialized dispatcher
must still avoid replaying task-specific architecture state on a same-task
turn. A scheduling result carries its exact source and destination slots:
different slots require TSS/syscall-stack/segment/FS/GS restoration, while
equal slots retain the already-active state. A different slot reloads CR3 only
when its address-space root differs from the outgoing root; threads in one
address space retain the already-active translations. SIMD restore remains
mandatory on both paths because compiler-generated ring0 code may use vector
registers after the save boundary. Address-space activation separately skips a
CR3 write when the requested root equals the CPU's published active root. This
does not replace shootdown: every invalidating page-table mutation still
flushes all exact generation targets (additive transactions follow the
separate no-flush contract in section 8), and AP Online admission still performs its mandatory CR3
reload to close the parked translation window.

Architecture installation reuses the CPU index retained by the original
masked return receipt for TSS, syscall stack and GS publication. It does not
repeat CPU discovery or nested interrupt masking for those writes. The GS
pair remains unconditional on a full segment install because `swapgs` changes
its orientation between entries; caching the last written MSR pair is invalid.
The generic GS wrapper captures its CPU index inside its interrupt exclusion,
so migration cannot install another CPU's syscall record. Full SIMD restore
and the original frame/MM/placement checks remain in place.

These 2026-11-27 changes were reviewed statically only. Added and retained test
sources and updated source-conformance anchors are not executed-test or
benchmark evidence for the batch.

Idle balancing uses the single-owner transfer protocol. Only an Idle-class CPU
with no eligible local continuation scans the fixed admitted CPU set; it picks
one affinity-valid foreign continuation, removes it under the source queue
owner, publishes it to the target mailbox, and drains that mailbox locally.
It never holds two runqueue locks and never sends itself an IPI. Ordinary busy
ticks perform no unbounded foreign scan. Once per staggered eight-tick window,
a busy source CPU may move at most one affinity-valid queued continuation when
its published runnable count exceeds a permitted target by more than one. The
same source-owner CAS and target mailbox perform the transfer without dual-rq
locking; a directed IPI is sent only for a newly pending remote mailbox. This
closes the permanently-runnable imbalance that wake placement and idle stealing
cannot repair. Each target mailbox keeps at most one record per slot. It
replaces that record only with a higher owner generation: a duty delayed past
retirement and slot reuse cannot overwrite the live record. Adoption still
requires an exact owner generation. Publishing a record and raising the
pending edge, and draining the last record and clearing that edge, each run
under the same mailbox leaf. Only the producer that raises the edge owes an
IPI, sent after unlocking. Waiting for an IPI while holding either queue or
mailbox lock is forbidden. Internal duplicate ownership, lost generation,
invalid queue order, or dispatch on an unready CPU panics.

An empty periodic edge is not itself dispatch authority. After CPU0 has
serviced the shared deadline registry, every CPU's timer leaf (BSP registry/quantum edges included) retains
the exact current continuation when it is either the sole User task or the
CPU's published Idle task and there is no local queue/mailbox work, foreign
runnable load, deferred reschedule, or user-return request. Each checked source
is independently release/acquire published; a concurrent enqueue still owns a
directed IPI. This keeps quiescent CPUs on their local continuation path without
opening a dispatch turn or polling away a real wake or idle-steal opportunity.

Liveness rule for every skip-the-scheduler check (the periodic continuation
fast return, the syscall tail and the idle task's `hlt`, which never polls):
all per-CPU pending work must be visible to it, because the next periodic tick
is the universal backstop for a coalesced or deferred IPI and for an
`Incomplete` turn. Hence:

- a wake deferred under a raw lock or inside a `DispatchPreemption` scope
  (`deferred_wake`) publishes the CPU's own durable reschedule request after
  its append (one CAS on the CPU's request line, deferral path only; lock- and
  allocation-free, legal in every deferring context). Every claim of that
  request is followed by a `DispatchEntry`, which drains the batch until empty
  (also after `wake_retry::service`), so a claim cannot consume a deferral's
  request without publishing its wake;
- a stashed fast IPC reply (`pending_reply`) defeats the periodic fast return,
  so a replier that returns to compute cannot hold its caller's wake;
- receive the generation-bound remote mailbox before declining an odd class
  epoch. On an incomplete priority decision or failed physical claim, retry
  with a fresh epoch while retaining the original turn and accounting the
  outgoing interval only once. At most four attempts are made, and a stable
  empty choice or absence of local work does not retry. The timer remains the
  backstop if all attempts fail;
- a dispatch turn makes progress whenever some candidate is resolvable: the
  first-turn FIFO consumes records for tasks not queued here (7.3), and the
  fair and overdue scans omit, on their final observation only, a candidate
  that stayed unresolved through every earlier observation of the turn
  (`local_dispatch::UnresolvedCandidates`; epoch tears stay strict). Omission
  is reported by the `scheduler-candidate-unresolved` milestone
  (arg0 turns, arg1 `cpu<<32 | reason<<16 | slot`);
- a budgeted task's affinity stays inside its scheduling context's
  `cpu_mask`: `sched_setaffinity` and Windows process/thread affinity refuse a
  mask outside it (funding on any other CPU is refused, so such a task would
  sit runnable on a CPU that never runs it).

The custody conservation scan (`runqueue::conservation::scan`) runs from the
timer/RTC scheduler entry, outside every leaf, reusing that entry's tick
sample; ticks that keep their continuation do not scan.

### 7.1 Dispatch, raw-guard, and CPU-affinity linearization

The executable refinement is
`formal/scheduler-cpu-ownership/SchedulerCpuOwnership.tla`. It is below
scheduling policy: fairness or priority cannot authorize a handoff that
violates execution ownership.

- A raw acquisition first reserves an exact per-CPU pending preemption unit.
  Successful acquisition converts that unit to a held raw class; failed
  acquisition cancels it. Both conversions are local-IRQ atomic, and at every
  stable point `preemption_depth == pending_depth + held_depth`.
- A published raw guard captures the dense `logical_index`, architectural APIC
  identity, and nonzero per-CPU preemption depth before protected state is
  exposed.
- The task that acquires a raw guard remains the exact current task on that
  CPU until the final nested guard is released. It cannot block, yield,
  migrate, retire, or be replaced by an IRQ dispatch.
- Timer and reschedule IRQs arriving at nonzero preemption depth may publish
  and acknowledge durable work, but cannot enter the scheduler or consume the
  request. The first same-CPU safe point after depth returns to zero consumes
  it.
- Scheduler selection rejects any non-current task that still has a current
  or stack-transition owner on any CPU. It then reserves the incoming task and
  publishes it as the current slot while retaining the outgoing task stack in
  a CPU-local transition slot. The interrupt stub changes `rsp` to the
  validated incoming frame before its lock-free commit callback releases that
  outgoing owner. The original return now seals its CPU, incoming UID/generation,
  saved frame and both stack ranges while the same physical/MM/UID owners are
  retained. The callback reads actual machine RSP and checks incoming inclusion,
  outgoing exclusion and both original bank roles BEFORE clearing Transition or
  ACKing either bank. Arrival uses only scalar comparisons and atomic bank reads;
  no lock, allocation, output, frame dereference or reconstructed grant is allowed.
  Failed arrival quarantines rather than reopening the turn. Native born-resource
  tests explicitly model RSP, reject old/foreign inputs and retain both banks;
  their fixture-only retry preserves the same parked owners and is not production
  recovery. These tests do not establish that hardware installed RSP.
- Every admitted task must occupy exactly one execution-authority class:
  current, stack-transition, or ready. Ready removal and stack-switch commit
  are therefore authority transfers, not independent bookkeeping updates; a
  lost-ready mutation must violate the model even when no duplicate owner is
  present. A CPU with a published scheduler guard cannot simultaneously expose
  a stack-transition owner.
- `scheduler-transition-publication` binds outgoing-slot, active-phase,
  incoming-current, and assembly-commit publication to a Loom interleaving
  kernel, Shuttle PCT schedules, and an x86_64 herd7 baseline/mutant pair. An
  observer that sees either incoming current or the active pre-commit phase
  must see the exact outgoing stack slot; the active bit may normally be clear
  after commit. The evidence covers only this registered two-owner protocol;
  target assembly and runtime handoff remain required gates.
  This two-phase edge prevents another CPU from restoring a frame whose stack
  the first CPU is still using. Scheduler-backed task decoration and snapshots
  are unavailable during that short transition rather than fabricating the
  incoming task as fully installed. The global scheduler scratch field is
  never remote ownership evidence.
- Wake distinguishes `Current(cpu)` from `Transition(cpu)`. A current task has
  consumed its frame, so wake only revokes arm/block and leaves it non-ready
  until its trap publishes a new frame. A transition owner has already
  published that frame, so wake must set it ready while dispatch continues to
  reject the slot until assembly release-clears transition ownership. Treating
  both phases as merely "running" is a lost-wake invariant violation.
- Guard release validates the acquisition CPU, APIC identity, exact acquired
  nesting depth, and pending/held accounting before unlocking protected
  state. Unlock, held-class removal, and preemption-unit release form one
  local-IRQ atomic transition. Cross-CPU release, accounting disagreement,
  underflow, overlapping/premature stack transition, or dispatch with a live
  guard is an immediate invariant panic.
- Logging, panic decoration, and observational probes never acquire the
  scheduler merely to obtain task identity while a raw guard is live. Missing
  decoration is permitted; fabricated or blocking identity is forbidden.
- Retired task metadata is detached one slot per bounded scheduler turn.
  Timer cancellation, IPC endpoint/call revocation, descriptor destruction,
  process-table reclamation, address-space destruction, stack deallocation,
  synchronous logging, and every other allocator or cross-subsystem teardown
  run only from fixed cleanup tokens after the global scheduler raw owner and
  local IRQ exclusion have been released. A slot remains quarantined until
  its kernel side-effect token and userspace retirement acknowledgement are
  both consumed. A scheduler turn may publish a fixed lock-free diagnostic
  record, but cannot make remote CPUs spin behind reclamation or output.
- Only `smp-qualification-ready`, `smp-qualification-start`,
  `smp-qualification-finish`, and `smp-qualification-complete` are
  QualificationCritical and use the fixed bounded retry on the nonblocking
  debug output lock. Scheduler measurements make one attempt; ordinary logs
  remain lossy. This prevents simultaneous CPUs from turning a completed
  lifecycle edge into false negative KVM evidence without permitting an
  unbounded IRQ or raw-lock wait.

This follows the Linux raw-spin owner/preemption rule: spinning locks have
strict owner semantics, disable preemption in the non-RT model, and pin a task
against migration. QNX likewise permits scheduling decisions at kernel/IRQ
entry only within its serialized kernel execution contract. RustOS uses
fine-grained tracked raw locks, but preserves the same non-migration and exact
owner-release safety properties.

### 7.2 Boot dependency barrier

SMP must reduce independent initialization latency without weakening service
authority. The startup registry is a dependency graph, not merely a preferred
list:

- initd may activate `netd`, `devmgrd`, and `inputd` consecutively so their
  initialization overlaps with later loader work;
- activation owns only an exact rootd child lease and is not dependency
  readiness;
- spawned-but-unadmitted packages are excluded from dependency satisfaction;
- before `runtimed` or `storaged` starts, initd must observe each exact
  `(service_id, pid)` endpoint and recheck the live endpoint publication;
- a foreign PID, stale lease, child exit, timeout, or partial barrier fails
  closed and cannot be converted into consumer authority.

This follows the seL4 Microkit separation between unsynchronised protection
domain initialization and capability/channel authority: independent
components may initialize concurrently, while a consumer still requires its
declared communication authority. RustOS retains dynamic restart and exact PID
leases, so its executable refinement is
`formal/post-init-bootstrap-barrier/PostInitBootstrapBarrier.tla`.

### 7.3 Supervisor-committed first-turn handoff

Activation is a scheduler transaction, not a replaceable optimization hint:

- every exact supervisor-committed child activation appends one task slot to
  an allocation-free (boot-provisioned) FIFO bounded by the boot slot count (`slot_table::capacity()`);
- the scheduler-slot bound proves capacity for one deduplicated pending
  handoff per live task; reaching the bound with another distinct live task is
  an internal accounting contradiction and panics;
- later child activations, loader replies, and ordinary IPC donation cannot
  overwrite an older activation;
- retirement removes only the exact stale slot and preserves survivor order;
- a due User reservation runs before the 2 ms overdue-System gate and ordinary
  activation FIFO; atomic activation and the separately bounded synchronous
  FIFO retain their custody priority. A backlog of old System work cannot
  repeatedly bypass the two-System/one-User rule;
- the strict-System 2 ms ready-age gate may run before the ordinary activation
  FIFO when no User reservation selects work; it does not consume that FIFO;
- absent a selected User reservation or overdue System continuation, the oldest live activation receives
  its first turn before unrelated latency or IPC hints. User progress remains
  a bounded-burst plus charged-vruntime property, not an unadmitted deadline;
- a first-turn record is ordering metadata, never dispatch custody. Activation
  appends one only to the CPU its own wake `Published` into (none for an
  `AlreadyOwned` wake), and `ordering_publication::spawn` only for a task that
  is `Local` on that CPU. The record is still published after the wake, so it
  can name a task that has since run, blocked or been pulled to another CPU.
  The consumer therefore drops every record whose owner is not runnable
  custody of this CPU (`Local`, `RemoteQueued` or `Migrating` here). A stale
  record that stayed at the FIFO front as `Incomplete` sent the CPU to idle on
  every turn and starved everything queued there (the 2026-11-09 "new task
  never runs" boot family; witness
  `activation::tests::a_first_turn_record_for_a_task_no_longer_queued_here_never_idles_the_cpu`).

This uses the same explicit queue ownership found in the seL4 scheduler
(runnable peers are FIFO within priority) and Linux dispatch queues (a task is
inserted into a concrete FIFO or priority queue, rather than hidden in a
replaceable side hint). The executable refinement is
`formal/bootstrap-activation-handoff/BootstrapActivationHandoff.tla`.

### 7.4 Terminal reply before scheduling-authority release

A boot-critical server may surrender its base System class only after it has
completed the exact terminal reply for the work that justified that class:

- request handling may record a one-shot demotion intent, but must not perform
  the demotion while the reply capability is live;
- loaderd demotes only after the terminal uiserver spawn reply succeeds;
- vfsd demotes only after the handle-bearing uiserver snapshot reply succeeds;
- a failed, cancelled, or rejected reply retains the server's base class so
  recovery and diagnostics cannot be stranded behind ordinary User work;
- successful self-demotion also caps clone-inherited permanent fair weight at
  the nominal user share without raising a lower weight; temporary synchronous
  service urgency remains reply-scoped rather than becoming a base-weight
  privilege;
- the scheduler's reply-scoped donation remains independent and is still
  revoked by the exact reply/cancellation lifecycle.

This matches the send-receive-reply custody made explicit by QNX: the client
remains reply-blocked until `MsgReply`, and priority inheritance exists to keep
the server executing on behalf of that blocked client. seL4 MCS similarly uses
the reply object to track scheduling-context donation and return it on reply.
The executable refinement is
`formal/scheduler-thread-demotion/SchedulerThreadDemotion.tla`.

### 7.5 Synchronous call/reply handoff custody

Every live synchronous IPC transaction creates scheduler-owned execution
custody for the exact peer needed to advance it:

- call enqueue publishes the exact waiting receiver, or the least-vruntime
  runnable worker of a process-owned endpoint, after reply-capability and
  priority-donation authority exist;
- when that exact receiver is blocked and every affinity, scheduling-context,
  domain-budget, idle-owner, lifecycle, and execution-owner constraint admits
  the caller's CPU, the call transfers receiver custody to that CPU. The caller
  blocks in the same transaction, so this preserves runnable capacity and makes
  the reply eligible for the reverse local handoff without two directed
  reschedule IPIs. Any failed admission retains the receiver's prior CPU and
  the existing exact remote-wake path;
- normal and handle-bearing reply completion releases its reply-scoped
  donation, wakes the exact caller, and captures one opaque `{slot, task ID,
  run-owner generation, target CPU}` token under the same Scheduler
  transaction, only after successful reply-capability consumption;
- after that Scheduler transaction drops, the token may enter only its captured
  CPU's FIFO and only while the exact task ID, owner generation, target CPU,
  runnable flag, and `Local`/`RemoteQueued` owner state still match; a stale,
  migrated, retired, or withdrawn token loses urgency without a catalog/global
  hint fallback or second publication;
- selection repeats the exact reply-record custody predicate. A newer reply
  generation for the same task refreshes one stale FIFO position in place;
  an older reply generation or a generic hint cannot weaken that record, and a
  migration away and back cannot revive the prior generation;
- all call and reply publications share one allocation-free FIFO bounded by
  the boot slot count, so concurrent CPUs cannot overwrite an older transaction;
- duplicate publication consumes no capacity, retirement removes only the
  exact stale slot, and overflow is an accounting contradiction that panics;
- the FIFO head runs before unrelated overdue work because the peer is already
  required by a committed synchronous transaction;
- when an unrelated fair competitor is runnable, a synchronous handoff chain
  may consume at most eight scheduler-clock quanta; repeated handoffs within
  one quantum charge once, and after the elapsed-time budget one ordinary
  fairness turn is mandatory without consuming or reordering the FIFO;
- speculative endpoint wake hints without a live reply capability remain
  replaceable and below the User reservation and overdue-System gates;
- a same-CPU call or reply may skip the FIFO record. `publish_switching`
  keeps the receiver's pinned frame reader from publication, commits the
  `DirectHandoff` owner and hands that reader to `dispatcher::fast_switch` as a
  `DirectSwitch`, which runs the same prologue, original claim and completion
  as FIFO selection. It is taken only when selection would take this handoff
  first: no older record is queued on the CPU, no activation prefix is pending,
  and an exhausted chain (`sync_handoff::chain::chain_exhausted`) is not owed to
  a ready fair competitor. A reply additionally requires a caller that blocked
  on this CPU within the last millisecond; a longer sleeper takes the ordinary
  wake, which lifts its virtual-time floor. Nothing fails after the owner CAS:
  an unadoptable loan publishes the ordinary FIFO record, and an unused
  `DirectSwitch` materializes the receiver back into fair custody on drop.

This follows QNX synchronous message passing, where execution transfers
directly through send/receive/reply and the reply makes the client ready, and
seL4 MCS reply objects, which explicitly track and return the caller's donated
scheduling context. The executable refinement is
`formal/synchronous-ipc-handoff/SynchronousIpcHandoff.tla`.

### 7.6 Fused reply-receive phase and scheduler custody

A byte-only single-endpoint service may use one kernel entry to finish its
current call and wait for the next one, matching the `ReplyRecv` shape exposed
by seL4 while preserving RustOS sender identity and deadline semantics:

- wire version, reserved fields, endpoint process ownership, response bytes,
  next-request capacity, and all copyout ranges are checked while the current
  reply capability remains live;
- reply completion is the commit point: only a successful one-shot consume may
  release donation, wake the exact caller, and publish its synchronous FIFO
  handoff. Queued and rendezvous byte replies carry the same exact completion
  custody into deferred settlement at the receive block; immediate receive/error
  settles it without blocking, and a raced block retry cannot consume it twice.
  If the exact completion wake is transiently refused while the caller's reply
  wait remains published, the common reply producer records an epoch-bound retry
  observation before the server sleeps. Retry-pending state defeats periodic
  continuation retention until the queue resolves or expires, including repeated
  refusals on an otherwise idle CPU. A later IRQ reacquires actual typed wake
  custody and compares the observed serial under the same epoch leaf that
  establishes the pending phase; a changed epoch or recycled task invalidates it.
  Dissolving a paired task back to `Blocked` preserves the serial when the wait
  kind and object are unchanged, so a wake refused during `Breaking` can still
  retry. A refused arm or untyped wake also keeps the live serial; it has not
  created or completed a wait. A genuinely different restored wait invalidates
  the old epoch. See the dual-backend `paired-wait-*` source witnesses.
  Refusal diagnostics inside a live dispatch scope only log/expedite: they must
  not acquire a nested dispatch owner to record an already-retained retry.
  A refusal is classified by that record: `Deferred` (retry recorded; the
  caller's armed deadline is expedited as a backstop) or `NotWaiting` (no wait
  instance names the reply: the completion raced ahead of a slow caller's
  post-enqueue arm, or the wait already finished). `NotWaiting` is a legitimate
  outcome, counted (`ipc-terminal-wake-not-waiting`) and never expedites, since
  the task's armed deadline then belongs to an unrelated wait. The same rule
  covers the IPC lane: a committed lane whose claim lost falls back to the
  ordinary wake, and a refusal of that wake records the exact retry too
  (`ipc_lane::{call,reply}_fallback`). A queued call returning from a committed
  handoff still consumes its response through the ordinary bounded wait: expiry
  wins before or during the take, and a handle-capacity rejection retires the
  reply instead of leaving its transfer custody behind;
- the sender-stamped receive half arms the scheduler first, then under one
  endpoint slot guard consumes the exact fast frame or priority-queue head, or
  publishes a bounded receiver waiter. Every non-waiting result cancels the
  arm before user copy; `Waiting` still requires scheduler commit, so a racing
  wake withdraws the arm rather than being lost. No user copy or scheduler
  entry occurs under the endpoint guard;
- an expired receive still tries queued delivery but publishes no new waiter.
  Expiry after waiter publication uses the existing timer arm and exact-endpoint
  withdrawal. A committed block performs the handoff immediately; a message
  already queued requests one syscall-tail handoff without another ring3 trap;
- normal errno means pre-commit and a disjoint native error tag means the reply
  committed before receive failed. Ring3 may make one standalone recovery
  attempt only for the proven pre-commit live cap; it never retries a tagged
  completed cap. Reserved or out-of-range result values are fatal ABI
  violations rather than guessed retry states;
- handle transfer is not implicit. A service requiring attached handles stays
  on the separate handle-aware reply and receive operations;
- a dequeued malformed request is still a live caller obligation and must get a
  terminal error reply rather than being abandoned until timeout.
- a service may fuse the next receive only when the completed reply has no
  immediate cleanup or authority transition behind it. Loaderd therefore
  keeps spawn cleanup and bootstrap demotion on the split path, but fuses its
  byte-only no-post-action requests; zero-byte calls are malformed obligations.

The executable phase refinement is
`formal/ipc-reply-recv-transaction/IpcReplyRecvTransaction.tla`.

### 7.7 Kernel-derived endpoint priority ordering

Synchronous service endpoints deliver calls in two FIFO lanes so a live
System dependency cannot remain behind an unrelated ordinary backlog:

- the compat boundary samples the caller's effective scheduler class before
  taking any IPC object lock; request bytes and ring3 protocol fields can
  never select the lane;
- the endpoint owns separate preallocated System and ordinary FIFO lanes, but
  their combined occupancy is still bounded by
  `MAX_ENDPOINT_PENDING_MESSAGES`;
- FIFO is strict within each lane; a queued System call is selected before an
  ordinary call until two consecutive System deliveries have occurred;
- if both lanes remain nonempty after that two-call burst, exactly one
  ordinary call is selected and resets the burst. A System-only queue may
  continue without inventing an idle turn;
- receive capacity failure does not pop a lane or advance the burst, and
  cancellation removes the exact message from either lane before consuming
  its reply authority;
- queue selection, message validation, and committed pop occur under the same
  endpoint slot guard. A selected head mismatch is an internal ownership
  contradiction and panics rather than silently reordering calls.

This follows the priority-ordered IPC used by seL4 MCS and QNX message
channels, while RustOS adds the bounded ordinary reservation that matches its
two-System/one-User scheduler contract. The executable refinement is
`formal/ipc-priority-queue/IpcPriorityQueue.tla`; its semantic mutant removes
the System-first guard and must be rejected by TLC.

### 7.8 Atomic startup-cohort activation

Post-init boot must not serialize independent suspended siblings by handing
the CPU to the first child before the rest are runnable. Initd owns cohort
selection from the signed dependency graph; loaderd binds the request to the
kernel-stamped sender; ring0 owns only the bounded atomic publication:

- a cohort contains 1..=8 unique nonzero PIDs and has a zeroed unused tail;
- every target must carry the exact requester's unconsumed deferred-start
  capability and a valid suspended scheduler context;
- the caller retains ProcBrokerRegistry policy custody, while kernel activation
  captures exact binding Cohort before a qualified facade; it never acquires
  the Scheduler directory or holds Identity51/Resources53/Policy42 across the
  bounded authority callback;
- all capability and scheduler preflight completes before any runnable bit,
  spawn FIFO entry, or capability consumption changes;
- after both preflights, exact one-shot capability consumption precedes task
  effects and the group's one admission Release; callback failure leaves targets
  suspended and panics fail-closed. A concurrent terminal stop may hide identity
  metadata, but cannot erase the captured binding or be reawakened;
- the capability-registry guard is released before milestone or diagnostic
  output, so newly runnable siblings cannot contend on a preempted logging
  owner;
- remote reschedule requests are published only after cohort admission,
  frame readers, execution pins and external authority are released. A target
  can consume a request independently of the producer's deferred IPI flush;
  deferring the physical IPI alone is not a release barrier. Every accepted
  remote target is notified once per CPU, including an already-owned/nonempty
  mailbox whose edge notification was coalesced;
- successful publication completes every surviving member before loader reply;
  where latency priority is admitted, the bounded exact cohort FIFO gives its
  first-turn prefix before the synchronous loader reply chain;
- atomic-cohort custody is a dedicated bounded FIFO and must never alias the
  ordinary single-spawn FIFO: pre-existing or later thread-spawn handoffs
  neither disable nor extend the committed cohort prefix;
- empty-queue polling is only a priority hint. Competing disjoint activations
  arbitrate insertion/count under each Policy42 leaf; saturation/duplicate or
  exhausted priority count degrades to ordinary spawn custody, never ring0 panic
  or execution permission. Per-slot suspension/affinity seal publication shares
  Identity51: a conflicting unowned mask replacement refuses before epoch/masks;
  the syscall returns existing MissingTask rather than racing a cold-owner assert;
- impossible failure after preflight is a kernel invariant violation and
  panics, because partial startup publication has no safe userspace repair.

This closes a 1-vCPU boot amplification in which runtimed could consume a full
fairness window and launch uiserver before storaged received its first turn.
The executable refinement is
`formal/atomic-process-activation-batch/AtomicProcessActivationBatch.tla`,
including the rule that the loader reply cannot resume until the committed
cohort FIFO is drained and that unrelated ordinary spawn backlog cannot consume
or suppress it. Its `AuthorityConsumed` state is a verification-only view of
the lock-held interior: it proves that every one-shot capability is consumed
before runnable publication while forbidding requester exit, dispatch, or reply
between those steps. The existing `bootstrap-activation-handoff` model
continues to prove general FIFO first-turn custody after publication.

### 7.9 Owner-word writers and the resident IPC cell

`OWNER_WORDS` is private to `scheduler/runqueue/ownership.rs`. Every write to a
task's owner word is one of three kinds, and each kind has one code path there:

- **Custody transition** (`ownership::transition(slot, expected, OwnerEvent,
  cpu)`): accepted only as a row of the const table `TRANSITIONS` (section
  7.10); the new word has exactly the next generation. After the exact-value CAS
  it revokes the resident cell parked for the generation it leaves
  (`resident::on_owner_transition`), except for the lane's `LaneClaim` row,
  whose `ResidentTake` duty makes the lane take that cell itself
  (`runqueue::lane_claim` -> `LaneClaim::take_resident`).
- **In-place metadata edit** (`RunOwnerWord::edit_in_place`): run intent and
  wait-arm bits only. It keeps state, CPU and generation, and it never writes a
  `Dormant`, `Retiring` or `Retired` word. Retire completion and slot release are
  exact-value CASes; a late `publish_frame` run-intent write or wait write into
  a terminal word made them lose and panic. Run intent may be raised only in a
  state whose custody record a dispatcher can find (`Running`, `Local`,
  `RemoteQueued`, `Migrating`, `DirectHandoff`) and lowered only in `Running`
  and `Local`; `set_runnable` panics on any other request instead of silently
  ignoring it. `set_runnable`, the wait-arm writers, `commit_wait` and
  `wake_wait_locked` are the only callers.
- **Boot reset** (`reset_before_publication`), before any publication.

Mailbox adoption (`drain_remote_wakes`) can lose its CAS to a remote terminal
withdrawal as well as to a metadata edit; it rolls the queue insertion back on a
terminal winner and panics only on a custody change that is not terminal.

The resident cell (`scheduler/resident.rs`) is the loans a Blocked IPC task keeps
at its RSP ACK. Its single word is `0` (empty), a generation (published for that
owner generation) or `BUSY` (one CPU is filling or draining the payload). Rules:

- Payload is touched only after winning the word by CAS: a parker claims
  `0 -> BUSY` (or retires a published older generation by the same CAS), a taker
  or evictor claims `generation -> BUSY` and stores `0` after reading. No two CPUs
  access one payload and no loan is dropped twice.
- Nobody waits for `BUSY`. A park that finds the cell busy, or holding a newer
  generation, releases its own loans and the task stays non-resident. This
  matters because the overlap is real: a park can be delayed between its RSP ACK
  and its publication (a descheduled vCPU) while the task is woken, runs on
  another CPU and parks again, and a revoking hook runs after the CAS it revokes
  for, so it can arrive after the task's next park. The ACK callback runs with
  IRQs masked, so a wait there could only be a lock-order or liveness hazard.
- The parker publishes with a SeqCst swap and re-reads the owner word SeqCst; the
  owner CAS is SeqCst and the hook's cell load is SeqCst. Either the hook sees the
  published generation or the parker sees the new owner word.
- `BUSY` counts no parked permit unit (`permit_units`): quiescence observers
  count an in-flight unit as live, and `exec` re-evicts until the cell is empty.
- The lane's `take_resident` after winning `lane_claim` never loses the cell: the lane runs
  only for a cell parked on its own CPU (`parked_cpu == Some(cpu)`), and that
  CPU's `park` call (including its owner re-read and self-take) has returned by
  then because both run with IRQs masked on one CPU; `exec` excludes the lane's
  CAS with its intent before evicting. TLA+ found the violation when this
  serialization was dropped, so it is part of the model, not an accident.
- Formal evidence: `formal/scheduler-owner-word/SchedulerOwnerWord.tla`,
  `formal/scheduler-resident-cell/SchedulerResidentCell.tla` (both checked by
  `run-tlc.sh`; spec mutants in `spec-mutations.toml`), the Loom/Shuttle kernels
  `owner_word_terminal_beats_late_metadata_writers` and
  `resident_cell_delayed_hook_reparks_without_overwrite_or_double_drop`, and the
  herd7 litmus `scheduler_resident_cell_publication`.



### 7.10 Owner transition table, enqueue duties and custody conservation

The single definition of task custody is `ownership::TRANSITIONS`:

| from | event | to | wait | cpu | duty |
| --- | --- | --- | --- | --- | --- |
| Dormant | Admit | Blocked | clear | none | - |
| Dormant | AdmitRunning (fixture) | Running | clear | target | - |
| Blocked | AdmitInitial | Running | clear | target | - |
| Blocked | WakeLocal | Local | clear | target | RunQueue |
| Blocked | WakeRemote | RemoteQueued | keep | target | Mailbox |
| Blocked | HandoffDirect | DirectHandoff | keep | target | HandoffFifo |
| Blocked | HandoffRemote | RemoteQueued | keep | target | Mailbox |
| Blocked | LaneClaim | Running | clear | target | ResidentTake |
| Local, DirectHandoff | Claim | Running | clear | target | - |
| Running | ReturnLocal | Local | clear | target | RunQueue |
| Running | ReturnBlocked | Blocked | keep | none | - |
| RemoteQueued | Adopt | Local | clear | target | RunQueue |
| DirectHandoff | Materialize | Local | clear | target | RunQueue |
| DirectHandoff | RollbackHandoff (fixture) | Blocked | keep | none | - |
| Local, RemoteQueued, DirectHandoff | Rehome | Migrating | clear | target | Migration |
| Migrating | PublishMigration | RemoteQueued | clear | target | Mailbox |
| every live state | Withdraw | Retiring | clear | keep | - |
| Retiring | CompleteRetire | Retired | clear | none | - |
| Retired | Release | Dormant | clear | none | - |

Invariants:

- **I1 (enqueue duty).** A transition into runnable custody other than CPU
  execution returns exactly one `EnqueueDuty` (`#[must_use]`, not `Clone`). It
  is consumed only by the path that performs that enqueue: `RunQueue` by the rq
  insertion made under the held rq lock before the CAS (checked against the
  locked queue), `Mailbox` by `EnqueueDuty::publish_mailbox` (record, then the
  0-to-1 pending edge; the winner owes the IPI), `HandoffFifo` by
  `sync_handoff::publish_original` after the FIFO insert or by a `DirectSwitch`
  (`handoff_recorded`), `Migration` by the `PublishMigration` row (or voided by a
  terminal winner). Dropping a duty panics with slot, generation and kind.
- **I2.** `Dormant`, `Retiring` and `Retired` change only through their table
  rows by exact-value CAS. A second withdrawal that observes `Retiring` waits
  for the first one's exact completion instead of re-withdrawing the word.
- **I3.** Every row advances the generation by exactly one; nothing else changes
  it.
- **Run intent across migration.** `Rehome`, `PublishMigration` and `Adopt`
  move a pre-existing execution/queue claim; they do not mint a wake. Preserve
  the *current* owner word's runnable bit across each row, including a
  non-runnable `Local` member awaiting a real wake. CAS retries use the
  winner's word rather than an earlier migration snapshot. Resetting runnable
  to the destination state's default silently runs a continuation whose
  previous owner had already withdrawn its intent.

Effects run in a fixed order after the CAS: resident-cell settle, flight-recorder
store, the duty, the caller's frame-generation bind and published-load update
under the rq lock, and the IPI outside every leaf.

**Flight recorder.** The owner word's own 64-byte line carries a 7-entry ring
indexed by `generation % 7`; the CAS winner of a generation is that entry's only
writer, so a transition costs one relaxed store into a line it already owns (no
RMW, no lock, no extra cache line, no clock read). An entry packs the new word's
low 17 bits, the event, the actor CPU (or "the new word's CPU"), the generation's
low 16 bits and the old state/CPU/run intent. In-place edits are not recorded.

**Custody conservation** (`runqueue/conservation.rs`). `scan(now_ticks)` runs
from the timer and RTC interrupt dispatch (`irq.rs`, after the runtime-profile
publication, outside every scheduler leaf, via
`runqueue_policy::custody_conservation_scan`), one CPU at a time, at most every
256 ticks. A word naming run custody without its record (Local without published
rq membership, RemoteQueued missing its **exact slot and generation** from the
target mailbox, DirectHandoff with no FIFO record of its generation, Migrating,
Blocked with run intent, Running with
no executing CPU) whose exact value stays unchanged for 2048 ticks is reported
once as milestone `scheduler-custody-lost` (arg0 = slot | gap << 8 | age << 16,
arg1 = word) plus up to 7 `scheduler-custody-ring` entries; at most 4 per scan
and 32 per boot. It never panics and never repairs. Ticks that keep their
continuation do not scan, so a CPU that never enters the scheduler never scans.
xtask classifies the milestone as the failure kind "scheduler custody lost".
