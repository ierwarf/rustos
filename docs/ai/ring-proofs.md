# Ring 3 / Ring 0 proof lane (Kani, loom, shuttle)

- **Owner:** `formal/ring-proofs.tsv` (registry), `formal/ring-proof-kernel/`
  (the proof crate), `formal/check-ring-proofs.py` (closure check) and
  `formal/run-ring-proofs.sh` (lane, wired into `formal/verify-all.sh` as
  `ring-proofs`). No production crate depends on any of it.
- **What it is for:** cheap, local evidence for lock-free and sequential state
  machines that have no TLA+ model and should not need one (no
  `models.tsv`/`validators.tsv`/triangle row). It does not replace the
  concurrency triangle for flows that already have one.
- **Real source, not a mirror:** `build.rs` copies each `source` row's file,
  cuts its trailing `#[cfg(test)]`/`#[cfg(kani)]` modules, applies the
  registered `rule` rows (exact text, build fails when it stops matching) and,
  for loom/shuttle, swaps `core::sync::atomic`/`core::hint` for the tool's and
  drops `const` from `fn`. Hand-copied items (`ipc` constants, `EndpointOwner`)
  are guarded by `mirror` rows. Kani builds the file verbatim.
- **When to add one.** A new or changed file that publishes state through
  atomics (CAS state words, lock-free lists or tables, a wait/wake or
  arm/recheck pair, a seqlock) should normally get a loom and/or shuttle proof in
  the same change, taking the nearest `lf.tsv` rows as the template. Plain
  counters, diagnostics and state serialized by one lock do not need one. This
  is guidance, not a gate: nothing fails when a file has no row.
- **Adding a proof:** make the state machine a small file that depends only on
  `core`/`alloc` (extract it, as `slot_pool.rs`, `class_limit.rs`,
  `snapshot_signal.rs` were extracted), add a `source` row, write the harness in
  `src/kani_proofs.rs` (needs `kani::cover!`) or in the lane's concurrency or
  exhaustive modules, then add one `proof` row for the harness. Use `loom` or
  `shuttle` for a backend-specific test and `loom+shuttle` only for both.
  `python3 formal/check-ring-proofs.py` is part of formal preflight. The runner
  also requires each Kani log to report success and at least one reached cover.
- **Kani 0.67.0 limits that shape the harnesses:**
  - `compare_exchange` reports `Ok` although the word differs
    (`libs/rustos-kani-stubs`); harnesses stub it with
    `#[kani::stub(AtomicU32::compare_exchange, ...)]`. `fetch_update` and
    `core::hint::spin_loop` are stubbed the same way.
  - Kani models atomics sequentially, so Kani covers every single-threaded
    interleaving of the steps; real interleavings and memory ordering are the
    loom (weak memory, exhaustive) and shuttle (randomized, deep) tests.
  - `assert_eq!` on non-primitive values and array `==` pull in formatting and
    `memcmp` unwinding; harnesses use `assert!` and element compares.
  - `VecDeque` is not tractable: a 4-step harness over the real endpoint object
    exceeded 9 GB in CBMC and was killed, so the endpoint queue and claim
    protocol use `exhaustive` tests instead (every operation sequence up to a
    fixed length, run on the real object, plus the loom/shuttle claim races).
- **Bounds that differ from production** (stated, not hidden): `Gate`'s spin
  budget is 2 instead of 4096 (rule row); `kmem_charge` uses 4 groups instead
  of 64; loom runs with `preemption_bound = 3`; shuttle runs 3000 random
  schedules.
- **Mutation evidence:** the endpoint burst bound `2` -> `3` and dropping the
  `reservation == 0` filter both fail the exhaustive tests.
- **Gate mutations:** removing the gate's wake (`== HELD_CONTENDED` ->
  `== 99`) deadlocks both loom and shuttle; `>=` -> `>` in `ClassLimit` fails
  both. Re-run such a rule row locally when changing a harness.
- **Not covered:** the kernel crates are not built by `cargo kani` (the
  `x86_64`/`kernel-hal` dependencies do not compile on Kani's toolchain), so
  Ring 0 proofs target self-contained files; locking around the endpoint object
  is modelled as one Mutex, not proved. The frame-descriptor ledger uses the
  host behavior of `phys::irq_safe` (run the closure directly): its Loom runs
  exercise the ledger's cross-thread synchronization, not same-CPU IRQ
  exclusion.

## Concurrency audit against `b5cfb041`

The first audit batch added 21 dual-backend witnesses and one Loom-only
witness. See `formal/ring-proof-kernel/*_evidence.md` for each lane's checked
invariants and open paths. Production transitions with modeled payload or
wake delivery do not certify their production callers or hardware plumbing.
The runner keeps loom/shuttle serial (`--test-threads=1`): parallel focused
runs reported Shuttle execution-state diagnostics despite returning success.
Speed comes from running that serial suite in the background beside Kani, and
from verifying every registered Kani harness in one `cargo kani -j` call
(`RING_PROOFS_KANI_JOBS`, default capped at 12). `formal/check-kani-output.py`
attributes each result block to the harness its thread started and requires
`VERIFICATION:- SUCCESSFUL` plus a satisfied cover; harnesses it cannot prove
are re-run alone, so a CBMC timeout under load still gets an attributable
verdict. In `verify-all.sh` the lane is wrapped by `formal/lane-cache.py`
(`[lane.ring-proofs]` in `formal/lane-scopes.toml`): an unchanged scope is
reused, a changed registered source or registry reruns it. Measured once on
this host: cold run 3 min 10 s, unchanged rerun 0.6 s.
The win32 stop protocol has a separate saturation harness
(`suspend_count_saturates_at_the_maximum`, `win32-stop-count-saturates`),
split out so the phase-invariant harness keeps its small unwind bound.

- **Pager policy:** observing a field from a new publication must invalidate
  the old snapshot sequence. Each policy field now publishes with Release and
  is read with Acquire. Loom caught a mixed two-field anonymous-fault policy;
  the witness is not an end-to-end pager fault or revoke test.
- **DVM block:** registration and the wake sweep use paired SeqCst fences
  between publication and recheck so an IRQ readiness hint and its waiter
  cannot both go unobserved. The source witness models the readiness bit and
  wake callback; it does not run the Linux relay, scheduler or real IRQ/DMA.
- **VFS snapshots:** a consumer may return a ring slot only after acquiring the
  corresponding window. The witness exercises the production slot transitions
  with tracked Loom access, not the futex/IPC worker plumbing.
- **Wayland snapshots:** abandoning or expiring a snapshot must not send
  `wl_buffer.release` while a worker's read remains active. The queue and
  deferred-release tracker have bounded custody witnesses; the compositor's
  actual `pread`, client disconnect and DMA-BUF revocation remain runtime
  boundaries.

Second-wave boundaries:

| Witness | Runs real source for | Not established |
| --- | --- | --- |
| `pair-image-break-publication` | Pair image install, switch and dissolution against remote exact wake | Actual frame, pin/grant lifetimes and full IPC path; Loom only because the real control performs atomic loads inside `fetch_update` |
| `simd-payload-rebind` | Tracked SIMD image accesses under modeled serialized custody | CPU bank/pin admission, assembly and IRQ exclusion |
| `ps-retry-reply-cell-once` | Tracked deferred-reply cell under modeled local serialization | IRQ exclusion, delivery, and retry epoch; custody identities are stand-ins |
| `io-wait-enqueue-park` | Wait queue and lock arm/publish/recheck against unlock | Actual scheduler, IRQs and multiple waiters |
| `vfs-{lane,worker}-lifetime` | Lane pin/retire and worker warm submission vs exit | Full jobs, futex, clone and stack release; only Loom tracks non-atomic payload |
| `cp-*` | Completion checkout, grant, wait and return with platform hooks | Kernel syscalls, real endpoint and capability enforcement |

The frame-cache reserve/uniqueness regression runs on the native allocator;
no frame-cache/central-allocator model evidence is implied.

Third-wave additions:

- Affinity store/snapshot uses the extracted production publication protocol.
  Removing the existing writer fence yielded a mixed tuple in Loom; admission,
  migration, and grant ACK remain outside this witness.
- Execution-custody checks compose production unit and turn-phase operations
  with a model post-RSP consumer. They do not execute `Banks::publish` or the
  construction/transfer of real `ExecutionPermit` values.
- Snapshot startup separates unstarted, starting, and ready states. A
  concurrent admission can retry rather than accept work while the first
  spawn is unresolved. The current service invokes startup from its single
  receive owner, so this is an API hardening, not a demonstrated production
  race. The model also checks job publication under tracked Loom access.
- Waitset matching now compares multiplicity as well as values: an installed
  `[A, A]` cannot satisfy a query for `[A, B]`. The two backends execute the
  extracted table transitions with a model mutex, not real IPC or park/wake.
- Display app-buffer waiter tests run both backends in the ring-proof lane;
  the notification edge is modeled, not MMIO or scheduler IRQ.

## Continuation against `4dbf4f6b`

The execution-bank transfer now runs the actual production role changes with
an opaque model permit codec. Actual permit admission/reap, `TurnCell` payloads
and assembly arrival remain separate boundaries. The task-table publication
and retry-queue witnesses use production install/enqueue/pop code; they do not
cover real intrusive queue reuse or scheduler `record_on`/`service_with`.

The service allocator exercises its real lock and free-span index on host memory;
Loom tracks the metadata access and both backends check two live ranges for
overlap. Real futex, growth and realloc are not included in that witness.
Additional witnesses cover procd SLOW queue custody, heartbeat startup rollback,
DVM network TX publication and lease, device-buffer mapping/reclaim and pager
grant take/cancel. Retargeted MMIO/syscall/IRQ/ACK events are model inputs, not
runtime evidence. See the individual evidence files for bounds.

The next batch exercises the preemption park-to-modeled-ACK transfer; the
process-state wait publication with the real slab queue and lock word
(Shuttle only for that SC pair); funding interval install, forward and
settlement with a model loan; DVM input drain ownership; and software
custody in initd, rootd billing, syscalld file-map, runtimed exit watches,
netd poll reattachment, and Wayland snapshot release. None of those proves
external broker/HAL/IPC behavior; the remaining resident IPC transition
still needs the actual owner CAS and resident hook in the same witness.

## Windows startup follow-up

The registry now binds both backends to the production sources below. The
suite does not count per-file atomic uses as coverage; only the stated
transition is established.

| Source-bound witness | Covered | Outside the witness |
| --- | --- | --- |
| `paired-wait-*` | Owner-word pair dissolution, exact retry epoch, and refused arm/wake under the epoch leaf | IRQ masking, scheduler frame/pin custody, servicing a real remote retry and KakaoTalk timing |
| `allocator-upper-avl-reclaim` | Production heap lock and intrusive AVL coalescing of interleaved frees, then allocation without growth | Real futex, kernel mmap, arbitrary heap layouts and whole-service behavior |
| `win32-apc-*` | Single-slot publication, stale reap versus reuse, exactly one untorn delivery, and publish before notification against a modeled waiter lock | Target liveness hooks, real alertable waiter/dispatch, more than one slot |
| `kuser-*` | Exact frame/bias publication and shared-page writer admission | x86 `KSYSTEM_TIME`/QPC readers, Wine volatile loads, frame ownership and local IRQ latency |
| `process-identity-checked-payload` | Production release/acquire bridge for exact job and exception-dispatcher scalars | Actual process-table writer lock, mapped user dispatch, MM-owner pointer and lifetime checks |

Both backends failed the original scheduler protocol: a refused arm and a
refused wake left the owner and reason intact while advancing its epoch. The
fix advances only on success; restoring the same wait after pair dissolution
also keeps its serial. The old sequential witness expected refused arms to
advance, so it now checks the corrected contract. These are scheduler defects,
not evidence that they caused the recorded five-second application stalls.

The APC audit found a scan/reuse race with the old shared `READY` value: a
stalled reclaimer could remove a different target's subsequent APC. Exact,
non-reused READY tickets close that race, and the consumer reads data only
while it owns the ticket. KUSER's frame and bias were elected independently;
now one installer owns both. The ordinary VFS and NT optimizations (mount
borrows, proof-bound FAT reads, read-ahead sizing, short memfd reads, approved
arguments and queued reply consumption) are sequential or use one existing
lock; use native tests and the existing deadline model rather than duplicate
concurrency fixtures for them. Cross-language winsrvd/Wine shared memory,
Win32 waiter-to-scheduler notification, and HAL exception hook/IDT installation
remain distinct integration/proof work, not verified by these tests.

## Findings

- **`transport_lifecycle.rs` store-buffering (fixed, 2026-11-30).** `try_claim`
  stored `in_flight` then re-read the state; `request_drain`/`finish_drain`
  stored the state then read `in_flight`. With Acquire/Release both sides may
  read the old value, so `finish_drain` could succeed under a live claim and the
  owner reset or unmapped shared state. Found by loom
  (`drain finished under a live claim`). The four accesses are now SeqCst; on
  x86 that is the same locked instruction and a plain load, and a locked RMW
  already fenced on the target, so this is a memory-model defect with no
  hardware evidence. loom 0.7 treats SeqCst as acquire/release and therefore
  still rejects the fixed code: the test runs under shuttle only
  (`ring3_sc_concurrency!`), and `mirror` rows keep the four SeqCst sites from
  being weakened again. A herd7 litmus would be the independent check.
- **netd `run_serialized_passes` store-buffering (fixed).** The requester
  stored `requested` then CAS-read `running`; the runner stored `running=false`
  then re-read `requested`. Acquire/Release lets both miss each other, so a
  returned request is never re-run and a local-poll waiter sleeps until
  unrelated traffic or its deadline. loom failed the original
  (`a returned call's commit was never seen by any pass`). The original
  repair used SeqCst and Shuttle; netd now uses one AcqRel latch for runner
  election, rerun requests, and release. `r3-pass-no-stranded-rerun` runs the
  production latch under both Loom and Shuttle.
- **`ProcessStateLock` lost wake (fixed).** The blocker does
  `waiting.fetch_add`, queue push, `state` CAS; the unlocker does `state.swap`
  then `waiting.load`. The old comment called the swap a full barrier: true on
  x86, not in the Rust memory model. loom reported
  `deadlock; threads = [Blocked, Blocked]` (parked with the lock free). CAS,
  swap, load and the counter are SeqCst now (`process_state_word.rs`, same
  x86 instructions); the test is shuttle-only. An `AcqRel` + `fence(SeqCst)`
  variant was accepted by loom but was not kept (it adds an `mfence` to unlock).
- **`reply_publication` stale clear (fixed).** `clear_reply_publication` did
  `CAS(owner, reply_id -> 0)` and then stored `ready = reply_id` even when the
  CAS failed because a newer generation already owned the slot (the slab
  retires the slot before the clear runs). Interleaved with that generation's
  publish, the stale store lands last and makes a terminal reply look pending,
  so `take_endpoint_response_for_wait` returns `Ok(None)` and the waiter sleeps
  to its timeout. Needs the clearing vCPU stalled while another reuses the slot
  and replies. shuttle, loom and the exhaustive lifecycle test all failed it
  (`stale clear resurrected a terminal reply`). `ReplyMirror::clear` now only
  CASes the exact owner handle.
- **`irq_pool` `pop_free` data race (fixed, found by reading, not by a tool).**
  `pop_free` read the head node's `next` as a plain `u32` while the thread that
  had just popped that node reset the payload (including `next`). The tagged
  CAS discarded the stale value, but the read was a data race and aliased the
  payload's `&mut`. `next` is an `AtomicU32` link outside the `UnsafeCell`.
  The `ps2-irq-pool-payload-race` variant now checks the whole reference
  lifetime with loom's tracked `UnsafeCell`, not just pointer creation.
  Shuttle separately exercises queue custody with the normal cell.
- **`pager_fault` waiter store-buffering (fixed, 2026-12-01).** `mark_blocked`
  (state CAS) then `take_one_for_endpoint` (waiter load) races
  `PagerFaultWaiterTable::register` (waiter store) then the pager's
  `take_next_dispatchable_for_pager` re-check (state load). With Acquire/Release,
  and on x86 where the waiter store is a plain `mov` sitting in the store buffer,
  both sides can miss each other: the fault stays blocked and the pager sleeps
  until the fault's deadline. loom failed it
  (`the fault is blocked and nobody will wake the pager`); `register` and
  `take_one_for_endpoint` now carry a paired `fence(SeqCst)`.
- **shuttle 0.9.1 `fetch_update` is not atomic.** It does one scheduling point,
  then the closure, then an unconditional store, so a closure that itself does an
  atomic load (`charge::try_charge` reads `limit`) lets another task interleave
  and loses an update the hardware CAS loop would retry. Such protocols are
  loom-only (`lf_charge`, `lf_kmem_charge`); it is a tool artifact, not a race.
- **`pager_fault` stale token vs. next generation (fixed, 2026-12-01).** Each
  transition checked the slot generation, then CAS'd only the state byte; a stale
  token could pass the check and cancel the next generation's fault. The slot word
  is now `generation << 8 | state` and every transition CASes the whole word.
- **Task-table publish bound (fixed, 2026-12-01).** Chunk/task publication raised
  `PUBLISHED_CHUNK_BOUND` / `ALLOCATED_SLOT_BOUND` after the publishing CAS, so a
  scan starting in between could skip a live slot. `publish_once` now raises the
  bound first (scanners are null-safe; the bound only sizes arrays).
- **Pair warm-switch window (fixed, 2026-12-01).** In `try_warm_call`/`try_reply`
  a remote break post that read the old partner could win its CAS after the
  successor identity was published (the CAS validated only the word) and the wake
  went to the wrong task. `begin_switch`/`end_switch` set `FLAG_SWITCHING`, refuse
  posts meanwhile, and bump the pair generation on completion. Callers treat a
  refused post as retry; not every caller was audited and no KVM run covers it.
- **loom 0.7 maps `SeqCst` to acquire/release**, so it rejects store-buffering
  pairs that are correct under C11. Those proofs (`lfb` MSI reuse, teardown gate
  lost-wake and revoke-notice) are shuttle-only and pinned by mirror rows.
- **Proved without finding a bug:** MSI vector pool, device-buffer teardown gate,
  frame-descriptor ledger (loom only; COW fault path and `rekey_data` not
  modelled), lazy donation ledger, execution units, frame-reader count, cohort
  word, dispatch turn phase, task-slot freelist, bootstrap image phase.
- **Pattern (five of the SB-shaped findings).** Code written for x86 that relies on a
  locked RMW being a full barrier, using Acquire/Release in the model. Same
  shape each time: store A then read B on one side, store B then read A on the
  other. Grep for it when adding a wait/wake or drain protocol.
- Lane summary (2026-11-30): `lane_ps` (kernel/ps: child waiter table, kick
  slot, request word, vfork table, slot dir, irq pool, task id, process state
  word), `lane_mm` (lease table, grant registry and fault-frame reserve,
  execution refs), `lane_ipc` (slab, reply mirror, ingestion waiter, doorbell),
  `lane_r3` (netd serialized pass, vfsd geometry/budget/path/LRU/end table,
  svc-runtime allocator lock, rootd pressure gate, wire and IDL codecs). Each
  lane's registry part is `formal/ring-proofs.d/<lane>.tsv`; proofs and shims are
  `formal/ring-proof-kernel/src/lane_<lane>_*.rs`.
- Round two (`ps2`, `mm2`, `ipc2`, `sb`, `p1`–`p3`) adds real scheduler
  arm/cancel/commit/wake and return custody, physical free-run geometry,
  frame-source and heap ownership, virtual rendezvous and DVM waiter/generation
  state, and host-modelled Ring 3 wake paths. Scheduler integration proves
  exactly-once queue insertion, not exactly-once IRQ delivery. The six-step
  rendezvous oracle does not force reuse; separately, the saturation test
  fails if retirement stops advancing the generation (isolated source copy,
  fresh target directory).
- The store-buffering scanner (`tools/agent/scan-store-buffering.py`) finds
  candidates, not violations. Round two fixed the input-ring's missing arm
  fence and GPU epoch activation versus revoke. Network RX and TX now fence
  both RustOS and Linux relay publish/recheck pairs: a standalone SeqCst arm
  or recheck is insufficient when its peer publishes the cursor with Release.
  On GPU replacement the reset must retain pending when an admitted
  claim prevents drain completion. A speculative increment from a retired
  epoch cannot make a newer activation fail; slot scrub is owned by the
  serialized, finished drain rather than an unprotected count snapshot.
- MM2's isolated mutation evidence is in
  `formal/ring-proof-kernel/lane_mm2_evidence.md`: 29 of 34 runtime mutants
  killed, and both Kani arithmetic controls rejected. The five survivors are
  recorded, not counted as kills or taken as evidence to weaken ordering.
- Remaining limits: the full DVM broker integration (install/drain/IRQ and
  block/display hardware) and real VMA/page-table mutation are outside the
  bounded source models. Endpoint constraints cover queue custody; endpoint
  handle integration and syscall/IRQ plumbing still rely on native tests and
  KVM. `docs/ai/polling-p1.md`, `docs/ai/polling-p2.md` and
  `docs/ai/polling-p3.md` distinguish implemented wakes from missing producers.
- Kani 0.67 `compare_exchange` and CBMC `VecDeque`/64-bit division limits are in
  the section above; they produced no production findings.

## Current exit and retirement producer

`ps2-current-exit-{rollback,publish,origin,refuse}` run the shipped
Terminal50 admission/rollback policy in Loom and Shuttle with a model row
mutex and terminal consumer. They check exact join vs. peer rollback/publication,
continued custody of the first reason, and no reacquisition of poisoned work.
The native `actual_current_exit_joins_live_reservation_and_survives_its_rollback`
witness takes real Current loans and drains the actual retirement row. None of
these simulates the original crash's CPU schedule, physical stack or IRQ path.

## UI and input concurrency coverage

- `ui-main-park` uses the production release/acquire epoch and a model
  coalescing park token. The native last-recheck test exercises Rust's real
  thread parker. Neither test is a scheduler latency bound.
- `ui-wayland-rearm` races publication and the production dispatch permit.
  A turn that did not claim the edge cannot acknowledge it. Native socket
  tests separately cover writable-only progress after `EAGAIN`.
- `ui-input-restart` and `ui-input-stale-queue` use the production readiness
  revision state; a small waiter/endpoint model covers restart, first ready
  publication and a late retired or out-of-order update. The sources' actual
  registry lock, syscalls, MSI-X and scheduler integration are not simulated.
  Older `input-readiness/InputReadiness` evidence covers its legacy flow,
  not today's endpoint-incarnation cache.

## netd concurrency coverage

| Shared protocol | Evidence |
| --- | --- |
| Owner work sequence + coalescing endpoint wake | `p3-stack-owner-notification` (Loom/Shuttle); real syscall/IRQ wiring is KVM |
| Socket readiness epoch and single-consumer refund epoch | `p3-readiness-broadcast`, `p3-refund-publication` (Loom/Shuttle); no timeout in the lost-wake assertions |
| Deferred poll enrolment, detachment and rerun | `p3-local-poll-enrolment`, `r3-pass-no-stranded-rerun` (Loom/Shuttle); native expiry/terminal-reply tests |
| Worker queue/reply custody, atomic slot bound | `p3-worker-custody`, `r3-pending-bound` (Loom/Shuttle); native per-client accounting and rejection tests |
| TX credit vs. transport generation retirement | `p3-tx-generation` (Loom/Shuttle), `ipc-doorbell-sc` plus endpoint TX-space Loom; real DVM credit wake is KVM |

These run the selected production protocol sources with model synchronization.
The application/TCP state machines under the net state mutex, exact ref-ACK
wire validation, and smoltcp reset delivery are not modelled packet-by-packet;
use the native netd suites and `service-mutation-recovery` contract there.

## Win32 thread suspend/context protocol (`win32_stop`)

`formal/ring-proofs.d/win32_stop.tsv` covers `ThreadStopWord`
(`kernel/ps/src/multitask/scheduler/thread_stop_protocol.rs`):
- Kani (`win32-stop-bounds-and-phase`, `win32-stop-wake-handoff-kani`): bounded
  `0..=127` suspend counter, `Active` / `!pending_wake` invariants at `0`,
  monotonic retirement freeze, and deferred-wake handoff.
- Loom + Shuttle (`win32-stop-wake-vs-resume`, `win32-stop-concurrent-counts`,
  `win32-stop-quiescence-context`): linearizability between concurrent
  `suspend` / `resume` / `defer_wake_if_suspended` / `try_mark_stopped` /
  `mark_retired` transitions without stranded or double wakeups.

Real scheduler CPU parking (`win32_stop.rs`), IPI delivery, and Ring3/syscall
frame reads/writes sit above this atomic state machine and are validated by
native tests and `nt-probe` in 4-vCPU KVM.
