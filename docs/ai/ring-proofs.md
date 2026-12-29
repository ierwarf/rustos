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
- **Run closure:** after checking source and registry definitions, `run-ring-proofs.sh`
  also checks the libtest listing: every registered dual proof builds one Loom
  and one Shuttle test, and the serial run may not skip ignored tests.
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

## Pager installer rejection

`a_pager_slot.tsv` exercises the real registration and release guard on both
Loom and Shuttle, including a forced error from the post-registration snapshot.
Withdrawal and a new publication must succeed after the installer returns an
error. A native regression also acquires/drops against the replacement slot.
Existing `pager_fault_install_permit` herd witnesses still cover the SeqCst
writer/installer handoff; the new safeguard is balanced lifetime, not another
ordering edge.

## COW mapping-record pool growth

`cow_mapping_growth.tsv` uses the production directory and tagged-list graft
in Loom and Shuttle. A model pop races a grower and two grow requests race for
one directory slot. It checks exact final free IDs, initialized tail links and
single-writer publication, not allocator or page-table behavior. The RC11
`cow-mapping-growth-publish` pair isolates the head publication (the acquire-only
CAS mutant must expose a stale link or directory). A native ledger test exhausts
a small boot pool midway through a three-alias run, checks exact rollback and
charges, then retries the same run against a real refill.

## Ring 3 service wake and publication gaps

- UDP RX shares `stream_wait` for the producer's refill-credit arm/recheck.
  `p3-udp-rx-cell-credit` runs the same head/tail accessors as production with
  Loom and Shuttle. The `udp-rx-record-publication` and `udp-rx-record-release`
  RC11 pairs separately test initialized data and ordered reuse of the cell.
- Netd / compat stream rings now share `rustos_user_abi::stream_wait`. Loom and
  Shuttle exercise the production arm/recheck and exact notification claim,
  including one byte making an armed full-ring writer runnable. The existing
  RC11 `stream-ring-arm-recheck` pair is anchored to the shared implementation
  and both call sites. A native witness kills the old threshold behavior.
- Netd's stack-owner work epoch, VFS's snapshot-worker READY epoch, rootd's
  pressure snapshot, and storaged's proved-generation/cache-revision ordering
  now have source-anchored RC11 baseline/mutant pairs as well as their existing
  production-source Loom/Shuttle witnesses (`p3.tsv`, `vfs.tsv`/`ring-proofs.tsv`,
  `r3.tsv`, `c_storaged.tsv`). Herd isolates the ordering edge; it does not
  simulate futex/IPC hardware wake delivery or apply to every branch of a service.
- Netd's zero-reservation poll shortcut uses the same AcqRel revision word
  for commit and the post-enrolment RMW. `netd-local-poll-empty-gate` forbids
  both the producer missing the reservation and the enroller missing the
  revision; an acquire-load-only mutant admits that outcome. `p3.tsv`
  exercises exact reply and reservation settlement with both schedulers.
  `netd-local-poll-batch.tsv` uses the actual queue to check that a detached
  live deadline is visible even while another receiver or enroller runs.
  The deadline field is mutex-owned, not a separate weak-memory edge.
- `service_queue_wait.tsv` runs devmgrd's actual app-buffer queue and inputd's
  ingress handoff in both models. Devmgrd drains an accepted reply and any
  pending reap before close; a racing rejected enqueue returns its exact reply
  capability. Inputd gives already-announced ingress priority over new readers
  and releases blocked readers after ingress acquires the queue. These are
  mutex/condvar predicates, so a stand-alone weak-order litmus would not test
  the actual protocol. The kernel-side input generation already has separate
  Loom/Shuttle and UI publication witnesses in `ui.tsv` and the triangle.
- A service's source-count is not its proof boundary. The synchronous loaderd
  begin queue and sessiond's owner loop are serialized; their cross-service
  watches and completions go through other owners. Pagerd fault tickets are
  covered by the kernel's `lf.tsv`; `pagerd_worker_gate.tsv` separately covers
  the worker admission protocol, not actual thread creation. Relaxed diagnostic counters do
  not get standalone ordering litmus tests merely for using atomics. IPC and
  display delivery/liveness still require qualified runtime evidence: models
  of the producer and waiter cannot prove that a PCI doorbell was delivered.

## Wayland readiness and callback scheduling

`ui.tsv` exercises the real `UiWakeEpoch` and `WaylandReadinessEdge` on
Loom and Shuttle. Two backend notifications must survive callback-only
turns and each requires a claimed permit to rearm. The RC11
`ui-wayland-readiness-publish` pair requires the readiness bit to precede
the observed wake epoch; removing release from the epoch increment must
admit the stale-bit outcome. Epoll consumption and the no-buffer callback
are tested on the native host, not by the weak-memory model. None establishes
Chrome's first GPU attach or KVM presentation.

## GPU pool lease custody

`gpu_pool_lease.tsv` runs `kernel/ps/src/user/pool_lease.rs` (the `GpuPool`
lease state word) in Loom and Shuttle: two mappers admit under the pool lock
and drop their hold lock-free while a releaser or provider-generation change
revokes and reclaims under the same lock. Checked: no reclaim while a hold is
live (ghost count plus a Loom payload cell ordered only by the hold's
`fetch_sub`), no admission after revoke, freed pages claimable again, and
`try_finish_barrier` open only after every stale lease is reclaimed. Rules
swap `Arc`/`Mutex` for the tool's, and cfg out the `POOL` static and `pool()`. Weakened controls
run by hand against the rule rows: `== REVOKED` to `& REVOKED != 0`, admit CAS
ignoring `REVOKED`, `fetch_sub` to `Relaxed`, and a barrier that ignores stale
leases each fail. The unmap, TLB shootdown and `BO_UNSHARE` delivery are test
actions; Shuttle is sequentially consistent and does not see the ordering
control.

## GPU render RPC custody

`dvm_gpu_rpc_custody.tsv` runs the production helpers in Loom and Shuttle:
request/completion payload and credit publication, foreign replies racing
abandonment, and close/late fence signal racing reuse of the scoreboard slot.
The RC11 `gpu-rpc-request-publish` and `gpu-rpc-completion-credit` pairs pin
RustOS and DVM cursor anchors and require reachable weakened controls. The
native reply-drain tests distinguish request abandonment from fence-credit
retirement and reject stale-generation results. The dual wait-table
witnesses cover reuse, saturation and the IRQ-epoch/post-arm handshake;
`gpu-rpc-fence-irq-arm` requires a missed wake in the weakened control.
`dvm_doorbell.tsv` runs the shared `kernel/io-manager/src/io/dvm_doorbell.rs`
handshake used by GPU RPC (control and `ctx_ring`) and `dvm_block`:
Loom and Shuttle cover exact-`1` suppression and nested sleeper transitions,
and Shuttle covers the three `SeqCst` store-buffering pairs (completion arm,
exit/re-arm, and request suppress vs submit) because Loom 0.7 models `SeqCst`
as acquire/release. Mirror rows anchor both Rust and C sides.
State-lock serialization, the peer and park commit are modeled; these
checks do not execute PCI doorbells, Linux ioctl/fence internals, GPU DMA,
renderer recovery or app-facing pending `sync_file`s.

The G0 backing probe uses the production RustOS CPU-side control helpers
with a modeled DVM peer. The `app-backing-ready` and
`app-backing-cpu-complete` RC11 pairs check the C acquire/read and
write/release edges, including the old source-before-destination order as
an explicit bad witness. This does not validate physical DMA coherency.
The DVM final-release mailbox decision is under `app_lock` and is exercised
by the separate production C selector witness (`dvm-app-retire-test.c`);
there is no weak-memory handoff across that mutex to model in herd7.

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
Additional witnesses cover the retired `procd` SLOW queue custody pattern (now `syscalld` fork lane), heartbeat startup rollback,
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
concurrency fixtures for them. The winsrvd/Wine ordering witnesses below are separate. Win32
waiter-to-scheduler notification and HAL exception hook/IDT installation
remain distinct integration/proof work.

## Follow-up transition audit

| Area | New evidence | Still outside the witness |
| --- | --- | --- |
| Resident ordinary ACK | Source-bound capture/clear/settle (Loom and Shuttle), including a forced later block between clear and settlement. Both rejected moving capture after clear in an isolated source copy. | Real stack/pins, remote dispatch and bank reaping in one model |
| Endpoint notification | Actual latch/enrol methods with model slot guard and non-spurious modeled wake; no fallback timeout | Syscall, scheduler arm/commit implementation in composition, stale endpoint handles |
| DVM block | Both schedules check exact cancellation/slot reuse across disk views with distinct WRITEBACK policy. `dvm_doorbell.tsv` checks exact-`1` suppression, nested sleepers, and `SeqCst` arm/submit handshakes. RC11 checks four cursor handoffs plus fresh waiter-chunk publication | Worker/supervisor socket handoff, WB/MMIO delivery (BAR2 now mapped WB via `rustos_dvm_block_uio` + `S11rustos-dvm-aperture`), full drain-to-rebind, per-disk durability under in-flight FUA/flush |
| winsrvd/Wine | Production writer covered by Loom/Shuttle; independent x86 object and entry read-order litmus pairs. Generations never wrap into wildcard values | Real ABI/compiler/mappings, object sequence exhaustion, cached reader lifetimes and cross-process integration |
| Weak-memory edges | RC11 for transport claim/drain, GPU revoke/reset, MSI dispatch/drain, ProcessStateLock and teardown epoch; x86 for TLB activation, pager waiter and DVM network/input wake | Exact lifecycle actions remain those of the ring, triangle or runtime witnesses; no hardware delivery claim |

### High-risk custody follow-up

- **Scheduler remote mailbox:** a delayed old duty could replace a newer
  record for the same slot. The drain then discarded the stale record and
  left the new runnable owner with no mailbox record. `remote_mailbox.tsv`
  exercises actual scheduler owner rows and slab upsert. Native regressions
  drive the real drain after reuse and after migration away and back without
  retirement. A separate witness batches one record while a second
  is published and checks who owes a wake after the edge is cleared. Actual
  IRQ delivery and the full runqueue lock/adoption race remain distinct. The
  focused implementation mutation that accepts any unequal generation was
  killed by the native reuse/drain test.
- **Physical frame return:** `phys_cache_custody.tsv` checks two CPU releases
  and a release racing cache-to-central return. Loom and Shuttle also race
  a two-bit masked hand-back against a scalar claim, retaining an unrelated
  neighbour's custody. The same helpers guard bulk release, spill and drain. `frame-cache-handback` checks the
  Release/AcqRel publication independently in RC11. Clearing the cached
  claim before the used bit failed both backend tests. These cover the old
  allocation before reuse, not a stale raw frame number after reallocation,
  the full cache watermark or address-space retirement.
- **DVM input retirement:** `dvm_input_mapping_audit.tsv` now runs an admitted
  copy against the real close gate and aperture unpublication. Loom tracks
  a payload cell; Shuttle uses atomic stand-ins with 100 schedules. A
  separate installer schedule can observe absence only after old aperture
  cleanup. Publishing absence before cleanup failed both backends. The BAR,
  IRQ delivery and same-epoch
  policy-withdraw/reattach are not modeled as hardware execution.

Open composition work from the audit: scheduler IPC-lane donation/fallback,
full mailbox-to-runqueue rollback, dispatch admission rollback, retry
servicing, SIMD bank admission, virtual-rendezvous cancellation; full
address-space retirement and frame-cache watermark/refill composition;
ACK-to-reclaim across the device-buffer broker; netd TX suffix/credit and
owner notification after repeated flush. These are not covered just because
their primitives have registry rows. CPU lifecycle
publication already has `hal-cpu-publication`; GDT/TSS privileged loads and
same-CPU interrupt exclusion need integration evidence rather than a duplicate
mutex or CAS fixture. Diagnostic app timers/futex lifetime and non-atomic
single-owner policy are not counted as shared-memory ordering edges.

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
  being weakened again. The `transport-claim-drain` RC11 litmus now
  independently checks the SeqCst ordering and detects its AcqRel weakening.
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
- **Pager VMA slot seqlock reader missing its Acquire fence (fixed, 2026-12-13).**
  `PublishedPagerVma::snapshot` and `stable_extent` read the Relaxed payload
  between two Acquire loads of the sequence. An Acquire load orders only what
  follows it, so the re-read could return the old even sequence while a payload
  field already came from the next publication: a fault reader could accept a
  mixed region (the extent prefilter returned `(0x1000, 0x4000)` for publications
  `(0x1000, 0x3000)` and `(0x2000, 0x4000)` in loom, `a-pager-slot-extent-not-torn`).
  x86 TSO hid it; the compiler was free to sink the payload loads. Both readers
  now put `fence(Acquire)` before a Relaxed re-read, the form `rewrite_epoch.rs` and
  `StartMirror` already use. The slot moved to `pager_vma/slot.rs` so the real code can
  be registered (`ring-proofs.d/a_pager_slot.tsv`); loom is tractable for the
  two-field prefilter and the no-payload-store fork hold, while the 21-field snapshot and
  the withdrawal run under shuttle only (loom branches on 2^21 stale-value
  combinations). The RC11 litmus `a-pager-slot-seqlock-reader` pins the reader pattern, and
  removing the SeqCst fences (writer, hold, installer) fails the loom fork-hold test.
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
- **Stream B memory/IPC/compat/io-manager audit (fixed, 2026-12).**
  `poll_attached` (netd stream poll in `stream_tx.rs`) sampled the published
  readiness generation after computing readiness. A transition published
  between the two was folded into the observed generation, and the wait-set
  wake needs a strictly newer one, so an epoll scan that registered before the
  provider's epoch bump slept through it. The generation is now sampled first
  (`b-waitset-*`, with the old order kept as a `should_panic` witness).
  The pager frame-shortage episode (`pager/shortage.rs`) stored back a stale
  episode start after a concurrent recovery cleared it, so the next shortage
  inherited an expired grace and the thread was killed early. The start now
  moves by compare-exchange and recovery is a swap (`b-pager-shortage-*`; loom
  does not order a plain store against a concurrent RMW, so the clear is an RMW).
  The pure MMIO interval arithmetic was extracted to `driver/mmio/interval.rs`
  and proven with Kani (`b-mmio-*`): byte/page overlap, direct-map span, and the
  sorted override table; no defect. Open: `PublishedReadinessTable` has 16
  never-released slots, so after 16 netd sockets publications are dropped and
  readers fall back to generation 1 (spurious wakes only).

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
| Inline first attempt of a blocking request, then worker hand-off | `p3-blocking-inline-handoff` (Loom/Shuttle) on the real `EpochWake` and `WorkerQueue`: exactly one reply across a racing readiness change. Disabling `EpochWake::signal`'s wake makes Loom report a deadlock |
| Owner turn owed while loopback frames are queued | Sequential owner-local rule, so native `stream_egress_leaves_loopback_owed_until_an_ingress_pass` rather than a model; the KVM `--net-bench` gap counts are the end-to-end check |

`EpochWake` is mutex/condvar-based, and the 2026-12-14 network changes added
no atomic ordering edge, so they have no new herd7 pair; the existing
`netd-work-epoch`, `netd-local-poll-empty-gate` and `stream-ring-arm-recheck`
pairs (anchored in the changed files) were re-run and pass.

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

## Pager VMA slot and scheduler handoff queue (`a_*`)

- `a_pager_slot.tsv` runs `pager_vma/slot.rs` (`PublishedPagerVma`: sequence
  publication, fault-installer permit, fork hold). Loom and Shuttle check the
  extent prefilter, fork-hold readers and fork hold against an installer
  permit; Shuttle alone checks the 21-field snapshot and withdrawal; Kani
  checks that each wire field round-trips and that publish/hold/release never
  wrap or change the sequence parity. Not covered: the process writer lock,
  page-table leaf CAS, TLB acknowledgement, and `with_fork_held_regions`' callback.
- `a_handoff_queue.tsv` replays the real `SlabQueue` and `SlotHandoffQueue`
  against a `Vec` reference over bounded operation sequences that start from
  one to three slab nodes (host memory, exhaustive tool). The per-CPU Policy
  leaf that serializes the queue in production is not modeled.
- `a_epoll_refs.tsv` only pins `EpollHandle`'s descriptor count to the
  `LocalDescription` protocol that `hal-local-description-close` proves.

## Admission and wire-decoding Kani proofs

Pure parsers and validators that sit on a trust boundary are proved with Kani
over the real function, in one of two wirings:

- **`cfg(kani)` next to the code, indexed in `formal/proof-index.toml`.** Used for
  `libs/rustos-user-abi` (already a `formal/run-kani.sh` package): `region_edit`
  (`pager-region-edit`: unmap/protect fragment geometry, backing offsets,
  non-widening, slot growth), `job_policy` (`job-policy-ceiling-bitmap`,
  `job-policy-request-envelope`), `windows` (`windows-basic-information`),
  `abi_revision` (`abi-revision-note-walk`: untrusted `PT_NOTE` walk) and the VFS
  payload/reply decoders in `syscall.rs` (`vfs-two-path-payload`,
  `vfs-exact-reply-frame`).
- **Ring-proof lane (`ring-proofs.d/d_policy_wire.tsv`, harnesses in
  `src/d_policy_kani.rs`).** Used for production files outside any Kani package:
  syscalld `mmap_policy`/`affinity_policy`, rootd `job_policy`, winsrvd `wire`, and
  the ring0 Windows syscall-number decoder `windows/api.rs`. Hand-written shims
  are limited to rule rows (`crate::errno::EINVAL` -> `22`, the rootd `syscall1`
  call -> a refusing stub, winsrvd's generated constants guarded by `mirror`
  rows).

Bounds are stated in each row's `scope`. `abi_revision` walks every 24-byte
segment (a 36-byte bound did not finish in four minutes and a 28-byte bound took 122 s against the 180 s harness timeout), the
VFS decoders cover payloads up to 520 bytes, and the storage write-group parser
is proved for two 512-byte runs.

Defect found this way: `WindowsSystemBasicInformation::from_online_count`
wrapped a count of 128 or more to a negative `CCHAR` processor count and
reported a count that disagreed with its 64-bit mask for 65..=127; it now
clamps to one 64-CPU group.

## Cross-subsystem publication and arithmetic checks

The `w3_*` rows in `formal/ring-proofs.d/` define the following proof boundaries.
Use `bash formal/run-ring-proofs.sh` for registration, compiled-test closure,
serial Loom/Shuttle and exhaustive execution, and Kani with reached covers.
`bash formal/run-herd.sh` separately requires each forbidden outcome to be
absent on the baseline and observable on its weakened counterpart.

- **HAL/boot:** One BSP publishes the clock source, SIMD profile and kernel
  image mapping. The TSC rendezvous admits one AP per invitation, closes before
  reuse, and rejects a still-busy prior epoch. Kani checks conversion brackets,
  selected rates, Multiboot2 walk steps and address translation. Native tests
  enumerate low and shifted 16-bit counter deltas. Hardware MSRs, real skew,
  interrupt delivery and physical boot memory reads are outside these proofs.
- **MM/PS/virgl:** The BSP/AP cache baseline substitutes CPU register reads;
  scheduler latch tests exercise actual atomic words. Refill proofs use up to
  three slots for push and four for pop. File VMA transfer adds before dropping
  the old slot; the bitmap proof crosses the 64-bit boundary with 65 indices.
  The virgl parser emits provisional effects and any malformed tail makes the
  caller fall back to whole mapped objects. Kani checks short streams, bounded
  transfer records and the sorted fold; rank compression preserves every order
  among eight endpoints and a probe. Native tests exercise allocation, sort,
  fallback and a wide-integer copy-extent reference over finite domains.
- **DVM/display:** The installer and revoker use the production gate. Mailbox
  admission checks epoch, readiness and epoch again under the mailbox lock.
  SeqCst store-buffering cases use Shuttle and herd7, not Loom alone. Display
  lengths, render records and timeline checks use bounded batches and selected
  layouts; they do not prove DMA completion or PCI geometry. The protocol
  crate's independent GPU wire harnesses run via `bash formal/run-kani.sh`.
- **Services/storage:** Admission registration, slow-lane handoff, UI metadata
  snapshots and volume watcher retry are scheduler-tested. The watcher retry
  stride is reduced from 32 to 1 to exercise reuse. Kani checks PE layout,
  shared-frame I/O, canvas geometry and FAT date conversion. The pager edit
  proof in `rustos-user-abi` also exercises inconsistent input protections;
  accepted delegated replacements must respect the original object ceiling.

## DVM GPU watchdog, file-fault denial, and `pagerd` worker gate

- `dvm_gpu_watchdog.tsv` runs `libs/driver-domain-protocol/src/gpu_watchdog.rs`
  (mirrored in `rustos-dvm-display.c` and `rustos-dvm-gpu-runtime.c`): Loom and
  Shuttle verify that `tighten` CAS never loosens or resurrects a disarmed/fired
  deadline, `disarm` versus `try_expire` yields at most one winner with terminal
  `GPU_WATCHDOG_FIRED` (`u64::MAX`), and re-arming across generations disarms
  first so expired metadata is never torn. Paired RC11 herd7 litmus tests
  (`dvm_gpu_watchdog_publish`, `dvm_gpu_watchdog_tighten`) verify metadata
  visibility across arm Release and tighten AcqRel CAS.
- `pager_file_denial.tsv` runs `kernel/compat/src/pager/denial.rs`: Loom and
  Shuttle verify Release/Acquire visibility across the wake handoff, exact
  generation isolation across slot reuse, and independent slot storage. Paired
  RC11 herd7 litmus (`pager_file_fault_denial`) verifies the denial-before-wake
  release/acquire edge.
- `pagerd_worker_gate.tsv` runs `services/pagerd/src/worker_gate.rs`: Loom and
  Shuttle verify exclusive worker-stack slot claiming with spawn-error rollback,
  `PagerStateLock` mutual exclusion/visibility, and `CONTROL_ENDPOINT`
  publication after `SHARED_PAGER` initialization. Paired RC11 herd7 litmus
  (`pagerd_worker_lock`) verifies Acquire/Release visibility across unlock/lock.
