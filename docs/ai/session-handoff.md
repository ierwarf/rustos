# Session Handoff

Dated evidence, not instructions or proof of the current checkout. Resume with
`git status --short`, `git log -1`, and the live request. `AGENTS.md` is the only
stable repository prefix; use [task router](task-router.md) for owner contracts.
Historical entries prior to 2026-11-25 live in `git log` (e.g.
`git show HEAD:docs/ai/session-handoff.md`).

## Network speed: open items (2026-12-01)

Closed and removed from this file: doorbell default, pagerd busy loop, relay
warm-poll, and the 4-vCPU boot flake (`claim_mapping` stale free-list `next`,
150/150 boots after the fix, regression test in the ledger tests).

- WAN 25 MB down is ~25% below host Linux (229-240 vs ~302-315 Mbps) and the
  local slirp path is far below a Linux guest. Evidence points at the 128 KiB
  TCP window (256 KiB gave no gain beyond noise), ~24 us per frame through
  `SYS_RUSTOS_NET_BROKER`, 1-2 ms ack gaps and the 4 ms PIT tick. Next:
  per-frame batching in the broker, tickless/hrtimer clockevent.
- Not measured: 2 and 8 vCPU, `--host-cpu-pressure`, `verify-all --profile pr`.
- `prepare_shared_alias` reports a quota refusal (`try_charge_root`) as `None`,
  which callers map to `InvalidFrameOwnership`/EFAULT instead of ENOMEM.
- 1-vCPU `--expect 'dvm-network: RX doorbell woke packet waiter'` once exited 1
  although traffic flowed; the marker appeared in every saved 1-vCPU and 150
  4-vCPU boots since, so the cause is unexplained.
- After any `make dev-net`, run `make rebuild-net` before KVM.

## Memory leak / waste pass (uncommitted on `master`, 2026-12-01)

Fixed: `claim_dynamic_slot` reserved the monotonic `NEXT_FRESH_SLOT` index
before `ensure_slot` built the `Task`, so every OOM during slot growth burned a
table slot for good (now built first, then reserved by CAS); Windows
`DELETE_ON_CLOSE_FDS` kept marks of processes that exit without closing the fd
(now purged in `finish_linux_process_termination` via `windows::forget_process`);
`WIN32_THREAD_ALERTS` filled with dead tids and then dropped alerts (dead
entries are reclaimed, liveness checked outside the table lock). Regression
tests for the last two; the slot fix has no OOM-injection test.
Verified: `cargo check -p kernel-ps/-compat`, native `windows::` (12) and
`task_table` (6) tests. Not verified: KVM, verify-all.
Named sync (fixed at the root, same pass): the old model gave every handle,
even a `NtDuplicateObject` copy or a fork-inherited one, its own copy of the
event/mutant/semaphore state, and `WIN32_NAMED_SYNC` only seeded the initial
value of a later open, so named objects were never shared and their entries
could not be released. Now one `Arc<Win32SyncObject>` (`kernel/ps/src/user/win32_sync.rs`)
is the object; handle records (`Win32ProcessObjects::sync`) hold it, so
duplicate, fork, exec retirement, teardown and `NtClose` keep the exact holder
count; the name registry (`windows/sync/objects.rs`) holds `Weak` only and prunes
on every create/open. Waiters target `WaitTarget::Object { id }`, so a signal
reaches waiters through any handle or process; object bodies are atomics
serialized by `WIN32_SYNC_WAITERS`, which makes `WaitAll` one step.
Behavior changes to know: `SetEvent` on an auto-reset event no longer clears the
flag when it wakes a waiter (the old code cleared it before the woken waiter
re-checked, so the waiter went back to sleep); `PulseEvent` still clears the flag
and only wakes, so its waiters re-check a false flag (unchanged, still wrong);
a mutant is not abandoned when its owner thread exits (unchanged, so waiters
stay blocked). Verified: kernel-compat 605 and kernel-ps 1304 lib tests,
`cargo xtask check`, 1-vCPU `kvm-smoke --gui-dvm-surfaces`. Not verified: a real
Wine/Chrome run that exercises named events, verify-all.
Also annotated the debug-sink retry sleep in `rustos-svc-runtime/src/ipc.rs` with
`timing(backoff)`; the timeout ratchet in `xtask check` rejected it before.
Open, deliberately not changed: netd allocates 2x128 KiB per TCP socket and
2x16 KiB per UDP/ICMP socket; whether those pages are demand-zero was not
measured.
Static footprint of nucleus.elf is 13 MB .data + 32 MB .bss; largest items:
`PENDING_VFS_MUTATIONS` 5.6 MB (.data, non-zero init), `frame_source::SOURCES`
7.5 MB, `JOURNAL` 4.8 MB. No runtime leak harness exists in `kvm-smoke`
(only the OOM hog free-page check), so frame leaks on error paths were audited
by reading only: kernel_stack and the raw `alloc_frame*` callers I read were clean.

## lane_lf Loom/Shuttle proofs (uncommitted on `master`, 2026-12-01)

Added `formal/ring-proofs.d/lf*.tsv` + `lane_lf*_concurrency.rs` (74 sources,
263 proofs). Verified: registry closure, `cargo test -q lf` in
`formal/ring-proof-kernel` (87 pass), kernel-ps native tests for the touched
modules (69) and kernel-hal `msi` (15). Not verified: `verify-all.sh`, any KVM
run, `cargo xtask check`. Production changes: pager_fault (SB fences, generation
in slot word), task_table publish bound, pair warm-switch gate, MSI `commit()`
asserts a handler, plus behavior-preserving extractions (`msi_vector_pool`,
`teardown_gate`, `lazy_protocol`, `units`, `frame_count`, `cohort_word`,
`slot_protocol`, `image_phase`, `pair/control`, `dispatch_turn/turn_phase`).
Open, reasoned but unproven (donation_ledger/lazy): `reserve` does not check an
existing eager reservation of the same donor (debug panic, release silently
drops the edge); `release` CAS has no generation (ABA if donor re-reserves
mid-release); concurrent lazy `bind` to one receiver could overwrite the borrowed
token; settle refusal is only a `debug_assert`. Also: `claim_dynamic_slot` leaks
the fresh index when `ensure_slot` fails (OOM path); `request_break_for_retire`
has no callers.

## Artifact lifetime reclaim (uncommitted on `master`)

Root cause of the 188G tree: no artifact had an owner or lifetime, and
`clean --stale` needed someone to remember it. Added
`tools/xtask/src/build/lifecycle.rs`: Evidence/Product entries are never
touched; lane targets, incremental sessions (newest 3 per crate kept), `build/kvm`
images, `build/net-speed-bench/*`, formal tool scratch and any unregistered
`build/` name are reclaimed by TTL, then oldest-first past a 40G budget or
30G free floor. In-use is detected from `/proc` (cwd/exe/fds). It runs before
(only when the disk is low) and after every artifact-producing xtask command,
throttled to 15 min; `cargo xtask clean --auto [--dry-run]` runs it now.
`create_temp_dir` now returns an owned `TempDir` (the grub scratch dir leaked on
early errors).

Verified: 10 lifecycle unit tests, full `cargo test -p xtask` (429), clippy clean
on the touched files, and a real-tree `clean --auto --dry-run` (173 entries,
~98G). Not verified: a real deletion pass on this tree, and a KVM run after one.
Not done: stage 3 (shared lane target pool, worktree lifetime; 79 worktrees,
`~/worktrees/rustos` 50G) and stage 4 (`xtask du`, budget warnings). KVM image
copies are full 1.4G copies on ext4 (no reflink); qcow2 backing images would
cut that but change the launch contract. The Cargo `-Zgc` setting only governs
CARGO_HOME, not `target/`.

## Ring 3 polling final round (2026-11-30, uncommitted on `master`)

Eight `sonnet` workers (worktrees `~/worktrees/rustos/ring3-last.3N4Qa7/<lane>`, base =
the previous integrated tree) were reviewed and integrated; patches are also in
`/tmp/r3-patches/`. Converted to producer-driven waits (publish, then signal;
check-arm-recheck): GPU completion (`gpu_control_wait`, stall requery, SeqCst arm/publish
fences, provider replacement wake); runtimed exact process exit
(`SYS_RUSTOS_PROC_EXIT_WATCH` 0x5255_0074, enrolled before activation; `wait4`/`kill(0)`
probe and 20 ms reap interval deleted); rootd/pagerd memory pressure
(`kernel/compat/src/memory_pressure.rs`, broker ABI v3, hysteresis, safe-context edge);
boot-volume readiness (storaged subscription -> vfsd mount epoch -> uiserver assets,
acceptance selector, runtimed volume gate); app-buffer REAP teardown epoch
(`WAIT_RETIRE`/`WAIT_TEARDOWN`); inputd aperture admission epoch (+ revoke now rings the
L0 peer); netd one-epoch packet/local-work wait with explicit `PACKET_RX_MODE`
(`DOORBELL`/`POLLING_ONLY`, no kernel wait timer); loaderd BEGIN queue + bounded handle
receive; runtimed dependency-wait parking. Also fixed: loaderd source-projection test,
pagerd dead test moved into lib, vfsd dead_code rationales, mutation rows re-pointed
(`dvm-network-publication-retains-predecessor`, new `runtimed-enroll-exit-watch-refusal-ignored`;
`inputd-dvm-arm-budget-restarts-each-refusal` and `runtimed-reap-empty-owner-bypass`
removed with the code they mutated).

Still timer-driven (named, bounded): frame pacing; provider health probes; GPU 1 s
authority revalidation and 500 ms/1 s stall bounds; rootd/pagerd paced re-read while
pressure is engaged and no-subscription mode; netd `PACKET_POLLING_ONLY_CADENCE` and
protocol deadlines; devmgrd `RETRY_BACKOFF` after a failed REAP; uiserver's 5 s
application-budget audit for RAM-only changes and ambiguous `EAGAIN` (task/Job
release now latches opted-in clients; no grant is inferred from the wake);
uiserver console graph-wait fallback (`app/runtime.rs`); audits (storaged 30 s, vfsd and
consumers 5 s, initd 5 s); input aperture whose header is unpublished before the first
MSI-X arm (expires fail-closed at the 30 s deadline).

Evidence: `cargo xtask check`, `cargo test --workspace --features rootd/host-test,procd/host-test`
(94 suites ok, before the volume lane), focused re-runs after it, `tools/agent/formal-preflight.sh`
(24/24), two mutation rows killed. KVM 1 vCPU / 25 s with `--exercise-input
--launch-desktop chrome.desktop` passed twice (rootd pressure subscription armed, initd
supervision watch subscribed, Chrome launched, children reaped through the exit watch).
**Fixed this round: the `--exercise-network` smoke failed ~5 of 7 boots because C apps
dropped their own acceptance markers.** `SYS_RUSTOS_DEBUG_PRINT` refuses bytes when the
kernel debug sink is full (EAGAIN or a short count, never acknowledged) and the sink drains
at serial speed; every C app ignored the result, so lines such as `netprobe: qemu gateway
reachable` vanished while netprobe itself exited 0 (ctor/main/atexit traced). All C apps
and the shell now use `apps/common/rustos_debug.h` (`rustos_debug_write`: retries the
unaccepted suffix with a bounded 2 ms sleep, about 400 ms per record; a bare yield was not
enough). The header is a c-demo freshness input and a source guard test in
`tools/xtask/src/build/tests.rs` rejects any raw `syscall(SYS_RUSTOS_DEBUG_PRINT`. Result:
9/9 network smokes and the Chrome smoke pass (was 2 of 7, then 0 of 9 on a stale image).
Rust `rustos_svc_runtime::ipc::debug_bytes` now counts only EAGAIN against its
64-refusal budget (4 yields, then 1 ms sleeps), matching the suffix-only contract
of the C and observability writers. Permanent backpressure can still lose a
best-effort diagnostic; do not use it as mandatory lifecycle evidence.
No 16-vCPU run, no PR seal, no commit.

## Ring 3 watch and handoff integration (uncommitted on `master`)

Narrow packet and pump worktrees: `/home/hongii2/worktrees/rustos/ring3-next.3Hh6Nv/`.
Integrated storaged's non-consuming exact ticket set. Replaced the pump
worker's proposed 100 ms snapshot backstop with a
same-generation newer-read predicate and publication wake on submit. Rootd's
`SUPERVISION_WATCH` allows the current initd to subscribe through a separate
notify-only endpoint; initd reconciles lease and update changes without the
normal 100/250 ms cadence. It retains a 5 s audit and retry on actual errors;
the private release-stage probe has its own test-only retry schedule.

Still open: legacy network negotiation, DVM block/readiness and VFS mount
publication, exact runtimed process exit, memory pressure, GPU/app-buffer
completion, input aperture/credits, and loader/VFS and app-budget admission.
Rootd bootstrap and provider heartbeat/expiry clocks are distinct.

Evidence: 1,221 integrated host tests with the relay excluded, workspace
check, formal-contract index, and zero-trust ingress check passed. The final
1-vCPU/25-second smoke without `--exercise-network` passed with Chrome,
input exercise and `initd: rootd supervision watch subscribed`. The later
expired-retry pacing fix is covered by the initd host test, not that boot.
The first 1-vCPU/25-second combined Chrome + network-traffic smoke reached boot,
input, Chrome launch and the initd subscription, but missed netprobe's required
traffic marker. The network-only retry also missed that marker after the
probe started and the ring drained, so the MSI-X relay draft is retained in
`ring3-next.3Hh6Nv/packet/`, not integrated. Both failed summaries are retained
at `/tmp/rustos-ring3-watch-kvm-first-failure.json` and
`/tmp/rustos-ring3-watch-kvm-network-only-failure.json`. Rebuilding with only
the packet-relay patch removed reproduced the network-only failure and the
same 2/2 TX and 3/3 RX counters; saved as
`/tmp/rustos-ring3-watch-kvm-old-netd-failure.json`. The missing gateway proof
is not isolated to the new relay. Do not infer network acceptance from ring
counters alone. No full PR seal or multi-vCPU qualification was attempted.

## Ring 3 event follow-up (uncommitted on `master`)

Reviewed ten `gpt-6.1-terra` worktrees at
`/home/hongii2/worktrees/rustos/ring3-finish.09Zmui/`. Each index is the
previous integrated base; `git diff` in a lane is its incremental patch.
Connected rootd lifecycle publication to its post-init deadline-driven receive;
procd fork inheritance to the retained original reply and v5 absolute deadline;
netd authenticated control to socket admission; and runtimed's launch worker
slot to a bounded same-transaction queue. Devmgrd now also attempts the original
cancel on provider outage; that does not replace app-buffer completion polling.

Do not treat the entire polling backlog as done. VFS mount invalidation and volume
consumers are not wired (the storaged registration draft remains in the volume and
block worktrees); the input reverse-eventfd draft alone does not establish BAR0
signaling and was not integrated. Likewise there is no exact runtimed exit watch,
allocator-to-safe-context pressure wake, initd lease/update notification, DVM block
readiness and pump ticket set, GPU/app-buffer completion, combined netd packet wait,
or loader/VFS and application-budget release event. Keep the old waits until those
producer contracts exist. Rootd's bootstrap/readiness cadence and procd's definite
overload backoff were intentionally left in place, not confused with event delivery.

Evidence: 1,638 integrated host tests passed, plus `cargo xtask check`, the
formal-contract index and the performance source checks. An initial procd test
failure exposed a deadline witness that still expected the old relative budget;
the corrected deadline admission and expiry tests passed on the integrated tree.
One 1-vCPU KVM smoke with a 25-second readiness limit, input exercise, and the
private Chrome launch harness passed. The smoke did not deliberately trigger a
parked fork-inheritance request or a contended runtime RPC launch. No full PR
seal or multi-vCPU run was performed.

## Ring 3 event integration (2026-11-30, uncommitted on `master`)

The six `gpt-6.1-terra` lanes returned partial changes, reviewed and integrated
from `/home/hongii2/worktrees/rustos/ring3-events.hVVo5w/` (base `ae89f962`).
Connected: authenticated any-owner endpoint publication for pagerd's VFS warm
worker and uiserver's inputd pointer-surface handshake; exact held transaction
replies for uiserver/sessiond; storaged single-ticket completion predicate;
receive-wait invalidation for the net transport lease. Also preserved original
app-buffer request identity through retirement, bounded the asset failure retry
budget and tested the broker half of the input reverse eventfd route.

Still open: rootd/runtimed process exit and memory pressure wakes; initd
lease/update publication; block readiness and the pump ticket set; VFS volume
availability for UI startup; GPU fences/app-buffer completion; netd's combined
wait and explicit legacy admission; input aperture publication and credits;
loader/procd admission, and launch capacity. The owner docs
([P1](polling-p1.md), [P2](polling-p2.md), [P3](polling-p3.md)) describe the
missing producers. Do not treat those timers as removed. VFS inotify cannot
supply the missing volume-ready edge: the KVM acceptance selector is written to
the private disk before boot, not created through guest VFS.

Evidence: `cargo xtask check`, `cargo xtask formal-contracts check`, and 1,488
integrated host tests passed (plus a focused rerun of the 10 uiserver launch
tests with new wire/backoff assertions). One 1-vCPU KVM smoke with a 25-second
readiness limit passed with `--exercise-input` and `--launch-desktop chrome.desktop`.
The guest showed inputd applying the pointer surface and pagerd warming its
library cache. The smoke's Chrome launch used the private harness, not the
parked runtime RPC path. Pagerd's standalone host test binary did not link;
no full PR seal, multi-vCPU run, or performance measurement was done.

## Claude round-two recovery (2026-11-30, branch `formal/ring-proof-lanes`)

Recovered the interrupted round from Claude session `b193099a-b8b2-4470-b895-4b8b3cdfa4e7`.
The original checkout was dirty and remains uncommitted. The ps2 and p2 lanes
completed in isolated worktrees. MM2 timed out during hand-back; its ten
saved files and evidence were reviewed and integrated without rerunning the
worker. Formal source and mutation anchors now follow the extracted real
scheduler, heap and wait code.
See [ring proofs](ring-proofs.md) for coverage and [supervisors](polling-p1.md),
[storage/runtime](polling-p2.md) and [UI/network/input](polling-p3.md) for retained
producer gaps. The timeout ratchet dropped from 211 to 113 untagged source
sites; that is not a tally of remaining polls.

New integration fixes include pre-CAS frame binding for both blocked-return
paths, stale vfork completion isolation, a last-chunk futex race, an
already-retired GPU epoch's speculative claim count, and preserving a pending
GPU drain until admitted claims release. Both Linux relay directions now pair
SeqCst fences with the RustOS network arm/recheck model. The IPC saturation witness rejected
same-generation retirement in an isolated copy with a fresh Cargo target.
Services' host tests cover ordinary and boundary paths; KVM and the full PR
seal must be checked on the integrated tree, not inferred from lane logs.

## Ring proof lane: Kani + loom + shuttle (2026-11-30, branch `formal/ring-proof-lanes`)

New lane `ring-proofs` (`formal/ring-proofs.tsv`, `formal/ring-proof-kernel/`,
`formal/run-ring-proofs.sh`, contract `docs/ai/ring-proofs.md`), wired into
`verify-all.sh`; about 100 s locally. It runs the real production files (copied
by `build.rs` with registered exact-text rules), not mirrors: Ring 3 `Gate`,
slot pool, `ClassLimit`, snapshot admission/signal, snapshot sessions; Ring 0
`EndpointObject` (lanes, receiver claim), `kmem_charge`. 17 Kani harnesses, 10
loom+shuttle tests (+1 shuttle-only), 4 exhaustive tests; 11 sources incl. vfsd
`bulk_plan`/`locks`, kernel `transport_lifecycle`/`charge`; mutations (dropped wake, `>=`->`>`,
burst bound, claim filter) are caught. To make files provable I extracted
`slot_pool.rs`, `class_limit.rs` (svc-runtime) and `snapshot_signal.rs` (vfsd)
from `completion_wait.rs`, `admission.rs` and vfsd `lib.rs`; behavior unchanged,
tests moved with the code, source-conformance and mutation rows repointed.
Findings: five production defects fixed (details in ring-proofs.md): `transport_lifecycle.rs` claim-vs-drain,
netd `run_serialized_passes` and `ProcessStateLock` store-buffering (Acquire/Release -> SeqCst, loom found them), `reply_publication` stale clear
(generation race, shuttle/loom/exhaustive), `irq_pool` `pop_free` data race (code reading). Four parallel lanes (ps, mm, ipc, r3, registry parts in
`formal/ring-proofs.d/`) then extended the lane to 36 sources / 116 proofs (34 Kani, 56 loom+shuttle, 26 exhaustive). Tool defects found: Kani
0.67 `compare_exchange` returns `Ok` when the word differs (stubbed in
`libs/rustos-kani-stubs`); CBMC cannot take the real `VecDeque` endpoint queues
(>9 GB, killed), so those use exhaustive enumeration. Not done: the kernel
crates themselves are not `cargo kani` targets (x86_64/kernel-hal do not build
on Kani's toolchain); `CompletionPacer`, loaderd, storaged read engine, `slow_lane`,
kernel `phys/*`, VMA races, `dvm_ring`/`dvm_network` have no proof yet; the lane has
no result cache. PR gate: `formal/verify-all.sh --profile pr` passed and sealed
(2026-11-30, 225 s, final tree). Getting there: the lanes' code moves left stale
formal anchors (triangle, SMP source contracts, performance contract, mutation
rows, system flows, witness test paths `frame_capability::registry::tests::`);
all repointed, `formal-contracts.generated.md` regenerated. The PR profile then
ran two mutants that had no killing witness, both pre-existing gaps exposed by
touching the source: `reschedule-generation-match` (CAS-loss arm only reachable
in a race; now `settle_admission` + `a_lost_admission_race_accepts_only_the_same_generation`)
and `ipc-fast-frame-rollback-restores-front` (withdrawn-receiver branch; new
`fast_call_rollback_restores_exact_front_waiter_and_custody_after_withdrawal`).
Not run: KVM smoke, `cargo xtask check`; the netd and `ProcessStateLock`
store-buffering fixes have no x86 reproduction. The mutation lane copies the
tree to `/tmp` (tmpfs, 16 GB): it fails with "Disk quota exceeded" when
`/tmp` holds other build output; `cargo xtask clean --stale 7 --scratch`
reclaimed 48 GB of `target/`+`build/` residue.

## Ring 3 Phase 3 remaining paths (2026-11-30)

Converted: vfsd storage owner (1 ms sleep loop -> futex `storage_gate::Gate`),
vfsd snapshot worker idle wait (1 ms -> next lease end, <= 250 ms backstop).
Fixed a regression from the previous entry: `CompletionWait` lacked `Drop` and
leaked a slot per request (pool of 32 exhausted, silent fall back to 5 ms);
unit-tested now. Not converted, with reasons, in the plan's "Third step":
syscalld file-map (no poll exists), procd inheritance (kernel `call_until_accepted`
retry; needs a kernel waiter primitive), initd 10 ms endpoint poll, storaged
device polls, vfsd bulk helper parks. Tests: user-abi, svc-runtime, vfsd,
loaderd, syscalld, storaged pass; procd (193) and rootd (29) pass only with
`--features procd/host-test,rootd/host-test`. Without it the host test binary
runs the freestanding `_start` and SIGSEGVs at startup; that is the intended
build split, not a defect (an earlier note here called it pre-existing breakage).
Unverified: >32 execs in one boot on KVM (smoke boots do 16), 8 vCPU, vfsd
contention under load beyond boot.

## Ring 3 Phase 3 loader path event-driven (2026-11-30)

`CompletionPacer` (svc-runtime) replaces the fixed sleep in `loader_client::call`
and `snapshot_client::open`: park on vfsd's notification, read once, park again,
backstop `COMPLETION_WAIT_BACKSTOP_MS` = 250 ms with lost-wake counting (three
misses degrade new pacers to the 5 ms cadence). Measured on KVM Chrome (16/4/16
vCPU): `loaderd: staging polls=32 pending_polls=0` - two POLLs per exec, none
empty. Not converted: `begin_work` capacity-busy retry, vfsd storage wait,
syscalld file-map worker wait, procd inheritance wait, vfsd worker 1 ms futex
backstop. Unverified: behavior when vfsd restarts mid-job (grant is per service,
so it should survive; not exercised), and 8 vCPU.

## Ring 3 Phase 3 first edge: notify grant (2026-11-30)

Implemented: `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW` (owner names a *service*
whose owner may notify its endpoint), `rustos_svc_runtime::completion_wait`
(32-slot pool of private wait endpoints), vfsd notifies the requester's endpoint
after publishing a snapshot job's terminal state, loader request ABI v6
(`completion_endpoint`), loader client and loaderd `snapshot_client::open` wait
on the pool instead of sleeping. Verified: unit tests, `cargo xtask check`,
KVM Chrome boots 4 vCPU x1 and 16 vCPU x12 (vfsd logs `snapshot completion
notify first ok`); `cargo test -p rootd` needs `--features rootd/host-test` (without it the binary
runs its freestanding entry and SIGSEGVs; I first mis-recorded this as breakage).

Update: empty polls on the loader path are now zero (see the next entry). Earlier
state: the client kept a 5 ms cadence. One 16 vCPU boot (1 of 13) failed
early: netd could not map `libc.so.6` after pid 22 logged `mm-broker-refused
arg1=0xe` (EFAULT) and `library-bind-mismatch`; not reproduced in 12 more
boots and no link to this change was found, so it is unattributed (log:
scratchpad `runs/p02dc1.txt`). Next edge: typed "next event" in the pending
reply and loaderd notifying the client on its own stage changes.

## Ring 3 redesign status (2026-11-29, branch ring3/phase-k-receiver-claim)

Done and verified (tests, `cargo xtask check`, Chrome KVM boots at 4/16 vCPU,
0 long-blocked): Phase K1/K2 receiver claim protocol (reserve/commit/abort,
Drop aborts, front-only fast eligibility; commit 95442874) and Phase 0/2
occupancy counters plus requester end on storaged INFO/FLUSH/bulk write
(commit 110a3eb7).

NOT done (see `docs/ai/performance/ring3-redesign-plan.md`): K3 formal witness,
K4 audit write-up, K5 spin bound and `monotonic_nanos` degrade, K6; Phase 0
request-id join and vfsd/storaged counters plus the 4/8/16-vCPU matrix that
would attribute clone EAGAIN, errno=110 and netd late replies; Phase 2
residuals; Phases 3-7, R and 8. Phase 3 needs a decision: `notify_endpoint` is
owner-process only, so event-driven completion needs either a cross-service
notify-grant primitive or a long-poll design. The 223 untagged timing sites are
unchanged. No multi-vCPU PR-gate evidence for the Phase 0/2 batch yet.

## Stranded paired receiver (2026-11-29)

- Symptom: 16-vCPU Chrome stalled on a Ring 3 service (procd, once vfsd) with
  every later call to its endpoint timing out (5 s / 30 s IPC deadlines).
  Evidence: endpoint wake history (`WakeHistory`, `kernel-scheduler-long-blocked-history-*`)
  showed `R`egister, `E`nqueue pop, `e` refusal, then `D`: the popped receiver
  held `(RECEIVE, endpoint)` but was neither armed, blocked nor runnable, in the
  owner state `Paired` (inactive member of a per-CPU paired descriptor).
- Cause: `receive_phase_on_endpoint` accepted only armed/blocked receivers, so
  `recover_unwoken_receiver` / `restore_refused_receiver` dropped a refused
  receiver. The pair then dissolved into a committed block outside the endpoint
  waiter list, and nothing could reach it.
- Fix: a receiver in `Paired` with the receive reason counts as still waiting,
  so the waiter entry is restored; the refused wake of a paired task is queued
  by `wake_retry` for the owning CPU. Expected paired refusals no longer emit
  `ipc-unwoken-receiver-wake-refused`.
- Evidence: 16-vCPU Chrome, 8 runs before the fix 7 stalled (`long-blocked`
  rows); 8 runs after the fix 0 stalled, `wayland_windows=2` in every run.
- Open: `thread-publication-refused` reason 4 (`MembershipGrant`) seen 0-3
  times per run, clone EAGAIN origin unconfirmed; one DVM display fence
  `errno=110` under host compile load, not reproduced; netd late-reply
  rejections stay a design question (1 ms poll deadlines).

## Ring 3 structural follow-up — first integrated batch (2026-11-29)

- [Audit and acceptance plan](performance/ring3-structure-audit.md) covers 14
  services and the manual 16-vCPU Chrome `openat`/`EBUSY` failure. Archived
  evidence: `build/ring3-structure-audit/interactive-16v.*.log`; no exact VFS
  producing branch was present in that trace.
- `openai-codex/gpt-6.1-terra` workflow `bc4db0fa-410b-4bd9-9883-8105dbe9a85d`
  finished five segregated worktrees plus review. Paths remain at
  `/home/hongii2/worktrees/rustos/ring3-structure.HqpcWh/`. Reviewed actual
  diffs and integrated storage, execution, supervisors and realtime partials.
  Do not apply the launch worktree as-is: an Unknown result could permanently
  block clicks without showing the outcome or retaining the transaction for
  query. The review did not sign off on the all-service conversion.
- Parent changes: rootd retains endpoint/lease/checkpoint state. One reusable
  worker owns only the loader call, private mailbox publishes the terminal
  result once, endpoint notification is wake-only. Dropped raw state handoff,
  self-RPC and yield join. Vfsd no longer resubmits a write after ambiguous
  transport failure, even if storaged's endpoint changes at the same media
  generation. Uncertain open billing/cancel now stays a timeout and logs
  the operation ID; open custody across cancellation/restart is not closed.
- `cargo xtask check`, 1,200 focused host tests, formal preflight 23/23 and
  changed rootd TLC (17 distinct states) passed. Signed Chrome smoke on 8 vCPU
  reached `rootd: initd activated` but failed `wayland_windows=2` (exit 1);
  Chrome PID 232 had five logged 30 s IPC timeouts, without provider identity.
  Failure snapshot was partial (IPC diagnostic row budget exceeded). On the
  same signed image, 16 vCPU passed with input exercise, verified 1648×1164
  Chrome pixels, 15 s hold, final acceptance and exit 0. Artifacts are under
  `build/ring3-structure-audit/`. No matched manual/load or PR formal seal.
- Next: exact VFS open settlement and storaged control lane; pinned MM prepare
  without waiting fallback, reusable procd/syscalld executors and exact loader
  completion; connect runtime intent/PID incarnation/exit/first-buffer/UI;
  initd/rootd lease/update watches, one owner per session startup policy and
  remaining UI/data-plane isolation. No commit or push for this batch.

## Ring 3 IPC integration: P/R/M/W/E and endpoint notification (2026-11-29)

- Current contracts: [service concurrency](service-concurrency-contract.md),
  [errno decisions and regressions](abi/ipc-errno-audit.md), and
  [remaining IPC work](performance/ring3-ipc-audit.md). Procd detaches bounded
  slow fork/exec; runtimed shares one bounded wait across IPC, accept and local
  progress, including off-loop terminate. The endpoint notification is
  owner-only and coalesced, carries no payload or reply, and cannot hide queued
  requests. The pinned Wayland backend is under `vendor/wayland-backend/`.
- File-backed mmap detaches from the policy receiver; ELF `PT_INTERP` storage
  waits moved into prepare. Existing absolute deadlines now use `at(...)`.
  Repeated mmap eviction can still use a waiting commit on the worker; PE
  dependencies and legacy loader snapshot paths remain blocking. Ticket POLL
  backoff is bounded by the original deadline but is not completion-driven.
- Native `kill(pid <= 0)` still returns `ENOSYS` (including Chrome's group
  signal). Implement group identity, selection and authorization as a feature;
  keep selection and authorization with Ring 3 policy owners; do not translate
  group signals into single-process requests or fake success.
- Logs: `build/ring3-final/`. `cargo xtask check` and the 18-package host
  suite passed (2,409 passed, three ignored); the final ingress errno edit
  also passed all seven `runtimed` ingress tests. Single-model PR TLC for
  `EndpointReceiverWakeup` passed (359,680 generated / 59,472 distinct /
  depth 21); this is not a PR seal by itself. The first full TLC attempt hit
  the 120 s profile wall cap while refreshing expired model caches; the retry
  passed all 33 PR models. That gate still failed source conformance (old
  pager witness name) and implementation mutation (four IPC witnesses plus a
  stale runtimed test path). After repairing the witnesses, final PR gate
  `formal-pr-postrepair.log` sealed the exact tree (45 artifacts, 1,587
  source-conformance witnesses, 251/251 selected mutants, 0 warnings in
  that lane). `check-postrepair.log` and all 29 procd tests passed. The
  focused post-errno suite passed 575 compat, 109 IPC runtime and 179
  runtimed tests.
- Two 8-vCPU Chrome smoke boots of the same signed image ended with one
  Wayland window, not two (exit 1); DVM and input readiness passed. Chrome
  PID 233 hit a 5 s IPC deadline; the second run also logged crashpad
  `sigaction` timeouts. The original records did not identify the exact op;
  compat now logs failed procd calls with op/PID/TID. Do not treat this as a
  fixed regression until guest acceptance passes. Logs and complete failure
  snapshots are in `build/ring3-final/`. A third instrumented boot also failed
  (one Wayland window, partial snapshot: IPC diagnostic row budget exceeded),
  without a failed-procd line. Separately fixed a proved unstaffed SLOW queue
  case: if first executor spawn fails, procd reclaims and refuses only jobs
  that have not been taken, rather than waiting for another request. A
  1-vCPU control using the prior instrumented image passed; the signed
  post-repair 8-vCPU image passed (`kvm-chrome-postrepair.log`, input exercise,
  both lifecycle-map markers, 1648×1164 Chrome pixel proof, 20 s hold, exit 0).
  The test started before the concurrent PR seal completed; the seal now
  matches the same source digest. Neither pass establishes the timeout's
  root cause or a reliability rate. The instrumented SMP failure also
  showed a syscalld thread-publication `EAGAIN` and transient MM policy
  refusals; no causal chain to the missing Chrome window was proven.
- No matched loaded Chrome input latency comparison or formal claim about
  physical scanout. Previous smoke/pressure evidence below predates this batch.

## Ring 3 IPC static audit (2026-11-29)

- [Audit and remaining work](performance/ring3-ipc-audit.md) covers direct
  service calls and indirect syscall/ioctl hops. This batch removed or isolated
  work on activation, lifecycle drains, signal selection, input, VFS replay
  ACKs, delegated device policy, and Wayland dispatch. No policy moved to
  Ring 0. Logs are under `build/ring3-ipc-audit/`.
- `cargo xtask check`, 1,686 targeted tests (two ignored), zero-trust boundary
  checks, and performance source checks passed. Updated the independent
  range-rewrite witness to inspect the policy-aware implementation and its
  strict caller, not the old body location.
- First 8-vCPU Chrome candidate timed out before producing the second
  Wayland window. Multiple Chrome helper and other caller reply deadlines
  expired around 8.69 s of guest uptime; `sigaction` and `pthread_sigmask`
  are two confirmed affected operations. The log does not establish why
  procd was late. Three subsequent builds passed Chrome pixel acceptance,
  both lifecycle-map markers and a 25 s hold with input exercise enabled.
  The latest was `kvm-chrome-final.log` (exit 0, 8 vCPU, 1648×1164).
  Do not infer a timeout fix from successful retries.
- Separate 8-vCPU UI run at 50% host CPU pressure failed `input=false`
  despite no input drops/errors/slow reads in its profile windows. It
  reported event gaps up to 79 ms and nonzero outstanding cursor/present
  observations; that check cannot distinguish cadence wait from the time
  the updated cursor became visible. Other readiness components passed.
  No matched loaded Chrome latency data or PR formal seal.

## Chrome Ring3 IPC latency (2026-11-29)

- Archived the 16-vCPU interactive `asdf` run and follow-up KVM samples under
  `build/chrome-ipc-diagnosis/`. Bound endpoints to their exact registrations:
  after Chrome launch, `syscalld` (65665) logged 47, 44 and 14 ms total,
  and `procd` (65857) logged nine calls at 10–37 ms. `netd`'s 205 ms sample
  preceded Chrome launch; do not attribute it to the search. The slow logger
  is rate-limited and has no caller/op fields. Timeout samples are sparse;
  14 visible misses (1 ms deadlines) are not an exact count or proof of the
  provider. PID 217 did record an exact receiver-wake refusal naming syscalld
  (endpoint 65665, TID 22); the snapshot does not establish a lost wake or its
  latency on any particular key.
- Diagnostic gap: `call_linux_syscall_endpoint` assigns `send_ticks =
  reply_ticks`; the `linux-syscall` slow log's `send_ms` is **the whole call**,
  not a measured transmit phase. `service` can also report a rendezvous total
  under `wait_ms`. Do not use either field to prove queueing or handler time.
  Splitting request/receive/reply/return with Chrome PID/TID and the operation
  is the next diagnostic batch; a timestamp without request identity is not
  sufficient to join this to an input event.
- Signed stock image KVM smoke, 8 vCPU / 6 GiB, standalone IPC benchmark,
  20,000 `getuid -> syscalld` RTTs per run: idle `idle-retry` p50/p99/max
  5.81/14.40/511.51 µs, pressure50 4.04/13.49/265.45 µs. Both emitted the
  final KVM acceptance line and exited 0. The first idle boot hit a DVM
  display hard watchdog before the benchmark (exit 1). No pressure effect is
  claimed from these single observations. In the 16-vCPU interactive log the
  startup IPC benchmark ran **before** Chrome launch (p50/p99/max
  4.15/15.26/723.33 µs); it was not measured concurrently with search.

## Chrome default V8 JIT (2026-11-29)

- Local and remote `master` agreed at `239931e3` (PR #11). `1abc94f2`
  already dropped `--js-flags=--jitless` from the Chrome launcher. The first
  signed boot build stopped before KVM: the deferred MM retirement view did
  not initialize the new `exec_memory_policy` field. It now leaves the field
  unbound because the view only walks ownership, and `cargo xtask check` passed.
- The first boot then reached the DVM but repeatedly failed `uiserver`'s
  display-policy endpoint registration with `EPERM`. The authenticated runtime
  launch was placed in a JIT-capable Job, which cannot own a named service.
  Loaderd now creates a strict W^X child for the exact UI service image before
  spawn, retaining the same Job ancestry, quotas and cleanup path.
- The next 1-vCPU boot reached UI readiness and launched Chrome, but the
  zygote re-exec received `EAGAIN` at loader stage begin and Chrome exited
  with `Cannot communicate with zygote`. The loader client now retries only
  an exact empty begin refusal, with bounded backoff and no deadline renewal;
  ambiguous transport failures and terminal polls are not retried.
- Local-only fixtures and logs are in `build/chrome-jit-kvm/`. The test changes
  the Chrome startup URL to a local page and changes the window title only
  after checking JavaScript and WebAssembly execution. QEMU slirp ran with
  `restrict=on`. The 6 GiB, 8-vCPU (`default-8v-1795927345`) and 1-vCPU
  (`default-1v-1795927422`) runs passed with no V8 flags: exact title
  `Chrome JIT WASM PASS 1250825000`, a nonblank 1712×1248 Wayland buffer,
  30 s hold and KVM exit 0. The renderer result hashes were stable after the
  initial transition; this is not proof of sustained animation.
- The earlier 1-vCPU candidate (`default-1v-1795927157`) hit a separate storage
  IPC timeout while eagerly mapping `libhogweed.so.6` and exited; the same
  signed image passed the retry. One failure and one successful retry do not
  establish a 1-vCPU reliability rate or the storage timeout's root cause.
- Neither `--jitless` control reached the local page. `jitless-8v-1795927497`
  hit 30 s service IPC deadlines and then `#BP`; `jitless-8v-1795927714` saw
  `mmap` return `EFAULT` for a `libglib-2.0.so.0` segment in a re-exec and the
  browser exited before rendering. These two failure signatures do not isolate
  a cause or establish a matched JIT/jitless comparison.
- The unchanged `about:blank` launcher also passed (`stock-8v-1795927615`):
  Chrome pixels, 30 s hold, KVM exit 0. The local manifest and signed image
  were restored to that launcher after the control. Workspace check and 2,318
  tests across MM, PS, compat, user ABI, loaderd and service runtime passed.
  No PR seal, browser sandbox, Chrome GPU acceleration, WAN or soak result.

## Uiserver 1 ms CPU tail (2026-11-29)

- Keep this criterion distinct from DVM completion: it is the admitted
  submit attempt's UI-thread CPU time after the existing cadence/slot gate.
  Signed 8-vCPU `core_gui` candidate: 8 ordinary runs × 128 samples (4 at
  50% host pressure) had worst p99 0.389 ms and raw max 0.530 ms. The ninth
  run aligned with the minute boundary: clock patch 0.783 ms, but a late
  shell window triggered a structural rebuild at `id=0`, CPU 11.253 ms,
  uploading 8,387,456 pixels. All 1,152 samples counted; one above 1 ms.
  Worst per-run p99 0.783 ms, raw max 11.253 ms (target not met).
  End-to-end max 44.708 ms. Next: preserve live atlas placements across
  new windows and update only their changed occlusion/texture regions.
- Retained cursor raster support, integer-scaled Wayland damage, terminal
  caret and desktop clock no longer force large copies on those paths.
  The benchmark reports the exact CPU p99/max threshold independently from
  the legacy tail-ratio gate. Workspace check, 356 UI unit tests and two
  xtask GUI collector tests passed.
- [Raw table and provenance](../benchmarks/core-paths-progress.md);
  logs/images under `build/uiserver-fast/`. No hard deadline, PR seal,
  Chrome or physical scanout verification. Earlier rejected clock candidate
  boot (`core_gui-vcpu-8-1795878807019845716`) saw IPC timeouts and a fatal
  SIGPIPE registration assertion before receipts; do not infer a cause from
  that boot, whose source also changed before the collector finalized.

## Uiserver CPU work versus pre-submit wait (2026-11-28)

- `core_gui` v2 stamps the admitted submit attempt (after the frame/slot
  gate), scene preparation, atlas copy, ioctl return and UI thread CPU
  delta. No scheduling, admission or compositor policy was changed.
- Two 8-vCPU resource-unpressured runs placed 84–88% of median per-frame
  pre-submit fraction before the successful work began; admitted UI thread
  CPU was p50 1.05–1.38 ms / p99 4.01–4.52 ms. A 50%-pressure retry passed
  (CPU p99 6.04 ms); the first attempt lost inputd's policy lease after netd
  session timeouts and produced no accepted batch. Details and nested KWin
  host reference: [core GUI v2](../benchmarks/core-paths-progress.md).

## Uiserver core GUI baseline (2026-11-28)

- Fixed the host collector's stale one-anchor assumption: it now binds exactly
  the isolated app's CPUID, ALU and atomic rows to the shared sample counts.
  Workspace check, 2 GUI collector tests and 25 ipcbench tests passed.
- Two runs each at 1/8 vCPU and a supplemental 8-vCPU 50%-host-load run
  collected and validated 128 frames each. [Distributions and provenance](../benchmarks/core-paths-progress.md#core_gui-재수집-2026-11-28-154a4296--호출기-수정).
  All four ordinary runs missed the total tail-ratio goal. No change to the
  compositor or DVM; split submit eligibility wait from CPU work next, then
  use a repeatable Chrome workload before attributing its stalls.

## Background debugcon and boot log volume (2026-11-28)

- Kept QEMU debugcon (`0xe9`) and the evidence format. After the scheduler
  starts the dedicated fair debugcon worker, normal producers enqueue into
  bounded per-CPU slots and the worker batches writes with IRQs enabled.
  Early output and terminal crash evidence keep their direct path. Required
  milestones have reserved slots and an explicit loss marker that fails KVM.
- Default output samples successful process transitions, keeps per-file boot
  load detail in the milestone history unless boot tracing is enabled, and
  avoids duplicate `uiserver` readiness/GPU activation messages.
- The first 48-general-slot experiment overflowed on one vCPU. The shipping
  layout is 512 BSP/256 AP slots, 32 per CPU reserved, in `.bss`. Ignored
  evidence: `build/async-log/` (iterations) and `build/async-log-bsp/` (final).
- A pre-final 16-vCPU/50%-pressure run had zero debugcon losses but timed out
  after Linux DVM recorded `SIGXCPU RLIMIT_RTTIME` in its GPU display relay;
  `build/async-log/pair-v16-p50-1-candidate.*` and
  `build/kvm/debugcon-history/1795873799104-90637.dvm.txt`. The DVM image and
  relay policy were not changed (outside this logging-only request).
- Debug, executive, UI readiness and host-loss tests passed; the formal
  registry check and 845 selected native witnesses passed before the final
  BSP capacity change. Workspace check, 35 debug tests and the signed build
  passed after that change.
- Final 16-vCPU idle A/B (three pairs, six passes): host time after both
  guests spawned to Wayclick's first frame went 3,928 → 2,932 ms (median);
  UI settlement 3,469 → 2,780 ms. Debugcon lines before the guest first-frame
  milestone went 968 → 751 (median; bytes 211,010 → 144,183).
- Final 16-vCPU/50%-pressure candidate passed 3/3; control passed 2/3 and
  timed out once waiting for Wayclick after GPU/UI readiness. No loaded A/B
  median is published. The control-only failure's optional CPU snapshot was
  partial (alternate signed control disk versus current staged ELF symbols),
  so it does not explain the Wayclick timeout.
- Final 1-vCPU idle smoke passed 2/2 with the background-writer and full UI
  readiness markers. Guest first frames were 1,552 and 8,141 ms: the slow
  run's display milestone was at 7,241 ms. Neither is a UP speed baseline.
  All eight final candidate boots reported zero debugcon discard/overflow
  counters. No new transport, full PR seal, or physical test.

## Boot critical-path optimization (2026-11-28)

- Control and candidate were signed from the same checkout, including the
  pre-existing IPC/scheduler work. Private artifacts and measurements live in
  `build/boot-speed/`.
- The 81,920-slot immutable frame-source table is now zero-filled `.bss`;
  the signed kernel ELF shrank from 26,402,928 to 18,537,632 bytes and the
  writable load segment's memory size is unchanged. Cold reclaim remains
  bound to the kernel's release routine.
- Detailed per-AP INIT/SIPI/Rust-entry/TSC timings stay in the milestone ring
  and only reach debugcon with boot tracing enabled. The required AP lifecycle
  and boot acceptance records, waits, checks and image signature are unchanged.
- Workspace check, formal contract registry check, frame-source native tests
  (10), debug native tests (18), `FrameSourceLifecycle` TLC and signed build
  passed. The additional 1-vCPU smoke required `uiserver` readiness and mapped
  45 shared library frames, with private COW, fork, EOF-zero and exit cleanup.
- Signed A/B images alternated in three pairs per row (24/24 smoke passes,
  same verified Linux DVM with GUI/network/block shared-memory transports).
  Host times start after both QEMU processes exist, excluding image/layout
  preparation. First frame is `product-first-frame` from Wayclick; UI ready
  is the separate `uiserver` settlement marker, not required by base smoke.
  The 1-vCPU runs sometimes stopped at the first-frame gate before settlement,
  so no aggregate settled time is reported there.

  | vCPUs / host load | Host time to first frame, ms (median) | Host time to UI ready, ms (median) |
  | --- | ---: | ---: |
  | 16 / idle | 4,631 → 3,806 | 4,147 → 3,317 |
  | 16 / 50% | 5,412 → 4,716 | 5,082 → 4,119 |
  | 1 / idle | 4,300 → 4,213 | not measured across all runs |
  | 1 / 50% | 5,532 → 5,248 | not measured across all runs |

- Guest AP startup (`smp-bringup-begin` to clocksource selection) at 16 vCPUs
  took 524 → 136 ms idle and 631 → 188 ms loaded (medians). The win is much
  smaller on one vCPU. Physical hardware, cold-cache boot, and the full PR
  gate were not checked.

## IPC L1–L3 & Queued Q0–Q4 optimization completion (2026-11-28)

- Executed [ipc-l1-l3-plan.md](performance/ipc-l1-l3-plan.md) (`B0`, `L1`, `L2`, `L3a`, `L3b`) and [ipc-queued-tail-plan.md](performance/ipc-queued-tail-plan.md) (`Q0–Q4`, `T0–T3`) end-to-end.
- **L1–L3 changes:** Added objectless 256-slot virtual rendezvous (`kernel/ipc-runtime/src/ipc/virtual_rendezvous.rs`, `formal/ipc-register-rendezvous/IpcRegisterRendezvous.tla`), per-CPU `RunOwnerState::Paired` custody (`kernel/ps/src/multitask/scheduler/pair.rs`, `ownership.rs`, `cpu_local.rs`, `formal/scheduler-owner-word/SchedulerOwnerWord.tla`), `DirectSwitchResult` skipping 54-qword synthetic `SavedContext` zeroing on fast switches (`kernel-lowlevel`, `kernel-hal/src/interrupt_stubs.rs`, `kernel-ps/src/multitask/irq.rs`), IRQ-check & `SleepWaiter` buffer optimizations (`rtc.rs`, `current.rs`), and direct `take_inline_reply::<16>` completion (`ipc_ops.rs`, `registers.rs`).
- **Queued & tail changes:** Moved `EndpointPayload` ownership without redundant kernel copies, added inline short-message storage and Q0/T0–T3 diagnostics & fixes (`ipcbench` probes & `SeqRing`).
- **Latent ABI bug fixed (`int_args.rs`, `linux.rs`, `dispatch_ext.rs`):** Replaced in-place `normalize_linux_int_fd_args(frame)` with read-only `canonical_linux_args(frame) -> [u64; 6]` so Linux x86-64 caller-preserved registers (`r9` across `SYS_futex` under host CPU load) are not upper-32-bit truncated across `sysretq`.
- **Shipping KVM measurements (`tsc_khz ≈ 3991 MHz`, 20k samples):**
  - Register IPC 1-vCPU idle (`final-vcpu1-reg-B.txt`): `min=4,200 (1,052 ns) / p50=4,320 (1,082 ns)` vs `5,200 / 5,640` baseline (`-23.4%` p50, `mean=4,576`, `>1M=0`).
  - Register IPC 8-vCPU idle (`final-vcpu8-idle-reg-B.txt`): `min=4,280 / p50=4,400 / p99=6,720 / mean=4,595` (`>1M=0`).
  - Register IPC under 50%/100% host CPU load: 1-vCPU `p50=8,240 / 8,040`; 8-vCPU `p50=7,520 / 8,200` (all PASS).
  - Queued IPC (`ipc_rt_intra_process_queued_reply_recv`): 1-vCPU `p50 24,240 -> 10,320` (`-57.4%`, `min=9,720`), 8-vCPU `min=9,400 / p50=10,160 / >1M=0`.
  - Q0 matrix 1-vCPU: `0fd_16b p50 24,360 -> 10,520`, `reg_16b 7,560 -> 6,680`, `fd_16b 48,120 -> 45,560`, `256b 43,080 -> 41,040`, `32k 53,120 -> 48,200`, `backlog 44,680 -> 42,840`.
- **Formal:** Registered `ipc-register-rendezvous/IpcRegisterRendezvous` across `contracts.toml`, `model-bindings.tsv`, `CONFORMANCE.md`, `models.md`, `COVERAGE.md`, `run-source-conformance.sh`, `rust-source-debt.tsv`; `formal-preflight.sh` 23/23 passed; crate unit suites passed.

## RustOS Internet transfer performance (2026-11-27, 1-vCPU KVM)

- Same IPv4 HTTP endpoint, one TCP connection per transfer, 1 KiB x5 and
  4 MiB x3 each direction; native Linux before/after and a Linux KVM guest
  on the same QEMU virtio-net/NAT are controls. Results and packet captures:
  `build/net-speed-bench/`. The private probe image does not ship.
- Baseline: 1 KiB Internet download median 1.415 s, upload 74.4 ms; 4 MiB
  0/3 in each direction. Software GRO produced oversized AF_PACKET frames;
  disabling it removed the ~1.3 s retransmit delay but not the bulk stalls.
  After TCP drain/fill started dirtying readiness generations, all bulk
  transfers completed. Short adaptive polling in both guests plus one
  ring's ingress budget raised idle 1-vCPU Internet bulk to 44.6–69.6 /
  79.6–93.5 Mbps (download/upload across session medians). Paired native
  Linux repeat: 183–186 / 99–106 Mbps. At 50% host CPU pressure RustOS
  delivered 40.0 / 80.6 Mbps. 2 and 4 vCPUs did not close the gap. Both
  shorter ACK delay and an extra yielded repoll were tried and reverted.
- `final-repeat/` has the timing profile; `sustained/` has the 16 MiB trial.
  RustOS completed local 16 MiB both ways at 69.4 / 109.0 Mbps and Internet
  upload at 99.1 Mbps (native 180.6 Mbps). Both clients received HTTP 403
  for 16 MiB Internet download; do not treat that as a transport failure.
- KVM accepted at exit 0. Netd native tests passed (126, 1 ignored), DVM
  relay selftest and artifact verification passed, and targeted ring TLC
  passed. The full PR gate and physical NIC line rate were not tested.
- Added an optional one-vector notification backend (`KVM_DVM_NETWORK_DOORBELL=1`)
  separate from the unchanged frame layout. Both interrupt directions were
  independently observed in KVM. The first MSI-X candidates delivered only
  ~33–38 Mbps WAN bulk. The old RustOS image with the same Linux relay
  was also slow. After changing the relay's volatile byte copies to aligned
  32-bit copies plus exact tails, matched runs (`notification-compare/`)
  delivered 87.7/77.9 Mbps with polling and 86.8/75.9 Mbps with MSI-X;
  local bulk was 102.8/112.2 and 108.2/101.7 Mbps, respectively. All KVM
  lanes passed. Keep polling as default: no repeatable Internet win or
  physical line-rate proof. No commit or push requested.

## Chrome load and input stalls (2026-11-27, static review only)

- User supplied a live-log analysis for Chrome searching `asdf` with 6 GiB
  assigned to QEMU, and authorized implementation plus one final publication.
  Base `4e13ed11` on `master`; the local clone has no original live log files.
  Reported evidence: frequent `phys-contig-scan`, netd reference ACK queue
  drops, input-to-present tails up to 7.06 s, repeated console-graph waits,
  and low output Hz despite about 1 ms GPU render/page-flip averages.
- Static-only validation remains in force: no compilation, tests, KVM,
  benchmarks or formal execution. Runtime improvements must not be claimed
  from these source changes. Numeric evidence above is user-supplied.
- Physical allocation now maintains an exact hierarchy of non-full used
  bitmap words, including initialization, allocation, cache custody and free.
  Finding the next candidate word reads at most seven index words and two
  used words at the supported maximum memory size; this is not a constant
  bound for a complete arbitrary contiguous allocation. Required contiguous
  allocation still searches for a real run. Existing bounded 2 MiB/64 KiB
  anonymous probes and 4 KiB fallback remain intact. Optional fault-around
  neighbours use one user-frame batch with coalesced zeroing, preserving the
  2,048-frame wired reserve for demand and required page tables. Refill finds
  empty reserve slots from ready-word complements instead of scanning slots.
- Scan diagnostics are accumulated under the allocator lock and emitted
  after a periodic try-lock snapshot has released both lock and IRQ masking.
  `phys-contig-scan` historically included independent/cache refill scans and
  counted skipped frame address distance, not actual bitmap loads. It now
  carries a coalesced maximum sample. The new per-kind scan totals/work and
  `phys-scan-word-work` separate qualifying calls, distances and search reads;
  old-versus-new log line counts alone are not a performance comparison.
- Netd socket publication reserves final-release custody before a descriptor
  can escape. Dup/fork/SCM_RIGHTS and epoll pins share local references; only
  final release queues CLOSE. The same fixed slot survives CLOSE, uncertain
  replies and exact ACK, with stable hash chains and a free list instead of
  fallible post-mutation queue admission or tombstone accumulation. A worker
  turn processes bounded closes and 32-entry ACK batches under one 100 ms
  deadline, rotating failed work with backoff. Exact provider epoch binding
  prevents cleanup from crossing to a replacement provider.
- IPC receive now identifies a live kernel task as `(0, nonzero exact TID)`;
  unavailable `(0,0)` is not a kernel principal. Netd previously rejected
  deferred cleanup's zero identity. Ordinary/register/handle receive, VFS
  maintenance stamps, vfsd and pagerd admission are reconciled. Netd permits
  the kernel identity only for CLOSE/ACK, scopes replay records and ACKs to
  the authenticated sender PID, reserves cleanup log capacity and retains
  results until exact ACK. NETD wire ABI is 10; mixed old/new service images
  are not compatible. The SCM_RIGHTS entry gate now admits InetSocket only
  with its existing attenuated TRANSFER right.
- A due User-class dispatch reservation precedes overdue System/spawn hints
  while retaining atomic activation, qualified synchronous handoff and
  bounded maintenance exceptions. Futex returns no longer execute unrelated
  provider cleanup; an existing pending-work hint only kicks the dedicated
  executors. No quantum, CPU affinity or GPU queue-depth change was made.
- Wayland completed partial snapshots release the UI's pixel Arc aliases
  before patching and restore every snapshot in the same UI turn, including
  failed or metadata-unchanged completions. External readers retain COW
  isolation. Sparse SHM reads skip substantial padding only for at most eight
  rows; dense/tall patches retain one bulk read. Runtime response framing is
  coalesced over the existing kernel-local AF_UNIX path, not a netd IPC path.
- The console's 40 ms graph wait already ran on a background worker; an
  unchanged deadline alone was not a blocked UI owner. It now re-arms without
  recollecting all state/sessions. Focus and running-set insertion/removal
  publish graph edges, initial stored/wire tokens both start at one, and
  metadata-only accepted refreshes wake the UI. Rootd session admission runs
  after suspended-PID/cancellation custody acknowledgement on the launch
  worker; refunds, deferred kills and reap run on the reaper worker. Failed
  worker creation no longer invokes their blocking receiver-side fallback.
  Bootstrap manifest reading remains synchronous; the runtime receiver still
  has other synchronous paths, including explicit terminate and client I/O.
- `input-to-present` is renamed `input-to-submit`: its endpoint is accepted
  display submission, not scanout completion or Chrome's key echo. Snapshot
  elapsed time now includes applying the completed patch. Pager library warm
  reads now use VFS ABI 5 rather than zero, which the provider rejected with
  EINVAL before reading a manifest.
- Diagnostic sink contention uses bounded eight-attempt acquisition and
  eight-record ready-bitmap draining. Deferred records retain custody and
  required reserve isolation; sink overflow counters remain visible. Sink
  guards release the lock before restoring interrupts. Recoverable user
  exception dumps retain exact markers/registers and eight recent records;
  kernel/fatal history remains full. Milestone `dropped` counts sink custody
  failure, not wrapping the recent-history ring. The supplied #BP count does
  not identify its originating RIP or establish its cause; traps are not
  suppressed and Chrome console warnings are not claimed resolved.
- Independent static cross-review covered frame ownership/CAS loss, reserve
  refill, sender attestation, socket publication rollback, local reference
  lifetime, epoch/replay custody, graph producers, UI snapshot restoration,
  scheduler reservation and diagnostic publication/IRQ ordering. Regression
  source cases and existing source-contract anchors were updated. Whitespace
  checks and changed Python/TOML/shell syntax parsing are the only executed
  checks; new Rust regressions remain uncompiled and unexecuted. The generated
  registry hash/counts were synchronized as text metadata, reproducing the
  unchanged pre-THP document byte-for-byte before applying current inputs;
  this also includes the preceding THP commit's two omitted source mappings.
  No new Chrome input
  latency, throughput, FPS, allocation time or formal proof result is claimed.

## SMP futex wake tail trace (2026-11-27)

- Follow-up: `build/smp-followup/detail2-join.log` joins slow user wakes by
  Linux TID and TSC to exact guest mailbox adoption and scheduler claim.
  Some wakes took about 4 ms to reach Local custody, others were adopted
  within µs and took ms to dispatch. The worst matched wake waited 14.97 ms
  after adoption. The sampled IPI is the most recent on that CPU at adoption,
  not a per-wake delivery acknowledgement. Temporary kernel stamps were removed.
- `dispatcher` now drains remote ingress even on an odd class epoch and
  retries an incomplete selection or refused claim up to four times on the
  original turn with fresh epochs. Added a native regression for odd-epoch
  mailbox adoption without a physical claim. `cargo xtask check`, 1,293 native
  tests (kernel-ps + ipcbench), and all 23 static preflight checks passed.
- Kernel-tracing-off KVM: the standard 8-vCPU `smp_balance_futex` p99 moved
  from 1.497 ms to 0.126 ms, p50 from 21.3 to 19.8 µs, and the tail ratio
  from 70.227 to 6.363 (still above the 1.5 gate; all eight APICs observed).
  In the separate diagnostic, 8 vCPUs measured 0.283–0.471 ms p99 (two runs;
  baseline 1.876 ms), 8 vCPUs at 50% host CPU pressure 0.475 ms (earlier
  2.331 ms), 1 vCPU 0.118 ms, and 16 vCPUs 0.174 ms. These are same-host
  probe results, not a Chrome or commercial SMP qualification. The 8-vCPU
  max remains about 4 ms in repeated eight-worker diagnostics. Next: join
  the residual mailbox edge/request/consumption sequence and admitted vs
  refused dispatch decisions; do not shorten the quantum speculatively.
- `smp_balance_futex_trace` is an opt-in ipcbench diagnostic. It timestamps
  wake return without changing the normal `core_scheduler` measurement.
- Eight workers, 2,048 wakes per arm: wake-to-worker p99 was 0.129 ms at
  1 vCPU, 1.700 ms at 8 vCPUs, and 2.331 ms at 8 vCPUs with 50% host CPU
  pressure. At 8 vCPUs without pressure, p99 through the waker return was
  26.8 µs and p99 after it was 1.696 ms; the largest total was 7.204 ms.
- Host `perf --switch-events` in the no-pressure 8-vCPU run captured no
  RustOS-vCPU involuntary preemption gap of 1 ms or longer. That rules out
  a single such host preemption as the whole longest delay, not all host
  effects. Guest mailbox arrival, runnable eligibility and dispatch have
  not yet been joined by exact task/time; no IPI loss or Chrome latency
  attribution is claimed. Evidence: `build/smp-wake-trace/`.

## Paging allocation, 2 MiB THP and SMP switching (2026-11-27, static review only)

- User authorized static review only and one final commit/push of the complete
  batch. Initial base `5cbc767c` on `master`; rebased onto `01600339` before
  publication, preserving its dispatcher retries and wake diagnostics. No
  compilation, tests, formal runs, KVM or performance measurements were
  performed for this batch.
- Implemented demand-time anonymous 2 MiB PMD publication with pagerd policy,
  bounded aligned allocation, batched 4 KiB ownership claims and a deposited
  split PT. Allocation-free demotion covers protection, partial unmap, remap
  and fork/COW; translation and retirement recognize huge leaves. Eligible
  private writable non-executable anonymous write faults fall back to the
  existing 64 KiB/4 KiB paths when the complete 2 MiB region is unavailable.
- Physical allocation now enumerates free bits per bitmap word, batches run
  ownership claims and avoids unnecessary remote-cache scans. Eager mapping
  reuses a prepared PT per 2 MiB region and publishes leaves with CAS. Pure
  absent-to-present mapping releases its mutation gate without a shootdown;
  replacement, demotion and reclamation retain their invalidation barriers.
- SMP hot paths avoid topology copies and empty-mailbox locked operations,
  reduce runqueue publication RMWs, isolate hot per-CPU state and reuse the
  IRQ-pinned CPU identity during return preparation. Request service now
  masks IRQs across CPU selection, invalidation and acknowledgement; the
  active-root/generation ordering handshake remains unchanged.
- Independent static cross-review covered ownership, failure rollback,
  huge-to-small conversion, PAT/permissions, fork/COW, retirement, IRQ/CPU
  ownership and source-contract anchors. `git diff --check`, Python syntax
  parsing and both changed TOML parses passed. New regression cases are
  source only; Rust compilation and all execution remain unverified.
- Updated pager, address-space and SMP owner contracts and registered the
  two new MM source files with the formal source map. No proof or measured
  speedup is claimed. First-touch 2 MiB zeroing and memory-use tradeoffs remain
  unmeasured; background collapse, compaction and huge COW are not implemented.

## Anonymous 64 KiB mTHP (prior committed batch)

- Eligible write first touches can allocate a contiguous 16-frame folio and
  publish it through a single prepared page table; the VMA permit and 4 KiB
  frame ownership rules are unchanged. See [pager policy and limits](pager/progress.md#45-fault-around-one-entry-a-run-of-pages).
- The existing independent-frame path remains the fallback. This does not
  enable 2 MiB PMD leaves, background collapse, or a new Linux madvise ABI.
- Verified: `cargo xtask check`, 733 MM/compat unit tests, 23 static formal
  preflight checks, and `anon_folio_lifecycle` (protection, COW, partial unmap)
  on KVM at 1 and 8 vCPUs. The KVM logs include folio installs.
- The 1-vCPU 4 MiB sequential probe measured p50 3.23 ms versus 3.77 ms
  in the earlier `build/pager-bench.FcAC2x/` run, 16 samples per arm with
  the same CPUID p50. This is not repeated A/B or Chrome/Dino evidence.
- Logs: `build/anon-folio/`. A full PR formal run was not performed. The 2 MiB
  hardware leaf path still needs ownership-aware demotion, clone/COW, user-copy
  and reclamation coverage before it can be exposed.

## Ring3 service performance batch (2026-11-26, static review only)

User requested all 13 Ring3 services except `uiserver`, prioritizing net gains,
bug fixes, and clear small/medium refactors informed by primary web references.
Base: `1dc0a1409e4ad486282a5ede8d092064aaa98dd6` (`master`). The user requested
static review only and one final commit/publication after integration. No
compilation, tests, benchmarks, KVM, or formal scripts were run for this batch.

- All 13 non-UI services received scoped changes. `services/uiserver/**` is
  unchanged. The service-by-service inventory and primary references are in
  `docs/architecture/services.md`; owner ABI contracts were updated too.
- VFS: borrowed namespace components and mount/handle views, range sparse
  reads, direct full-page initialization, in-place lock merging, exact watch
  count, keyed checkpoint retirement and retained framing scratch. Fixed
  capped 128-KiB sources being mistaken for EOF by a 512-KiB outer read,
  symlink quota leakage on cookie exhaustion, and stage stack reuse before
  the old join acknowledged completion.
- Storage/network/input/device: retain initialized buffers and pump/queue
  scratch, inline common read pins, move owned loopback packets, walk selected
  socket identities directly and drain input ring slices in batches. Fixed
  backwards quarantine publication, final socket-close notification loss,
  invalid semantic input wedging the sequence, and resized-surface position
  rejection dropping valid button releases.
- Root/init/runtime: single-plan journaled checkpoint COMPACT and in-place
  survivor indices, one-pass SCAN, retained startup sets and socket scratch,
  receipt ring, batched TTY copies and offset-based D-Bus consumption. Fixed
  D-Bus missing/embedded string NUL admission. Synchronous UI bootstrap stays.
- Loader/session/process/MM/pager: borrowed PE strings and direct Windows
  environment encoding (including empty double-NUL blocks); single-owner FD
  vector moves; exact running-ID membership reuse; allocation-free signal
  queries and preserved uncached exec masks; cached MM lease index retention;
  in-place covered VMA updates; single-gap pager range compaction.
- Shared IDL gained additive `Builder::append_to`; checkpoint frames encode
  into retained destination storage. Relative limits and exact prefix rollback
  preserve standalone wire bytes and error semantics.
- Independent static cross-review covered changed ownership, borrow/type
  boundaries, indexing, partial errors and generation publication. It caught
  and corrected the remaining Wine call to the moved command-line helper.
  Source-conformance watch anchors were updated for retained snapshot scratch;
  implementation-mutation literal counts were inspected without running gates.
- Regression source cases accompany the changes, but no execution result is
  claimed. Three new VFS helper cases live in existing `test=false` binary
  source and are not an executable host-test claim. Runtime performance,
  interactive behavior and compilation remain unverified by request.
- Existing limits retained: first-time MM leases still rely on the single
  receive owner; rootd MUTATE B-tree inserts keep normal infallible allocator
  behavior. The allocation-free post-journal claim applies to COMPACT, not all
  checkpoint operations. Worker counts, admission limits and TCP observation
  cadence were not speculatively expanded.

## UI performance batch (2026-11-26, static review only)

User requested aggressive `uiserver` optimization informed by web references,
static review without compilation/tests/KVM/formal runs, then one final commit
and push. Base: `1d489bbd848044ef30f188202c6f2dbe8245b32a` (`master`).

- Implemented retained GPU submission/encoding/damage storage; cursor-only
  signature reuse; allocation-free mixed-order visitation; CPU-only damage
  strip preparation; actual cropped-atlas extent tracking; bounded differential
  damage bands; contiguous atlas copies and explicit WC publication fencing.
- Fixed recovery damage loss: partial-patch-to-rebuild fallback and rejected
  submissions require full transfer **and full accepted history** before older
  slots can be reconstructed. Exact-predecessor damage is overlap/count
  normalized too. Reusable command buffers cannot encode a failed compilation.
- Removed full-window staging where direct atlas/fragment painting suffices;
  preserved original rounded-window coordinates and translucent client
  recomposition. Cursor caches and strided atlas writes retain allocations;
  glass blur uses row-major sums with unchanged integer semantics.
- Added exact runtime-gated AVX2 alpha-mask/source-over rows; corrected existing
  solid-blend high-byte disagreement. Terminal parsing is batched, scrollback
  allocations recycle, bulk scrolls move once, and clipped painting pins one
  font atlas per paint.
- Wayland full damage replaces owned snapshots instead of copying over old
  frames. Tight reads target final storage; padded conversion initializes spare
  capacity; viewport sampling reuses row/column work. Completion/callback
  storage recycles, oldest-job readiness is cached, and scratch caps now apply
  after clearing live length. Hostile-SHM and worker admission contracts remain.
- Owner documentation: `docs/architecture/ui-server.md`. Formal source anchors
  track production conversion/differencing and the new single expiry predicate.
- Review: independent cross-review of rendering, SIMD/terminal, Wayland worker
  ownership, GPU rollback/damage history, and stack ordering; source-only
  regression cases accompany the substantive changes. No compile, test,
  benchmark, KVM, or formal-run result is claimed. Performance magnitude and
  live Chrome/window-resize/transparent-composition behavior remain unmeasured.

## Non-core Ring0 audit (2026-11-26, PR #10)

- Covers MM, IPC runtime, I/O manager, process management and Linux
  compatibility. The UI and Ring3 batches above are separate changes from
  `master`, not part of the Ring0 patch.
- Bounded the IRQ-off pager frame scan, excluded physical page zero from
  allocation, and fixed IPC retirement and DVM lifecycle races. Completed the
  AF_UNIX address-buffer conversion, preserved futex selection across wake
  buffer growth, and kept elapsed periods for absolute realtime timerfd.
- On the original Ring0 commit (`cbce01a4`), the focused kernel tests and
  formal PR gate passed; KVM Chrome compatibility passed 505 checks at both
  1 and 8 vCPUs. The IPC benchmark was not a controlled A/B and does not
  establish a speedup. These results do not cover later `master` changes.

## Historical snapshot (2026-11-25, then uncommitted on `master`)

### Completed in this wave

1. **Chrome Wayland / memfd / UI focus fixes**
   - `syscalld` (`mmap_policy.rs`, `linux_policy.rs`): fixed `wl_keyboard.keymap`
     read-only `MAP_PRIVATE` memfd alias and enforced `mprotect(PROT_WRITE)`
     refusal (`apps/chromeprobe/chrome_probe.c` `memfd.keymap-scm-mmap`).
   - `uiserver` (`app/mod.rs`, `main.rs`, `gpu_runtime.rs`): newly mapped Wayland
     toplevels auto-focus; added granular `PRESENT_STEP` watchdog diagnostics.
2. **VFS / storage / supervisor / syscall completeness**
   - `vfsd`/`storaged`: added `/proc/self/smaps_rollup` (`ProcKernelNode::SmapsRollup`),
     audited VFS/storage boundaries.
   - `rootd` / `initd`: 60 s healthy-uptime restart budget replenish in `rootd`
     (`rootd-restart-backoff` TLA+ model updated & TLC verified at 3,467,301
     states + 4 killed mutations) and exponential backoff in `initd`.
   - Linux syscalls: `setresuid`/`setresgid`/`setreuid`/`setregid`,
     `sigaltstack` (`SS_ONSTACK`/`SS_AUTODISARM`), `faccessat2` (`AT_EMPTY_PATH`),
     `dispatch_linux_syscall` saved `syscall_nr`, `nanosleep` post-arm signal
     abort race, and `tkill`/`tgkill` 32-bit `pid`/`tid` truncation.
3. **Structural deadlock & `uiserver` watchdog panic fix**
   - Root cause: `vfsd` main called per-request `SYS_CLONE` inside
     `VFS_IPC_OP_BULK_READ` and waited for `nucleus_housekeeping_task` to
     materialize the thread while `nucleus_housekeeping_task` was blocked in
     5 s `Reply` IPC calling `vfsd` for retired-task/transfer cleanup, stalling
     `syscalld` and `uiserver` (>3 s watchdog panic).
   - **Kernel housekeeping split** (`kernel/executive/src/{boot.rs,tasks.rs}`,
     `kernel/ps/src/multitask/{housekeeping_kick.rs,current.rs,mod.rs}`,
     `kernel/ps/src/api.rs`): `nucleus_housekeeping_task` runs only pure
     non-blocking kernel work (`service_deferred_work`, pager/shared-region
     reclaim, profiles, heartbeat); Ring3 provider cleanup runs in independent
     `nucleus_service_cleanup_task` with dual-slot `KickSlot` wakeups.
   - **`vfsd` pooled bulk-read workers** (`services/vfsd/src/bulk_read_worker.rs`):
     replaced per-request `SYS_CLONE` with a lock-free 7-state cached worker pool
     with 2 s idle retirement (0 resident threads at rest, keeping the
     resident thread count low).
   - **`futex` service-owner guard** (`kernel/compat/src/user/syscall/linux/{ipc_ops.rs,service_ops/futex_thread.rs}`):
     published Ring3 service owners skip synchronous provider cleanup inside
     `FUTEX_WAKE` (short-circuited after the local `cmd`/`result` check) so
     `vfsd`'s receive thread cannot self-IPC-deadlock.
4. **Documentation & handoff cleanup**
   - Deleted obsolete handoff/scratch docs (`docs/ai/gemini-handoff-prompt.md`,
     `docs/ai/errno-sweep-review.md`, `docs/ai/overhaul/*`, `docs/src/*`).
   - Updated ABI, architecture, and formal docs (`docs/ai/abi/{core,ipc,local-fd,loader-scheduling,policy-display,vfs-storage,input-console-device}.md`,
     `docs/ai/{address-space-lifecycle-contract,commands,chrome-gap-fs-net,chrome-gap-mm-threads,chrome-software-launch-plan}.md`,
     `docs/architecture/{job-model,ring3-component-model,ui-server}.md`,
     `formal/{CONFORMANCE,COVERAGE,models}.md`, `formal/coverage/release-proof-gaps.md`,
     `apps/chrome/README.md`) to match current code ownership.

5. **Chrome keypress crash (`wl_subcompositor` missing) and `xdg_popup`**
   - Evidence: Chrome main process SIGSEGV at `wl_proxy_get_version(NULL)`
     (cr2=0x40) right after a key press. A temporary fault-stack milestone put
     the return address at Chrome `0x84ba16b`: an inline
     `wl_subcompositor_get_subsurface` wrapper whose subcompositor proxy is
     NULL, because `uiserver` never advertised `wl_subcompositor` and Chrome
     does not null-check it. The unmapped `wl_surface` created just before the
     crash was that subsurface's surface. `text-input-v3 not available` is
     benign (intentional non-goal).
   - Fix: `wayland/subsurface.rs` implements `wl_subcompositor` (v1) and
     `wl_subsurface` (set_position, place_above/below, destroy; sync/desync
     accepted). A subsurface is painted as a borderless child window at the
     parent's content origin plus its offset, above the parent; below-parent
     subsurfaces are not painted; commits apply immediately (no synchronized
     deferral). Cycles and double roles are protocol errors.
   - Also added (a latent crash for the same client): `wayland/popup.rs`
     implements `xdg_positioner` (anchor/gravity/offset, flip then slide) and
     `xdg_popup` (get_popup, grab, reposition, destroy, `popup_done`);
     previously ignored with `_ => {}`. Popups and subsurfaces share
     `WaylandState::surface_frame`, the `popup` snapshot flag (no
     taskbar/placement/click-focus, drawn above toplevels, hit-tested first),
     and are hidden with their parent.
   - Not honoured: `xdg_surface.set_window_geometry`, constraint
     `resize_x/y`, subsurface sync deferral and sibling ordering.
   - Second crash (2026-11-26 KVM run, non-Backspace key): the first subsurface
     build killed Chrome with `wl_subcompositor.get_subsurface: surface already
     has a role`. Destroying a `wl_subsurface` keeps the wl_surface's role and
     the same role may be assigned again, so `WaylandSurfaceState.subsurface_role`
     now allows re-assignment (a live subsurface or another role still errors)
     and the retired surface is revived. Test:
     `a_destroyed_wl_subsurface_can_be_given_again_to_the_same_wl_surface`.
   - Unverified: no KVM boot after the re-assignment fix; host tests
     (`cargo test -p uiserver`, 310 passed) cover the wire protocol, placement,
     hit testing and dismissal.

6. **Task-table overhaul (dynamically allocated Task objects + guarded virtual stacks; 2026-11-26)**
   - **Implemented:**
     - Removed `MAX_TASK`, `SLOT_LIMIT = 1024`, `PROCESS_THREAD_LIMIT = 512`, `boot_slot_count`,
       and ratio-derived task/process/thread ceilings (`task_capacity` / `process_table`); kernel now
       enforces only memory accounting (`Class::Thread`), `SlabPool` / `TaskTable` bounds (`32-bit` slots),
       and Ring3 Job limits (`threads.max`).
     - Consolidated per-slot arrays (`BootTable<T>`) into chunked `'static` `Task` objects (`task_table::TaskTable`,
       `slot_dir::AtomicDir`), replaced `published_runnable` scans/bitmaps with dense `published_slots` /
       intrusive `RunQueueInner` links / `SlabQueue` FIFOs (`irq_pool.rs`), removed per-process `512` inline
       arrays (`process_placement`, `Cohort`), and converted waiter tables (`futex_thread`, `waitset_broker_ops`,
       `ipc_ops`, `dvm_block`, `input/wait_queue`, `sync`, `mm_request_lease`) to growable/chunked structures.
     - Guarded virtual kernel stacks (`PML4[259]`, `256 KiB` unmapped guard + `256 KiB` usable, demand-committed
       on `#PF`, IST2 `#PF` diagnostic path) and dynamically growing `kernel/mm` heap (`BuddyBackend::grow`
       without the old `RAM/4` or `2 GiB` cap). Upgraded `SYS_RUSTOS_TASK_CAPACITY` to ABI v2 (`72` bytes) and
       updated `services/loaderd/src/application_grant.rs`.
     - Updated formal source/contract artifacts (`smp-source-contracts.toml`, `check-dispatch-source-contracts.py`,
       `check-performance-contracts.sh`, `implementation-mutations.tsv` [1875 rows], `contracts.toml`,
       `system-flows.tsv`, `run-source-conformance.sh`, `zero-trust-subsystems.tsv`, `models.md`, `CONFORMANCE.md`).
     - Fixed KVM boot panic (`irq_pool::preallocate_reserve` was skipping preallocation whenever `IF=0` during
       `Bootstrap::begin()` / `Thread::start()`, exhausting `MAILBOX_POOL` on 16-vCPU wakeups; split
       `can_preallocate()` from `can_allocate_from_heap()` and raised initial reserve to `(slots / 8).max(64)`).
   - **Verified after code & formal edits:**
     - `cargo xtask check`, `cargo xtask dev-plan`, `bash tools/agent/formal-preflight.sh` (23/23 checks passed, `0` failed).
     - Host unit tests: `kernel-ps` (1263), `kernel-compat` (535), `kernel-mm` (184), `kernel-hal` (104, 1 ignored),
       `kernel-ipc-runtime` (90), `kernel-io-manager` (68), `loaderd` (62), `rustos-user-abi` (137); 0 failures.
     - Focused mutation spot-check (`implementation-mutations.py`): 10/10 updated rows killed (`return-cycle-native-real-bitmap`,
       `process-thread-owner-quota`, `handoff-qualification-bounded-replenishment`, all 7 `handoff-queue-*`).
     - Multi-vCPU KVM (16 vCPUs):
       - `cargo xtask kvm-smoke --gui-dvm-surfaces --dvm-block-shmem --timeout 90 --expect "ipcbench: end"`: PASS (`terminal_ms=2316`, `ipc_rt_intra_process` `min=8280 p50=8600 p99=12040 mean=9181`).
       - `cargo xtask kvm-smoke --gui-dvm-surfaces --dvm-block-shmem --proc-stress --timeout 90`: PASS (`terminal_ms=2715`, `procstress: done maps forks fork_failures 1461 45 6`).
     - 1-vCPU `cargo xtask bench --rustos-vcpus 1`: PASS (`tsc_khz=3991379`, `null_syscall_getpid` `min=400 p50=440 mean=476`,
       `ipc_rt_intra_process` `min=8280 p50=8600 mean=9181`, `ipc_rt_intra_process_reply_recv` `min=7520 p50=7840 mean=10012`,
       `ipc_rt_cross_process_syscalld_getuid` `min=14280 p50=14960 mean=20467`); `kernel-stack-highwater` observed at
       `0x7040` (~28 KiB kernel) / `0x7850` (~30 KiB user).
   - **Done after the overhaul (2026-11-26, later):**
     - `tools/xtask/src/kvm/failure_snapshot.rs` now reads the chunk directory (`task_table::TASK_CHUNKS`) and the
       kernel-exported `TASK_DIAGNOSTIC_LAYOUT` (version, chunk size, task size, field offsets) through the monitor's
       virtual `x` command; stacks are guarded virtual mappings, so they are read by virtual address. KVM-confirmed
       `collection=complete`, 256 newest slots scanned, older slots reported as `task_census=truncated`.
       Transcript cap raised to 2 MiB (HMP echo costs ~2 KiB per command).
     - `apps/faultprobe` gained a `thread-storm` case (1100 parked threads in one process, then release and join);
       `apps/faultprobe/RUSTOS.package.toml` sets `request_threads = 1200` so `default_threads` does not cap it,
       and `fault_probe.c` logs `errno` on `wait_bounded` failure. `kvm-smoke --fault-probe` requires it.
     - Chrome's `request_threads`/`request_processes` are removed from both `apps/chrome/RUSTOS.package.toml`
       (gitignored) and `apps/chrome/RUSTOS.package.toml.example`; loaderd's default grant (budget/4) applies.
     - **Fixed 16-vCPU `thread-storm` lockdep panic & >1024-thread IPC saturation:**
       - `tlb_shootdown.rs:483` lockdep panic (`acquire_depth=2 release_depth=1`): root cause was
         `TrackedSpinLock::try_lock()` (`kernel/nucleus-core/src/util/lockdep.rs`) recording `preemption_depth()`
         (including `DispatchPreemption`'s `dispatch::depth_on(cpu)`), whereas `lock_with()` and
         `TrackedSpinGuard::drop_full()` read raw `CPU_LOCK_STATE[cpu].preempt_disable_depth`. Fixed `try_lock()`
         to track raw `preempt_disable_depth` and added
         `try_lock_tracks_raw_preemption_depth_independent_of_dispatch_preemption` (8/8 `util::lockdep::tests` passed).
       - Synchronous IPC burst (`errno=12` in `wait4` / `initd` post-init lease query across 1100 exiting threads):
         raised `MAX_ENDPOINT_MESSAGE_OBJECTS` / `MAX_REPLY_OBJECTS` from `128` to `512`
         (`kernel/ipc-runtime/src/ipc/mod.rs`), added lock-protected monotonic `EndpointObject::queue_full_hits` /
         `endpoint_pending_queue_full`, and added `enqueue_call_and_wake_or_wait_queue`
         (`kernel/compat/src/user/syscall/linux/ipc_ops.rs` + `ipc_ops/registers.rs`) so deadline-bounded
         synchronous calls back off with `sleep_unless(1, ...)` until queue space opens or `deadline_tick` expires
         instead of failing immediately with `ENOMEM`.
       - **Verified:** `cargo test -p kernel-ipc-runtime --lib` (90 passed), `cargo test -p kernel-compat --lib`
         (535 passed), `python3 formal/check-dispatch-source-contracts.py`, and
         `cargo xtask kvm-smoke --fault-probe --dvm-block-shmem --timeout 90 --repeat 5` (`passed=5/5 vcpus=16`,
         1100-thread `thread-storm` >1024 proof passing 5/5).
     - **Hardware guard-page `#PF` KVM probe added & proved:**
       - Registered `kernel.stack.guard_fault` (`rustos-fault-injection`, `config/rustos.toml`, `formal/fault-scenarios.tsv`),
         exposed `ps_api::snapshot::current_kernel_stack_guard_probe_address()`, triggered only when armed in
         `nucleus_housekeeping_task` (`kernel/executive/src/tasks.rs`), promoted `kernel-stack-guard-fault`
         milestone to `MilestoneOutputClass::Required` (`milestone_class.rs`), and added
         `--kernel-stack-guard-fault-probe` to `xtask`.
       - **Verified:** `RUSTOS_FAULTS='kernel.stack.guard_fault=fail' cargo xtask kvm-smoke --kernel-stack-guard-fault-probe --timeout 30`
         passed (`xtask: kernel stack guard-fault proof: task_id=16 task_slot=16 vslot=1 active=true guard_page=true committed_pages=8`).
     - **Formal mutation lane warnings resolved (4/4 -> 0 warnings):**
       - Retargeted `exec-resource-logical-tombstone` (`2/2 -> 1/2`), `return-foreign-kernel-ack-before-external`,
         and `task-linux-state-pending-hint-foreign-slot` in `formal/implementation-mutations.tsv`; added
         `!pin.matches_exec` assertions in `kernel/ps/src/multitask/scheduler/stack_resources/context/mm_tests.rs`
         for `mm-execution-root-identity-bypass`. Spot-check passed `killed=4/4 warnings=0`.
     - **`uiserver` Wayland maximize / resize / activation pipeline fixed (CSD + SSD):**
       - `wayland/state.rs`: `send_toplevel_configure` previously sent empty `states` (`Vec::new()`). Now populates
         `xdg_toplevel::State::{Maximized, Fullscreen, Resizing, Activated}` (native-endian `u32` array) and
         `set_keyboard_focus` re-configures transitioning toplevels for `Activated`.
       - `wayland/xdg.rs` & `wayland/windows.rs`: wired `xdg_toplevel::Request::{SetMaximized, UnsetMaximized,
         SetFullscreen, UnsetFullscreen, SetMinimized, Resize, SetMinSize, SetMaxSize}`; `Move`/`Resize` grab
         checks accept subsurface descendants; `toggle_surface_maximized` shares `set_surface_maximized_shared`
         with full `desktop_bounds` sizing for CSD (`!decoration_server`) vs chrome-subtracted bounds for SSD.
       - `layout.rs`, `wayland/commit.rs`, `wayland/input.rs`, `app/input.rs`, `wayland.rs`: added `ResizeEdge.top`
         and `resized_wayland_client_frame` (honouring `min_size`/`max_size` and SSD/CSD differences), raised
         `MAX_WAYLAND_OUTSTANDING_CONFIGURES` from `16` to `256` to prevent `InvalidSerial` on rapid resize drags,
         preserved unacked configure geometry against stale buffer commits (`pending_configure_geometry_serial`),
         anchored opposite edges on left/top resize commits (`resize_anchor`), updated `set_output_scale` to reuse
         `apply_committed_buffer_frame`, and synced `AppState` / cleared `State::Resizing` on button release.
       - **Verified:** `cargo test -p uiserver` -> **313 passed, 0 failed** (including new tests
         `csd_toplevel_maximize_unmaximize_fullscreen_and_minimize_update_geometry_and_states`,
         `csd_xdg_toplevel_resize_anchors_opposite_edge_respects_min_size_and_keeps_serial_history`, and
         `keyboard_focus_updates_activated_state_in_toplevel_configure`).
   - **Remaining / Unverified:**
     - Chrome interactive KVM run (`--launch-desktop chrome.desktop --exercise-input`): peak thread/process measurement,
       `uiserver` `wl_subcompositor` re-assignment, and live Chrome maximize/resize verification left for manual QEMU launch by user.
     - Full-tree verification & PR gate seal after the IPC/guard-probe/mutation edits (`cargo xtask check`,
       full crate unit tests including `xtask`, `nucleus-core`, `kernel-ps`, `kernel-executive`, and
       `bash formal/verify-all.sh --profile pr`) need a fresh run to re-seal the tree (current PR seal is
       stale/mismatched after these edits).
     - The old "16 vCPU ~3% boot flake" note is retired (fixed, not current baseline); any boot failure is treated as a real bug.
     - ipcbench: no A/B was run by request; latest single-arm numbers are recorded below.
   - **Latest single-arm ipcbench (2026-11-26, no A/B by request; earlier snapshot prior to the IPC pool/retry edits above):**
     - 1 vCPU `cargo xtask bench --rustos-vcpus 1` (cycles, tsc 3.991 GHz): `null_syscall_getpid` min 400 / p50 440 / mean 448;
       `ipc_rt_intra_process` min 8600 / p50 9200 / p99 9720 / mean 11664; `ipc_rt_intra_process_reply_recv`
       min 8240 / p50 8840 / mean 9592; `ipc_rt_cross_process_syscalld_getuid` min 14280 / p50 14920 / mean 16194;
       cross-process minus local syscall: min 13880 / p50 14480 cycles.
     - 16 vCPU `kvm-smoke --gui-dvm-surfaces --dvm-block-shmem --expect "ipcbench: end"`: PASS;
       `ipc_rt_intra_process` min 7960 / p50 8400 / p99 12320 / mean 8874 (max 209600, 15 samples over 80k);
       `ipc_rt_intra_process_reply_recv` min 7520 / p50 7880 / mean 8047.
     - Single runs: run-to-run mean spread applies (former 3% boot flake note retired: fixed, not current baseline).

### Verified evidence (2026-11-25)

- Host checks & builds: `cargo xtask check`, `cargo test --workspace --features rootd/host-test,procd/host-test`,
  `cargo xtask formal-contracts test` (26 selections, 940 tests, 999 associations),
  `cargo xtask build`, doc layout & source/dispatch/flow/mutation checks.
- **KVM matrix (15/15 PASS, 0 failures, `max_ui <= 165 ms`, 0 stalls/watchdogs/OOMs/faults):**
  - `--chrome-compat-probe`: `chromeprobe: PASS (505 checks, 0 failures)` (incl. `memfd.keymap-scm-mmap ok`)
  - `--oom-hog` (2048 MiB): single hog victim killed cleanly, free pages recovered
  - 6144 MiB `--launch-desktop chrome.desktop --exercise-input --hold-seconds 60`: 5/5 PASS
  - 4096 MiB `--launch-desktop chrome.desktop --hold-seconds 60`: 5/5 PASS
  - 2048 MiB `--launch-desktop chrome.desktop --hold-seconds 60`: 3/3 PASS
- **PR formal seal:** `bash formal/verify-all.sh --profile pr` run after final edits (verify fresh seal status before push).

### Decisions needed from user (not implemented)

1. `uiserver` `xdg_surface.get_popup` + `xdg_positioner` + `xdg_popup` support.
2. Process-group / broadcast `kill(pid <= 0)` (`kill(0)`, `kill(-pgid)`, `kill(-1)`).
3. `timerfd` / `signalfd` / `pidfd` kernel-local descriptors.
4. `rootd`/`initd` policy on exhausted restart/launch budget (fail-closed exit vs disable single service).
5. Intentional non-goals (landlock, DRM render node, UPower/ScreenSaver D-Bus,
   text-input-v3, fractional-scale, `task/<tid>/cmdline`, PI futex, io_uring/SysV IPC/xattr).

### Remaining open / unverified items

- **Chrome Stage 2/3:** ext4 RW persistent data volume (`docs/ai/large-file-io-plan.md`),
  shared-VM `vfork` (`docs/ai/chrome-software-launch-plan.md`), browser sandbox (userns + seccomp-bpf).
- **Physical GPU:** quantitative AMD `1002:1900` capture (`docs/ai/physical-gpu-status.md`).
- **Statistical tail:** 15/15 KVM matrix passed with 0 failures after the structural deadlock fix;
  a 40-boot statistical cohort was not re-run.
- **Note on final code tweak:** `tkill`/`tgkill` 32-bit `pid`/`tid` truncation and
  `futex_impl` short-circuit reordering were applied after the 15/15 KVM matrix
  and verified by host tests, build, and the final PR formal seal.
