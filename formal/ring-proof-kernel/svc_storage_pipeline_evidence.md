# vfsd snapshot pipeline, stage-thread slot and read-map registry evidence

Registry rows: `formal/ring-proofs.d/svc_pipeline.tsv`, `svc_stage_slot.tsv`.

## Snapshot pipeline `run` (Loom + Shuttle, production source)

`svc_snapshot_pipeline` is `services/vfsd/src/snapshot_pipeline.rs` itself, with
the production ring (`snapshot_ring.rs`), geometry and the storage-core
transfer vocabulary (`file_io.rs`) wired in by registered rules. The model
supplies only the environment: helper stages are model threads, the source and
sink are byte generators, and the host's `wait`/`wake` is a compare-then-park
futex (mutex + condvar, **no timeout**). Production parks are bounded by one
second (`PARK_BACKSTOP_NS`), so a lost wake there only costs a second; in the
model it is a deadlock, which both tools report. The witnesses therefore test
the wake protocol rather than the backstop.

Defect found and fixed (`snapshot_pipeline.rs` `Shared::signal`, `snapshot_ring.rs`
`Ring::notify`): the writer/hasher *done* flags are the only state the caller
waits on that is not a ring-counter move. `signal()` only woke the futex and did
not change the event word. The caller samples `events`, reads `writer_done ==
false`, and parks on that sample; a helper that stores the flag and wakes in
between leaves the word unchanged, so the park is not refused and the wake has
already happened. Schedule (Loom, old code, `svc-pipe-oldcode-deadlock.log`):
caller `seen = events.load` -> caller `writer_done.load == false` -> helper
`writer_done.store(true)`; `wake` (no waiter) -> helper exits -> caller
`wait(events, seen)` parks with every helper terminated (`deadlock; threads =
[(0, Blocked), (1, Terminated), (2, Terminated)]`). Production impact: one
snapshot pays up to `PARK_BACKSTOP_NS` (1 s) extra when the window is hit,
against a ~0.5 s snapshot. Fix: `signal()` bumps the event word before waking.
Regression witnesses: Loom/Shuttle `svc_pipeline_run_*` and the native
`snapshot_pipeline::tests::every_wake_follows_a_bump_of_the_event_word`.

Bounds: Loom runs the two-helper case with one preemption (the default of three
did not finish in 20 minutes) and the one-helper case with two; Shuttle runs
3000 random schedules. Two windows, one slot, hasher enabled. Not modelled:
read/write errors, cancellation (native tests), real futex/clone syscalls, the
second-long backstop. A herd7 pair was considered and rejected: the lost wake is
a futex compare-under-lock property, not a weak-memory outcome, so a litmus test
cannot express it.

## Stage-thread slot (`stage_slot.rs`; Kani + Loom + Shuttle)

The slot (IDLE/READY/RUNNING/DONE) and stack (FREE/BUSY) words were inlined in
`bulk_lanes::StageThreads`; they are extracted into `stage_slot.rs` (production
now calls the extracted transitions). Loom runs two starters racing for one
slot/stack pair with a tracked task cell: the starter writes it, the stage
thread reads it, the joiner clears it, and a second generation may start only
after both the thread's FREE store and the joiner's IDLE reset. Kani checks the
single-threaded step orders (claim needs FREE+IDLE and a refusal returns the
stack word; RUNNING is claimed once; next start needs both acknowledgements in
either order; rollback restores both words).
Not covered: the clone/exit syscalls and the asm release store (modelled by
`release_stack`, the same single Release store; a mirror row pins the asm text).
Open, not fixed: `stage_entry` demotion failure (`demote_current_thread_or_exit`)
exits the thread without `DONE` or FREE, so `join` waits forever and the stack
stays BUSY; the pipeline caller then hangs. It needs a design decision
(fail the stage into the pipeline's abort path) and is recorded rather than
patched.

## Read-map registry and file_io (Kani + exhaustive)

`svc_map_registry` is `libs/storage-fat/src/map_registry.rs` (entry cap lowered
to 2 by a rule so eviction is reachable). The exhaustive test replays every
operation sequence of length <= 4 over admit, stale admit, revoke, remove, clear
and allocate against an independent model and checks, after every step, that
every generation is current exactly when the model holds it and that revoke
returns exactly the overlapping registrations; `normalize` is checked against a
point-set oracle for every set of up to three spans. `svc_storage_file_io` Kani
harnesses prove for arbitrary `u64` lengths that `FileReadMap::push` keeps the
ranges contiguous from 0, never lets `covered` pass the file length or a data
range leave the device, and that `finish` succeeds exactly when the file is
covered; zero identities are always refused. `FileReadMap::read_at` is not
covered.
