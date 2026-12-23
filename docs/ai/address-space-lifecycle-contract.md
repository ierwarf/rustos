# Address-space lifecycle conformance contract

> **Status: reservation authority, mutable policy, and anonymous fork COW
> landed; pressure endgame and allocation-free retirement remain open.** Each section names the
> general-purpose-OS mechanism RustOS adopts.  Memory management here carries no
> RustOS-specific invention: where a RustOS constraint (IRQ-off fault entry,
> exact TLB acknowledgement, fixed-capacity publication tables) differs from
> Linux's default, the answer is to select the variant Linux already has, not to
> design a third mechanism.  §6 withdraws one bespoke design on exactly that
> ground.

## 0. Rule of construction

A general-purpose kernel keeps one reservation authority, duplicates that
authority only for an ABI operation whose semantics copy an address space,
batches page-table mutation and invalidation per operation, reclaims or kills
under pressure, and tears an address space down without allocating. Each
section below states the present code, the adopted standard mechanism, and any
remaining gate.

## 1. Fork must duplicate the reservation, not the resident set

**Linux-only address-space copy.** The fork broker snapshots the parent's
published VMAs before cloning resident leaves, creates the child suspended,
republishes the complete reservation under the child's process/MM identity,
and activates it only after publication succeeds. Failure terminates the
suspended child, so fork cannot succeed with a reservation hole.

Linux copies the `vm_area_struct` set in `dup_mmap` and then the page tables in
`copy_page_range`. The inherited object is the VMA, not the PTE. RustOS follows
that order:

1. hold the process-state lock and VMA writer, publish every live region at an
   odd sequence, and drain fault installers;
2. create the child suspended, share eligible committed private-anonymous
   resident leaves, and eagerly copy every excluded mapping class;
3. downgrade all corresponding parent leaves to read-only+COW under one
   address-space mutation and wait for exact TLB acknowledgement;
4. republish every VMA under the child's exact process/MM generation;
5. activate only after complete publication; otherwise release every child
   reference and terminate the child. Clone-internal failures restore parent
   flags; later failures may leave exact sole-parent COW, which promotes on
   the next write just as Linux's failed fork may leave write-protected PTEs.

Rights-free `PROT_NONE` regions remain canonical reservations and are inherited
rather than turning into re-mappable holes. `mprotect(PROT_WRITE)` cannot turn
a COW-tagged PTE writable; the later present-write fault must split it.

Fork publication is deliberately not ordinary mmap publication. Ordinary
`publish_pager_vma_for_process` proves that its page-table range is empty before
it publishes a reservation. Fork first clones the resident subset into a
suspended child and then uses `publish_inherited_pager_vma_for_process`, which
admits those leaves only inside that suspended transaction. Reusing the
ordinary empty-range predicate for fork is forbidden: it rejects every useful
resident inheritance after the leaves already exist.

Kernel copyout performed before the child becomes runnable is part of this
transaction. For `CLONE_CHILD_SETTID`, fork first proves gapless committed VMA
coverage with write intent in the parent and proves the target pages are
resident. Those page-aligned leaves are eagerly copied into the child and made
private+writable before the kernel writes the TID. A read-only COW alias is not
a legal kernel copyout target merely because the parent VMA permits a future
user write fault.

The fixed publication slots are keyed by the exact process object generation
and MM generation, not by the reusable process-table index. Under the
per-process writer lock, publication drains and clears any slot whose stamps do
not match the new live identity before overlap and capacity accounting. A
reaped process or completed exec therefore cannot leave residue that turns a
later fork into false pressure.

This rule does **not** apply to Windows `CreateProcess`. Windows process
creation constructs a fresh image address space through `loaderd` (standalone `procd` is retired); it must
not clone the parent's reservations or invoke the Linux fork transaction.

Anonymous fork COW shares the frame-descriptor substrate with file/section COW,
but not its semantics. §3 and `fork-cow-contract.md` define that distinction.

## 2. One mutation and one invalidation per operation

Linux `munmap` accepts holes, including repeated removal of an unmapped range
([munmap(2)](https://man7.org/linux/man-pages/man2/munmap.2.html)). Pager VMA
removal therefore edits actual intersections only; touching neighbors are not
coverage. Protect and reservation commit still require complete coverage.
The broker holds one ProcessState lock across exact process/MM revalidation,
VMA rewrite, whole-range leaf preflight/removal, and mapping-record release.
Present ordinary leaves require both an owned tag and exact root/VA/frame
descriptor. Present external leaves require neither: their intervals come from
retained authoritative mapping records, whose backing survives the TLB reclaim
barrier. All geometry, ownership and vector-capacity checks precede the first
PTE removal. Holes are not ownership errors. External metadata is released only
after the VMA writer/epoch ends, avoiding lower-ranked backing locks under that
writer. A failed preflight preserves both leaves and published VMA authority.


`map_zeroed_user_pages_at` opens one `AddressSpaceMutationGuard` per operation.
Successful strictly additive mappings consume it through
`finish_without_flush`: x86 caches no non-present translation, and a previous
present incarnation must already have completed its removal barrier. A failed
transaction that removes published leaves still performs the normal reclaim
shootdown. Eager owned/external mapping reuses one prepared PT for each 2 MiB
chunk and publishes leaves with atomic zero-to-present CAS instead of
re-walking from the root for every leaf. Protection and unmap use their final
batched shootdown without redundant per-leaf local `INVLPG` operations.
`clone_user_space_cow` likewise batches every parent write-protection change
under one guard and drops it once, after the last downgrade. The unpublished
child root needs no shootdown.

Anonymous 2 MiB THP adds a structural preparation phase when a 4 KiB mutation
encounters a huge leaf. Its deposited split PT is already allocated, charged
and owned. Demotion preserves all 512 frame identities and completes a full
root shootdown before the existing 4 KiB transaction starts; a mixed-size
operation can therefore have this additional demotion barrier. Fork performs
the same preparation while its complete VMA hold excludes fault installers.
THP retirement visits the deposited table plus every constituent data claim,
detaches the head deposit before releasing data, then frees the table via the
normal table list. Translation/user-copy recognizes the 21-bit huge offset;
ordinary memory ownership remains 4 KiB granular. See
[pager THP contract](pager/progress.md#451-anonymous-2-mib-thp-2026-11-27-static-review-only).

These 2026-11-27 changes were reviewed statically only. They have no new build,
test, formal, boot or timing evidence; the historical measurements below apply
to their original source revisions.

The former second cost is gone. `owned_frames` performed linear membership,
insert, and removal and made N-page mapping O(N²). Exact
`(root, virtual_address, frame)` ownership is now O(1) in the boot-sized frame
descriptor catalog.

Linux gathers a whole operation into one `mmu_gather` and issues one flush.
For fork specifically it flushes the parent write-protect pass and never the
new child. RustOS now follows the same root selection and batching boundary.

Fresh one-vCPU KVM evidence after the unified descriptor cutover (2026-09-05,
`tsc_khz=3991354`) completed `mmap_unmap_1024_faulted_pages` with min/p50
30.79/35.31 ms and 24,674 frame returns in 386 bounded batches (63 per batch).
The 64-page probe completed at 33.48/68.63 us. The large sparse-reservation
probe completed at 12.35/17.86 ms after the range walker began caching page
table levels. These are fresh candidate measurements, not a source-paired
A-B-A comparison, so they prove completion and bounded settlement but do not
close a latency-regression claim. The next optimization target is the
per-leaf claim/publish/release transaction in the fully resident 1,024-page
case; do not weaken exact descriptor ownership to improve that number.

## 3. One reservation authority

The pager VMA table is the single post-bootstrap reservation authority.
`ProcessAddressSpace::regions` and `windows_allocations` are removed; eager and
demand anonymous admission both publish a VMA, interval questions use that
table, and range rewrites coalesce adjacent identity-preserving fragments.
The bootstrap mapping path is the bounded exception before the pager endpoint
exists: it proves overlap from page tables and is not a second live allocation
ledger.

**Application execution memory.** The Job class binds the MM's execution policy
before the process is published. An unbound MM defaults to strict W^X, so the broker commit binds the Job's class
to the new MM before mapping the image (a packed PE image's W+X section needs it)
and publication requires the same class. Fork
carries the same policy into the child MM. Application-owned pages may be both
writable and executable; pager VMA admission for W+X additionally requires
private anonymous backing. Shared/external mappings and service MMs retain W^X. Loaderd places the
runtime-launched UI service into a strict child Job before constructing its MM,
without moving it out of the loader's custody or quota subtree.
The retired root carries no execution policy: its finalizer only walks ownership
and must not publish or change mappings.

Reservation and commitment are separate states of the same authority:

- `Reserved` owns the interval and denies every access before fault dispatch;
- `Committed` promises backing and permits an authorized fault to populate it.

`set_pager_vma_commit_state_for_process` performs split/coalesce under the VMA
writer. Decommit withdraws publication, removes resident leaves, completes the
normal invalidation contract, and republishes `Reserved`. Commit republishes
`Committed` without pre-populating PTEs. This is the shape required by Windows
`MEM_RESERVE`/`MEM_COMMIT`. Win32 MM must use this authority before it is
enabled; it must not recreate `windows_allocations` in `syscalld` (standalone `procd` is retired).
The current Win32 VA placement mechanism uses 64-KiB-aligned candidates only
inside the same admitted RustOS user aperture as PE launch. In both search
directions it skips conflicting Win32 reservations and page-table leaves
(including loader-created mappings without a Win32 VMA record). The aperture's
upper bound is exclusive; a mapping may end there but may not extend past it.

One boot-sized tagged-union `FrameDescriptorRecord` is the reverse physical
authority for roots, lazy page tables, and exclusive user leaves. It replaces
both the `owned_frames` vector and separate table/data descriptor arrays. Its
role namespace reserves two shared forms from the start:

- anonymous sharing for Linux fork COW;
- private-file/section sharing for Linux `MAP_PRIVATE` and Windows
  `PAGE_WRITECOPY`/`FILE_MAP_COPY`, including image/DLL writable data.

The mapping pool names each exact `(root, virtual_address, frame)` and links
it to the shared frame descriptor. The first mapping is inline; the initial
pool supplies one additional record per physical frame. Fork fan-out can
replenish the pool outside fork locks with bounded permanent blocks; failure
still rolls back before child publication. The descriptor supplies COW class, backing
identity, and mapping count; exact records supply revocation and retirement
identity. Anonymous fork COW may promote a sole survivor in place. A
file/section-private mapping never may, because its backing identity must stay
immutable; even its first writable fault copies. Anonymous fork COW does not
prove section COW, and section COW does not prove fork COW.

Publication failures retain a stable class even where Linux requires the
outer syscall to return `ENOMEM`: `Malformed=1`, `Overlap=2`, `Pressure=3`,
`Stale=4`, `Unstable=5`, and `Denied=6`. The bounded
`pager-admission-publish-failed` milestone stores
`(occurrence << 8) | class` in `arg0` and the VMA start in `arg1`. Discarding
the internal error is forbidden; doing so previously made stale-slot residue
and a `PROT_NONE` canonicality mismatch indistinguishable from allocator
pressure.

## 4. Memory pressure: watermark and OOM policy

No code in `kernel/mm` or `kernel/hal` reads the `ACCESSED` or `DIRTY` page
table flags.  There is no aging, no reclaim, and no swap.  Exhaustion
surfaces as `OutOfFrames` → `ENOMEM` or a retired thread; below, the watermark
and `rootd`'s OOM policy decide who is killed before that happens.

The general-purpose answer here is **not** an LRU.  Without swap, anonymous
pages are not reclaimable at all, and RustOS has no live page cache either
(`page_cache.rs` is not on any path), so there is currently nothing an LRU
could evict.  What a general-purpose kernel always has is:

1. **watermarks** — a min-free reserve below which user allocation fails while
   the kernel keeps enough frames to make progress and report; and
2. **an OOM policy** — a rule that selects a process and kills it, so pressure
   resolves into one attributable death instead of an arbitrary thread dying
   wherever the shortage happened to land.

**Watermark: implemented.**  `phys` keeps `min_free_frames`, set at boot by
`min_free_for` (one 128th of free memory, clamped to 1-64 MiB, and never more
than an eighth of a very small machine).  Allocation has two classes:

- **user class** - `alloc_frame_user` / `alloc_frames_batch_user` - may take
  only `free_frames - min_free_frames`.  Anonymous first touch and its
  fault-frame reserve producer, copy-on-write, user page-table growth, process
  creation and fork cloning, `memfd` pages, and frame grants are user class.
  A short fill is the pressure signal.
- **kernel class** - `alloc_frame`, `alloc_contiguous` -
  may use the reserve.  Heap growth, IPC buffers, boot-time reserve wiring, and
  everything that must run to resolve the pressure stay here.

The check is one comparison on counters already inside the allocator lock, so
it is safe on the IRQ-off fault path.  `pager-anon-census-watermark` reports
the reserve and the denial count beside `pager-anon-census-supply`.

**Central bitmap search.** `phys/free_word_index.rs` keeps an exact hierarchy
of non-full central `used` words. Bootstrap reserves its zeroed backing after
the `used` and `cached` bitmaps; every full/non-full transition updates it
under the same central lock. Cache-held frames remain used in this index.
Cache refill still publishes `cached` before setting `used`, and drain clears
`used` before clearing `cached`. Non-usable frames and final-word padding never
enter the index. At the 512 GiB direct-map ceiling there are at most four
levels: skipping a fully used gap takes at most two central-word reads and
seven index-word reads, regardless of its physical address distance. Required
multi-page runs still inspect fragmented candidates and retain the complete
search/cache-drain fallback; an index miss never substitutes a speculative
allocation budget for physical contiguity.

`phys-contig-scan` historically counted logical distance to candidates, not
bitmap loads, elapsed time, or the requested contiguous extent. Independent
frame batches and CPU-cache refills used that search too. The event now reports
the maximum-distance sample per class in the normal-context batch-profile
drain, with its original `(distance, central free frames)` fields. It is
coalesced evidence, so event-line counts are no longer scan counts. These
allocator samples and routine anonymous fault progress stay in milestone
history; debugcon emits them only in the opt-in boot trace. The central
IRQ-off lock only accumulates plain counters; housekeeping copies/resets them
with a short IRQ-safe try-lock, then renders after releasing it. Contention
leaves the complete window pending.

| Event | First value | Second value |
| --- | --- | --- |
| `phys-scan-word-work` | sample kind in high 8 bits; requested pages in low 56 bits | sample bitmap reads in high 32 bits; index reads in low 32 bits |
| `phys-frame-scan-total`, `phys-cache-scan-total`, `phys-run-scan-total` | qualifying scan count | summed logical frame distance |
| `phys-frame-scan-work`, `phys-cache-scan-work`, `phys-run-scan-work` | summed central bitmap search reads | summed index search reads |

Kinds are 1 = independent frames, 2 = cache refill, 3 = required contiguous.
A scan qualifies at distance >= 65,536 frames or >= 1,024 combined search-word
reads. Totals retain every qualifying scan in the copied window, while only
the maximum-distance request is sampled individually; allocation writes and
the selected-word materialization after search are outside these search
counts. Sink delivery remains subject to the normal diagnostic-drop counters.
These structural changes and their regression source cases were reviewed
statically; they have no new runtime or Chrome latency measurements.

**OOM policy: implemented in `rootd`; ring0 supplies mechanism only.**

*Charge.*  The victim score is what a kill returns, not what a process maps.
Modeled on Linux `oom_badness()` (`mm/oom_kill.c`), which scores
`get_mm_rss()` = `MM_ANONPAGES + MM_FILEPAGES + MM_SHMEMPAGES` plus page
tables, and on `proc(5)` `RssAnon`/`RssFile`/`RssShmem`: RustOS adopts the
split (anonymous private memory is the score; file-backed and shared memory is
reported but not scored) but, with no page cache and no swap, divides by
*ownership* instead of by mapping kind. The frame-descriptor ledger keeps two
lock-free per-root counters: mapped data leaves (`data_leaf_count`) and
**shared leaves**, a leaf whose frame is file-backed private COW or has two or
more mappers (fork alias, converted parent leaf).  They move with the frame's
mapper count: an alias raises its root's count (and the owner's, the first time
its exclusive or sole-mapper frame is shared), a release or COW break lowers
it, and an anonymous frame falling to one mapper makes the survivor private
again.  `private = mapped - shared` is exactly the set of frames teardown
returns (`DataLeafRelease::FrameReusable`); a file-backed private frame never
counts as private even with one mapper (cache custody), so the figure is a
lower bound.  Retained immutable backing (the 306 MB `/apps/chrome/chrome`
snapshot) is a third column, `retained_pages`.  Page-table frames are not added
(Linux does): they are well under 1% and are not safely countable from another
CPU while a root is retired.  Ring0 reads all counters lock-free through the
process's `ExecutionPin::root_phys` under the process-table lock.

*Signal and census.*  `SYS_RUSTOS_ROOTD_MEMORY_BROKER` (root-supervisor
capability only, ABI v3; a subscribe flag arms the free-page edge latch described in `docs/ai/abi/core.md`) returns in one copy-out: usable, free and min-free
pages, the watermark denial count, and the up-to-32 live, non-exiting
processes with the largest `private_pages` (ABI v2: `private_pages`,
`shared_pages`, `retained_pages` per entry).  The bound makes the output fixed
size; it is a top-N selection, not a victim choice.  Ring0 never decides who
dies and keeps no pressure state.

*Policy.*  `rootd` supervises every core and post-init lease, owns
`SYS_RUSTOS_ROOTD_TERMINATE_BROKER` (complete teardown in one non-yielding
syscall turn), and runs memory governance both at the start of its supervisor
pass and via a dedicated `PressureGate` thread (`pressure_gate.rs`) so OOM
decisions cannot wait behind lifecycle bookkeeping or restart work. A pass is
*pressure* when free pages are at or below the reserve **and** the denial count
has risen since the last pass: a quiet machine resting at the watermark is not
an event.  The governor then:

1. skips while a previous victim is still settling (200 ms cooldown + settle
   window), so a victim whose frames are not yet back does not cascade into a
   second kill;
2. picks, among entries that are not `rootd`, not any core or post-init lease
   pid, not any lease's reporter pid, and not below 16 private pages, the
   largest `private_pages` (ties go to the larger pid, the younger process);
3. terminates it through the existing broker and records the pid, charge and
   free/reserve pages in a milestone. When a job holds the largest eligible
   total and no protected pid lies anywhere in its subtree, the whole job is
   killed instead (`rootd: oom killed job/pid/pages/free:`); the kernel proves
   the subtree free of protected pids per pid (`JOB_OP_OPEN_SUBTREE` then
   `PROCESS_JOB`), and a refused or failed proof falls back to the single
   process above;
4. records `no victim` once per pressure episode when nothing qualifies.

Leased services are never victims in v1.  A leaking service therefore degrades
into refused faults instead of a kill; a restart-aware second tier belongs with
`initd`, which owns post-init restarts.

*Charge is a yield, not an upper bound.*  The previous census charged mapped
leaves, shared aliases and retained backing; a 2 GiB KVM Chrome run reported a
victim at 848866 pages on a 522576-page machine and killing it returned no
frames (free stayed at the 3903-page reserve).  That structural error is fixed
at the source, so rootd no longer caps charges at `usable_pages` and the
recovery floor is plain half of the victim's private pages above today's free
pages.  A job's charge is the sum of its members' private pages; two members
that share one frame are each charged nothing for it, so a job sum is a lower
bound.  Host witnesses: `census_kill_frees_exactly_the_private_figure`,
`census_charges_a_forked_page_to_neither_side_until_a_sibling_leaves`
(`frame_descriptor_ledger`), `shared_and_retained_pages_never_enter_the_victim_score`
(`memory_governor`). Verified on 2048 MiB KVM `--oom-hog` and Chrome boots:
`--oom-hog` kills only the hog once and recovers free pages cleanly without a
second victim.

*Pressure policy runs first in the supervisor pass, and stalls are logged.*
The census/verdict step precedes lifecycle drain, restarts, health, realm and
control work, so a victim never waits behind bookkeeping that may itself be
starved. A pass that begins more than 500 ms after the previous one logs
`rootd: supervisor pass stalled gap_ms:`; every verdict logs the four largest
census entries (`rootd: oom census pid/parent/private/shared/retained/job:`). A stalled rootd is
what turns a shortage into dead services: initd's 5 s lease query expires
(`initd: fatal rootd post-init lease query failed errno=110`) and rootd then
retires every service initd reported (netd, devmgrd, inputd).

*End-to-end witness.*  `cargo xtask kvm-smoke --oom-hog` writes the private
contract `/system/registry/system/oomhog-v1.env`.  `apps/oomhog` is a
session-startup program, and runtimed launches every session program once the
UI is ready, so it exits silently without that file.  With it, the hog waits
3 s, then four threads touch anonymous memory until the watermark refuses them.
A refused first touch retires only the faulting thread, so the main thread
keeps the process alive holding about 1.4 GiB, which is the case the governor
exists for.  The run passes only if `rootd` logs exactly one kill whose pid is
the hog's, `rootd: oom recovered` shows at least half of the victim's pages
back, `oomhog: survived` never appears, and the smoke's own crash/stall/relay
checks stay clean (`validate_oom_hog_log`, `tools/xtask/src/kvm/oom_hog.rs`).

*Why `rootd` can run under pressure.*  It does not allocate while governing:
the census buffer and governor state live on its stack, which release builds
map eagerly, and kernel-class allocation (heap, teardown) is exactly what the
reserve exists for.  The victim's frames return when its address space retires,
which §5 made allocation-free.

*Ring0 fallback: a normal-context watchdog.*  If `rootd` is wedged, a refused
fault still retires only the faulting thread, and the process holding the
memory lives on.  Killing a process from the IRQ-off exception path is unsafe,
so that path only records.  The fault-frame producer task, which already wakes
on fault pressure, runs the watchdog once per 100 ms:

1. **Record (exception path, lock-free).**  A refused anonymous or COW fault
   stores the faulting process id in one atomic (`note_refused_fault`).
2. **Episode.**  Pressure is free memory at or below the reserve **and** new
   watermark denials since the previous look.  Each such look adds one tick to
   the episode; free memory above the reserve ends it.  A look that is below
   the reserve with no new denials leaves the count alone, because a stalled
   hog stops asking before anyone kills it.
3. **Defer to rootd.**  `rootd`'s terminate broker bumps a counter.  If it moved
   at any time during the episode, rootd is alive and acting and the episode
   restarts; the watchdog never races the policy owner.
4. **Act.**  After 30 ticks (3 s, 300 times rootd's 10 ms pass) of episode with
   no rootd termination, the watchdog terminates the recorded process, with the
   same `terminate_user_process` rootd uses, unless that process owns a live
   service endpoint.  A process that owns a service endpoint is a named
   service by the kernel's own registry; ring0 does not know which service,
   and the refusal is logged as `oom-watchdog-protected`.  A kill starts a
   5 s cooldown.

This is deliberately not a victim policy.  It does not search for the largest
process; it ends the one that kept asking for memory that did not exist, and
only after the policy owner has had three seconds.  Its state machine is the
pure `OomWatchdog` in `kernel/compat/src/oom_watchdog.rs`.

*Witness.*  The new fault point `rootd.memory.census` makes the census syscall
fail, which blinds the governor exactly as a wedged `rootd` would.  With
`RUSTOS_FAULTS='rootd.memory.census=fail' cargo xtask kvm-smoke --oom-hog`
the expected kill is the watchdog's (`oom-watchdog-kill`), rootd logs no kill,
and the same hog-death and recovery checks apply.

The accessed bit becomes useful only once a reclaimable class exists: aging
and reclaim when `page_cache.rs` goes live or swap exists.

Until then, fault-around's amplification is unbounded in the same way: the run
is 16 pages, nothing reclaims the 15 that a sparse workload never touches, and
that combination has never been measured.  It is still not gated on the
watermark.

## 5. Retirement must not allocate

**Implemented.**  `reclaim_root` allocates nothing.  It used to walk the user
subtree into unbounded `Vec`s (`pager_fault_ownership`), drain a third
(`drain_lazy_table_records`) and build a fourth for reusable leaves, so a heap
shortage during exit was a panic - and exit is exactly when the system is
likely to be short.

`Drop` itself was never the problem, and this is worth stating because it is
the tempting conclusion.  Linux's teardown is also refcount-triggered and
synchronous: `mmput` reaching zero calls `exit_mmap` inline, and `mmput_async`
was removed once the OOM reaper could run concurrently instead.  What Linux
does not do is allocate.  `exit_mmap` frees as it walks, through a fixed-size
`mmu_gather` batch with a single-page fallback that always makes progress.

RustOS now does the same in two passes over a root that is already inactive:

1. **Validate, free nothing.**  `walk_pager_fault_ownership` streams every
   tagged table and leaf.  Each table must be a published lazy-table
   descriptor of this root and each leaf an exact data descriptor
   (`lazy_table_record_is_owned`, `data_leaf_is_owned`); the tagged table count
   must equal `lazy_table_record_count` and the tagged leaf count must equal
   `data_leaf_count`.  A frame has one descriptor role, so a frame claimed as
   both leaf and table fails one of the two lookups.  No frame is released on a
   topology that failed to validate.
2. **Settle as found.**  The same walk releases each leaf descriptor and pushes
   reusable frames into `RetiredFrameBatcher` (`FRAME_BATCH_CHUNK` frames on the
   stack, one bounded allocator critical section per batch).  The root's table
   list is then popped one record at a time (`pop_lazy_table_record`), the root
   descriptor is unregistered, and the root frame is last.

`formal/run-source-conformance.sh` rejects any `Vec`, `try_reserve`, `collect`
or `Box` token inside `reclaim_root`.  Other allocation on the exit path
(task and process-state teardown outside `kernel/mm`) is not covered by this
witness.

## 6. Withdrawn: live table reclamation needs no bespoke hazard protocol

`page-table-reclamation-contract.md` §4 designs per-CPU hazard references and
bounded mutation pins so an IRQ-off fault walk cannot follow a parent entry
into a recycled table.  That machinery is Linux's
`MMU_GATHER_RCU_TABLE_FREE`, and Linux needs it **only** on configurations
where a lockless page-table walker is not already protected by the TLB flush
itself.  Where invalidation is delivered by IPI, "unlink the entry, flush the
TLB, free the frame" is sufficient on its own: a walker with interrupts
disabled cannot take the IPI, so the flush cannot complete, so the free cannot
happen while it holds the pointer.

RustOS is exactly that configuration.  The anonymous fault installer walks and
CASes with `IF` clear, and `flush_for_reclaim` completes a shootdown that waits
for an explicit acknowledgement from every CPU whose release-published active
root matches.  A CPU inside an IRQ-off walk of root R is by construction
running R, so `ACTIVE_ROOT` names R, it is a target, and it cannot acknowledge
until it leaves the walk.  A CPU that switches to R afterwards wrote CR3 first
and can only observe the already-unlinked entry.

So the remaining requirements for live table reclamation are ones this kernel
already has or needs for other reasons:

1. prove the table empty;
2. stop a fault installer from repopulating it between that proof and the
   unlink — the existing per-VMA publication withdrawal and installer drain;
3. unlink, then `flush_for_reclaim`, then free, in that order — which the
   guard typestate already enforces.

Drop the hazard references and mutation pins from the design.  The one thing
that would reinstate them is a way to skip the acknowledgement; the paravirtual
flush hint is therefore restricted to global and retirement mutations
(`tlb-shootdown-design.md` section 7), because only an acknowledgement excludes an
IRQ-off software walk.

## 7. Where an MM decision lives

**Implemented.**  The rule that decides ring0 or ring3 for memory management is
frequency, not speed:

- a decision taken **per fault** is mechanism and stays in ring0 - frame
  supply, PTE publication, invalidation, the ownership ledgers, and the
  fault-around *execution*;
- a decision taken **per mapping lifetime or per pressure event** is
  arbitration and belongs to the pager, published once as a table ring0 reads
  locally.

The rule this replaces was "is ring3 fast enough", which could never answer
yes: the only transport was a synchronous call on the fault path, and it
measured 5.7 ms p99 on `mmap`.  That retired the transport, not the ownership.
Reading a published policy costs what reading a constant costs, so ring3 owns
the decision with no round trip on the fault.  This is Zircon's split -
userspace sets the policy, the kernel enforces it - and not seL4's, which
RustOS could not adopt anyway because it has an in-kernel frame allocator.

### Active Linux MM path and retained offload request lease

Ordinary Linux `mmap`, `mprotect`, `munmap`, `brk`, `madvise`, and `mremap`
do not dispatch to syscalld. See
[`memory_ops.rs`](../../kernel/compat/src/user/syscall/linux/memory_ops.rs),
[`mm_direct_ops.rs`](../../kernel/compat/src/user/syscall/linux/mm_direct_ops.rs)
and [`mm_query_ops.rs`](../../kernel/compat/src/user/syscall/linux/mm_query_ops.rs).
The direct path retains exact MM and VMA ownership; a file-backed mapping can
still enter VFS/storage through the broker implementation. The page/fault
policy owned by pagerd and the live Win32 syscalld endpoint are separate.

Preflighted leaf withdrawal walks one pinned PT at a time under the existing
VMA and mutation authority. Every PTE still uses exact-frame/ownership CAS;
on failure only the withdrawn prefix is reclaimed, after the shootdown ACK.
Reclaim uses at most 128 leaves per batch. Consecutive exclusive descriptors
recheck root and VA under each role claim, then settle the exact prefix's
root count and charge before allocator reuse. Shared, deposited, external or
noncontiguous leaves retain their individual ownership rules. A central
bitmap-word return claims the entire mask before clearing used bits and
publishes that change before releasing its claims. Any conflict falls back
to scalar return with individual failure accounting.

The following policy state and ticket guard describe the retained
syscalld MM receiver, **not** the active Linux syscall route. A broker call
that selected its
target by `target_pid` alone could land after the caller timed out, or in the
image `exec` installed under the same PID, while the original caller would only
validate the policy reply after those effects.

Owner: `kernel/compat/src/user/syscall/linux/mm_request_lease.rs`. Before the
IPC call the caller opens a lease `(ticket, pid, process_generation,
mm_generation)` in a bounded lock-free table (256 slots; exhaustion returns
`EAGAIN`, never an unbound ticket). The ticket travels in the compact request;
`syscalld` echoes it in `RustosMmBrokerArgs::ticket`. For each broker operation
the kernel (1) validates the ticket names a live lease of `target_pid`, (2) holds
an apply guard for the duration of the effect, (3) performs every effect through
generation-exact primitives (`with_process_state_by_generation_mut`, and the
`ExpectedMm` argument of the pager-VMA publish/protect/unmap/conflict functions,
which re-check under the process-state lock). Closing the lease first retires the
ticket (no new apply can start) and then waits for appliers that already began,
so the caller never observes the end of its call mid-effect and nothing lands
afterward.

Residual, deliberately not hidden: effects applied before a caller times out are
not rolled back (a timed-out IPC has an unknown outcome, as everywhere else), and
the policy reply is still validated by the caller after its effects. The
file-private eager copy path still performs VFS reads while holding the guard;
since the SLOW lane below, every such wait is bounded by the caller's remaining
budget, so a timed-out caller's close waits at most until that budget's end.

### Retained syscalld file-map receiver: prepare, validate, commit

The former Linux producer used `LinuxSyscallOffloadFileMapRequest`
([receiver ABI](abi/core.md#syscalld-offload-envelopes)) over the detached
transport with the caller's absolute deadline. The receive-side lane remains
in `services/syscalld/src/{slow_lane,file_map}.rs`; it is not another path
used by Linux `mmap` today. A live direct-path private file map can still
attempt resident preparation and a storage-free commit before bounded fallback,
but that retry runs in `mm_direct_ops.rs`, not in this service receiver.

| Phase | Where | Waits | Effects | Outcome |
| --- | --- | --- | --- | --- |
| admit | receive thread, `file_map::dispatch` | never | none | `NotAccepted` if the lane (`FILE_MAP_EXECUTORS` = 4, 128 KiB stacks) is full |
| PREPARE | executor, `MM_BROKER_OP_PREPARE_RESIDENT` | vfsd/storaged, each wait <= remaining deadline | shared library cache fill only | `Prepared`, `NotAccepted` (not a bound library range, fill declined), `ETIMEDOUT` |
| COMMIT | executor, `mmap` + `MM_BROKER_FLAG_NO_STORAGE_WAIT` | none | VMA + PTEs, all-or-nothing | `Committed`, `NotAccepted` (`MM_BROKER_STATUS_NOT_RESIDENT`, no effect), or errno |

- **Transition evidence:** `file_map_transition.rs` owns the retained receiver's
  retry and deadline ordering, not the direct path's. The Loom and Shuttle `file_map_transition_tests` run
  that source and `mm_table.rs` with a simulated ticket/close boundary; Loom
  tracks the borrowed non-atomic payload. The simulated boundary assumes kernel
  ticket validation excludes effects after close and does not prove kernel
  leases, actual broker rollback, reply retirement, or executor cleanup.
- **Prepare outcomes:** a declined optimization is distinct from a broker
  failure. A broker failure terminates the attempt instead of entering the
  waiting commit path; expiry is checked before each prepare and commit. Local
  eligibility checks defer ordinary mmap validation to COMMIT.
- **Table:** the prepared state is the shared library residency of the object
  (kernel `library_cache`, bounded by its own slots and budget) plus the
  executor's own stack; there is no per-request record to leak. The lane is the
  bounded table: `FILE_MAP_EXECUTORS` permits, refusal is typed and cheap, and
  `LaneStats` (`dispatched`, `refused_saturated`, `refused_no_slot`,
  `refused_spawn`, `high_water`) separates "lane too small" from "peer slow".
- **Validation at COMMIT:** the ticket's process/MM generations (request lease,
  above), the descriptor's library binding (`bound_library_object`: same open
  description, same object, same length) and residency (`pin_range`) are checked
  again with no storage wait. A mismatch or an eviction refuses *before any
  effect* (`MM_BROKER_STATUS_NOT_RESIDENT`), so there is nothing to undo; the
  executor re-prepares at most `FILE_MAP_REPREPARE_LIMIT` (2) times and then
  commits with the waiting path. Every effect after the first PTE keeps the
  existing exact undo (VMA withdrawal, `unmap_present_user_pages_at`).
- **Undo is idempotent and exact.** Caller timeout, exit, exec and close all end
  in the lease closing: it retires the ticket (no new effect) and waits for an
  effect already begun. A reply that finds its capability retired is dropped
  (`ReplyOutcome::CallerGone`); an executor killed with its process loses only
  its stack. A mapping that was committed before the caller stopped waiting is
  `Unknown` to that caller, as for every other timed-out service call.
- **Wait direction:** the retained executors may call vfsd and take permits
  without queueing. The historical kernel producer excluded vfsd from the
  detachable file-map envelope. On the active Linux path vfsd's own MM
  syscalls no longer need a syscalld IPC at all.
- **Policy state:** the per-process `MmPolicyState` is *borrowed* by one
  operation at a time (`services/syscalld/src/mm_table.rs`). A concurrent request
  for the same pid is `NotAccepted` (retried by the kernel with 1..16 ms backoff,
  mapped to `EAGAIN` when the budget ends). `exec`/`exit` while borrowed *retires*
  the slot: the returning state is discarded, so a stale layout can never be
  restored over a new image. Both transitions are idempotent.
- **Not converted:** the eager private copy and the shared-file backing still
  wait, but on the executor and under the process lease, bounded by the caller's
  deadline; they have no prepare half because their bytes would have to be staged
  outside the address space (a kernel-heap table that leaks if the caller dies).
  `mprotect`, `munmap`, `brk`, anonymous and device mappings never wait on
  storage and stay on the compact frame.

`PagerAnonymousPolicyWire` carries what has moved: the fault-around run
length, the per-process demand-paging ceiling, the demand-paging toggle, and
the list of services kept wired.  `pagerd` publishes it through
`MM_BROKER_OP_SET_ANON_POLICY`, authorized by owning the pager service
endpoint rather than by syscalld's mapping-policy capability, so neither
service can perform the other's operations.

The policy is mutable through an odd/even sequence snapshot. A writer claims
an even sequence, writes the fields, and Release-publishes the next even
sequence. Normal-context readers retry until they obtain one coherent
snapshot. The only IRQ-off reader attempts twice and then uses the compiled-in
default. It controls best-effort fault-around after the demanded leaf is
already installed, so fallback changes only that run's amplification and
cannot change access authority.

If pressure policy is ever allowed to decide whether the demanded leaf itself
is admitted, this fallback ceases to be safe: that decision and the policy
snapshot must then become one transaction.

Invariants that were implicit in a constant had to become explicit in the
validator.  The run length must stay a power of two: ring0 tiles a region with
blocks aligned to their own size, and that alignment is what keeps a whole run
inside the page table the fault already published.  The per-process ceiling may
narrow the fixed publication table but is clamped to it, so a policy cannot
publish into storage that does not exist.  The wired-service list must be
packed from the front, so a truncated read cannot drop a service and silently
admit it to demand paging.

Still ring0, and named here so the boundary is not mistaken for complete: the
wired fault-frame reserve is sized at boot before any pager exists, so
changing it means growing or shrinking a live pool rather than reading a
number.  And the pressure endgame of §4 has no owner at all yet - when it gets
one, it is a pagerd decision by this rule, because it is taken per pressure
event and never per fault.

## 8. External design references

- Fork duplicates VMAs, then page tables:
  <https://kernel-internals.org/mm/fork/>
- One VMA authority per address space, with adjacent-identical merging:
  <https://docs.kernel.org/mm/process_addrs.html>
- Batched invalidation and page-table freeing, and when RCU table free is
  required: <https://github.com/torvalds/linux/blob/master/mm/mmu_gather.c>
- Whole-address-space flush interfaces used by fork and exec:
  <https://docs.kernel.org/core-api/cachetlb.html>
- Reclaim needs a reclaimable class; without swap anonymous memory is not one:
  <https://kernel-internals.org/mm/reclaim/>
- Teardown is refcount-triggered and synchronous:
  <https://www.kernel.org/doc/gorman/html/understand/understand007.html>
- Zircon VMARs form the address-space region hierarchy and mappings carry the
  mapped-object relation:
  <https://fuchsia.dev/reference/kernel_objects/vm_address_region>
- Zircon exposes memory-pressure level transitions from kernel watermarks:
  <https://fuchsia.dev/reference/syscalls/system_get_event>
- Windows reserves and commits pages as distinct states:
  <https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc>
- Windows copy-on-write views use `FILE_MAP_COPY`/write-copy protection:
  <https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile>

## Orphans and frame shortage

- `reclaim_slot` no longer waits for `wait_for_child` when the parent is gone or exiting; an orphan zombie otherwise pinned its whole address space and an OOM job kill freed nothing. A final-thread detach schedules a full reap scan.
- Ring0 anonymous/COW faults with an empty frame supply return Retry for a 2 s grace (`frame_shortage_outcome`) so rootd's governor can free memory; only then Refused (feeds the oom watchdog).
- `mem-account-*` milestones (free < 25%) report used pages, heap, and the six largest private holders.
