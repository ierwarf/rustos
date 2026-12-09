# FAT file read path: exact replies, device proofs and clean file pages

## References and decisions

- [Linux iomap buffered I/O](https://docs.kernel.org/filesystems/iomap/operations.html): filesystem mappings can change while folios are acquired. Revalidate mapping identity and serialize invalidation separately from data IO.
- [Linux filesystem locking](https://docs.kernel.org/filesystems/locking.html): `read_folio`, `readahead`, `invalidate_folio`, and `page_mkwrite` have different locking and lifetime rules. A clean read cache alone is not a writable pager.
- [Fuchsia pager supply](https://fuchsia.dev/reference/syscalls/pager_supply_pages) and [dirty/writeback operations](https://fuchsia.dev/reference/syscalls/pager_op_range): clean page supply, dirty admission, and completing writeback are distinct. RustOS keeps dirty MAP_SHARED data in its existing vfsd backing rather than declaring clean-cache fills to be shared writeback.

## Wire and linearization

1. A regular-file compat `PREAD64` of `1..=VFS_SMALL_READ_MAX_BYTES`
   (`VFS_IPC_PAYLOAD_CAPACITY`, 65,496 bytes) can request the 40-byte
   ordinary header plus exactly the bytes returned. EOF and error are
   header-only. The kernel parses the borrowed receive buffer, validates the
   exact length and count, then copies the payload and advances a sequential
   cursor only after copyout. Page-aligned inline `PREAD64` chunks (`60 KiB`)
   serve reads below `VFS_BULK_READ_MIN_BYTES` (256 KiB); larger requests use
   `VFS_IPC_OP_BULK_READ`.
2. A no-IPC proof is a read-only observation through the existing block
   broker, not an aperture or a new raw block capability. Storaged publishes
   only after its barrier, withdraws before local readiness loss, and fences
   a quarantined generation before acknowledging its local containment.
   Kernel state binds each fresh token to the exact storaged service epoch
   and a live signed DVM generation. Vfsd checks before and after staging a
   cache hit; a failed or different proof refuses delivery, including the
   same-generation reproof case. A changed token requires remount before
   refilling: existing FAT maps were admitted under the old proof. The
   readiness watcher uses the kernel token in this mode, because a replaced
   storaged may restart its own sequence at the previous value. This keeps
   policy in Ring 3. A freely
   mapped status page by itself could lag DVM withdrawal, quarantine, or
   endpoint replacement; it cannot be the sole authoritative check.
3. Clean FAT file pages live in a `VfsPolicy`-controlled Ring 0 clean page pool
   (`kernel/compat/src/vfs_clean_cache.rs`, up to 8,192 4 KiB frames = 32 MiB,
   fed via `SYS_RUSTOS_VFS_CLEAN_CACHE_BROKER` and prewarmed at writable `/data`
   mount via `VFS_CLEAN_CACHE_OP_PREWARM`), while `vfsd` retains all policy
   (path resolution, permissions, `MapRegistry` extent planning, writes, and
   invalidation). Pages are indexed by `(volume instance, directory-entry
   object, page_index)` and bound to `(read-map generation, proof serial,
   file_len, vfsd_epoch)`. Cache hits copy pinned frames directly in Ring 0
   after revalidating live `vfsd` epoch, `storaged` lease, proof serial, and
   signed DVM generation (`verify_live_clean_cache`), avoiding the `vfsd` IPC
   hop when `inotify` has no active watches; cold sequential misses of
   pages for `>= 32 KiB` page-aligned mapped reads in `vfsd` read ahead up to `512 KiB`
   into the Ring 0 clean pool (`OP_SUPPLY`). The same proof admits clean pages
   on read-only FAT. `PREAD64` with `arg2=VFS_PREAD_HINT_SEQUENTIAL` marks a read
   from the kernel's live cursor without changing positioned wire semantics.
   For an immutable FAT file, a nonzero-offset hinted read of at most 4 KiB
   may fill a 32 KiB, page-aligned window clamped to the open file length. The
   new policy skips offset-zero reads, explicit small `pread`s, mutable and
   non-FAT files, and active inotify watches. A failed, short or unproved fill
   falls back to the exact demand; only the requested bytes are returned and
   the existing copyout path advances the cursor. Intra-syscall read chunks recheck
   `try_read_range` before issuing additional `PREAD64` IPCs, while writable bindings
   also buffer mapped in-place overwrites in Ring 0 (`SlotState::Dirty`, up to 8 MiB /
   2,048 4 KiB pages, validated against `dvm_generation`) and drain dirty batches back
   to `vfsd` via `OP_DRAIN_DIRTY`/`OP_ACK_DIRTY`. `services/storaged` pipelines grouped
   writeback batches up to 32 concurrent DVM write tickets (`write_group_pipelined` +
   `DVM_WAIT_TICKET_SET`), and `libs/storage-fat` + `vendor/rust-fatfs` maintain a
   per-directory `dir_index` (`entry_at`, `scan_slots`, `generate_short_name_with`,
   `write_new_file_at`) alongside `rootd` combined open/close ops (`33`/`34`) and
   `/data` fast-path routing in `vfsd`. Writes, truncate, rename, unlink,
   `MapRegistry` revocation or eviction, `SHARED_PATH_FILES` promotion, and
   remounts retire the affected identity (and block stale re-supply via
   monotonic generation tombstones), while `DVM_BLOCK_FEATURE_WRITEBACK` on
   writable DVM block headers avoids per-write `fdatasync` barriers between
   explicit `fsync`/`flush` barriers, and non-`O_APPEND` non-empty
   `VFS_WRITE_FLAG_CURSOR_SYNC` writes skip synchronous per-chunk `rootd`
   cursor checkpoints (retaining in-session replay and relying on Ring 0's live
   `kernelCursor`). `libs/storage-fat` buffers writes in an
   8 MiB `SharedDevice` dirty writeback pool of 4 KiB windows with per-sector
   validity (`FatDisk::flush` defers draining
   under `writeback_no_barrier`), serves mapped reads via `SharedDeviceOverlay`
   so dirty writes never force unrelated clean reads to flush, caches
   `(FAT + dir entry)` dependencies in `write_maps` for O(1) in-place mapped
   writes (`FatVolume::write_mapped_at`), and caches directory first clusters
   and resolved mount entries. Explicit `FatVolume::flush()` (`fsync`/`sync`)
   and `unmount()` drain dirty blocks in batched `write_batch` groups (up to 32 runs)
   and issue the device barrier. Fallback local `storage_fat::FilePages` remains active only
   when Ring 0 clean cache is disabled or in unit tests.

## Mapping and lifetime boundaries

Inline file reads, detached bulk reads, and eager private-map fills
(`read_source_range`) check the Ring 0 clean page pool first and fill it on
mapped DVM reads. The private mapping still owns its destination frames and COW
semantics. The mutable `MAP_SHARED` promotion retires the file from the Ring 0
clean pool and seeds its existing `vfsd`-owned memfd from the checked read map,
then ordinary reads and writes use that live memfd, not clean pages. When any
`inotify` watch is active, `vfsd` sets `VFS_CLEAN_CACHE_FLAG_INOTIFY_ACTIVE` so
reads fall through to `vfsd` for `IN_ACCESS` delivery. The pool does not retain
dirty pages, change `fsync`/`msync`, or change mapping or EOF guards. It does
**not** implement full pager-backed FAT `MAP_SHARED`, shared physical frames for
arbitrary private mappings, or lazy writeback/revocation of existing mapped PTEs.

## Measurement

Use the [FAT32 disk suite](../commands.md#fat32-disk-benchmark-suite) with the
same writable seed and interleave cohorts where possible. A diagnostic build
with `RUSTOS_VFS_READ_PROFILE=1` records one in 32 small-read observations:
`rpc_decode_ns` includes the inner storage work, `user_copy_ns` is actual
copyout, and `info_ns`/`block_copy_ns` are separate nested VFS samples (not
additive and not correlated by request). Report uninstrumented throughput
separately; the debug log itself affects timing. Diagnostic builds can set
`RUSTOS_VFS_FIXED_READ_REPLY=1` (fixed reply), `RUSTOS_VFS_RPC_READ_PROOF=1`
(legacy INFO, no file pages), or `RUSTOS_VFS_BLOCK_PAGES_ONLY=1` (local proof,
no file pages). The untimed suite checks MAP_PRIVATE COW, MAP_SHARED writes
in both directions, `msync`, and truncate. Native tests cover same-generation
reproof, overlap and slot reuse, and losing the proof during a staged copy.

### KakaoTalk startup: small reads on read-only FAT

An earlier sample trace attributes roughly 36,900 four-byte cursor reads to
`/apps/kakaotalk/full_version.info`, not to skin images or CJK fonts. Two
uninstrumented KVM boots per build used the same 4-vCPU read-only DVM-shmem
setup and `--launch-desktop kakaotalk.desktop --hold-seconds 50 --timeout 60`.
Before the compositor first logged two mapped Wayland windows (desktop plus
KakaoTalk updater), storaged's last periodic cumulative read count went from
151,552 in both controls to 94,208 in both candidates (about 38% fewer, including
system I/O; the counter is logged in 1,024-read increments). Time from the
launch marker to that compositor log was 32.132/29.105 s before and
30.046/30.073 s after read-ahead alone. A follow-up removed the per-open
`FSTAT` round trip in `NtCreateFile`/`NtOpenFile` by using the type already
returned by `OPENAT`. With both changes, two more boots logged 94,208 reads
and reached the same compositor marker at 28.881/28.889 s.

The next batch added a bounded read-only physical block cache, proof-checked
FAT directory slots, local NT disk-type queries and bulk reads for PE sections.
A diagnostic run reached the compositor marker at 22.933 s, with the last
storaged sample at 19,456 reads. Open profiling then localized the growing
cost to a vfsd metadata turn: the shared service allocator linearly scanned
fragmented spans while holding its heap lock. The allocator now uses an
intrusive address-ordered AVL index over free spans with subtree maximum sizes,
exact neighbor coalescing and no new allocation under the lock. Fit search can
still inspect multiple candidates for over-aligned requests. Futex contention
and the unlocked `mmap` growth boundary are unchanged.

On the signed, uninstrumented AVL image, `avl-1` reached the slow-present
marker at 10.341 s. `avl-2` passed smoke but created updater children at
+20.236 s and did not emit that marker. It logged two five-second bulk IPC
calls; their replies were present while the callers were still blocked, so
neither disk work nor an invisible window can be inferred from that log.

Live DVM scanout sampled about once a second independently brackets when the
updater became visible. Bounds conservatively include capture request/response
time (the updaters were absent in the preceding captures):

| Run (`logs/kakao-read/`) | vCPUs | Time to first visible updater |
| --- | ---: | ---: |
| `avl-pixels-4` | 4 | ~9.9–11.0 s after automatic launch |
| `avl-confirm-4` | 4 | 10.1–11.2 s after automatic launch |
| `avl-pixels-16` | 16 | ~10.1–11.2 s after automatic launch |
| `avl-click-gtk-16b` | 16 | 11.2–12.4 s after tablet click (10.5–11.7 s after runtime launch) |

All four guests passed the 50 s hold. `logs/kakao-read/scanout-verdict.out`
records the last absent and first matching capture against a visually checked
updater title crop. The title was also present at the last capture in each run.
The click run forced the GTK display
backend in the host harness to expose its tablet socket; unlike interactive
`kvm-run`, it still used the offline smoke topology. None reproduced the
previous 16-vCPU reply timeout. These bounds are for the **updater**, not the
main/login window. The offline runs had no DVM network transport. The IPC tail
stall was not ruled out by this small cohort.

A subsequent static optimization pass removed the redundant user-argument
reads on NT read/write and the extra name decode on NT open, made vfsd stat
borrow the resolved volume and relative path, and removed the bulk memfd
bounce copy for kernel section reads. It also corrected exact-wait retry
custody across paired dissolution, routed queued handoff completion through
bounded reply consumption, and tightened FAT proof and alias checks. The
static findings do **not** establish which interleaving affected `avl-2`, or
identify the cause of the separate ~2 s `NtWaitForMultipleObjects` interval.
The timings above predate this pass; it was not built or benchmarked.

### `wb11` to `wb16` follow-up

A diagnosis boot with the output filename corrected (`/data/dbench.out`)
measured 210.12 ms for writes, 198.04 ms inside the FAT write path, and
186.58 ms in dirty flushes through the first `fsync` (33,292 blocks). The
first `fsync` took 21.40 ms, so about 165 ms of this flush work was already
paid during `write()`; deferring it would not improve `write+fsync`. These
probe results are not part of the uninstrumented cohorts.

The legacy rootd request was 4,432 bytes, not 64 KiB. Its short replacement
starts at 64 bytes and transmits only the checkpoint data; checkpoint
authorization and journal commit order are unchanged. The actual 64 KiB
replies on hot control operations were on the kernel↔vfsd leg. That leg now
sends a 40-byte header and only the `OPENAT` path when present. Compat retains
the received allocation without copying or zero-filling a replacement. Rootd avoids
whole-ledger tombstone scans; the kernel journal avoids scanning all retained
operations for every append. Storaged write completions are 64 bytes, and FAT
flush assembles contiguous runs from its sector-valid dirty windows. Cache
admission still verifies the signed transport header; a nonfinal VFS I/O
unpin no longer takes the descriptor registry lock.

Three-boot medians (same 16 MiB seed; Linux control re-run alongside `wb15`):

| Metric | `wb11` | `wb15` | `wb16` | Linux, fresh |
| --- | ---: | ---: | ---: | ---: |
| First read, MiB/s | 360.43 | 442.45 | 342.27 | 664.57 |
| Repeat read, MiB/s | 4,846.29 | 9,701.94 | 9,874.42 | 10,503.82 |
| Sequential write + fsync, MiB/s | 58.81 | 78.83 | 66.03 | 78.92 |
| Random read, IOPS | 569,990 | 494,846 | 360,942 | 1,071,641 |
| Random read p99, µs | 2.08 | 2.19 | 2.08 | 1.33 |
| Random write, IOPS | 593,348 | 531,623 | 561,112 | 589,473 |
| Random write p99, µs | 2.83 | 2.79 | 2.98 | 2.37 |
| Random write + fsync, IOPS | 28,220 | 14,701 | 14,536 | 51,157 |
| Small copy, files/s | 892 | 982 | 987 | 10,414 |

`wb15` approached sequential write parity, but `wb16` did not reproduce it.
`wb16` repeat read is 94% of the fresh Linux control. Neither `wb15` nor
`wb16` showed uniform improvement. In particular, `wb16` random read took
0.67–1.51 ms across boots, and random write+fsync was slower than `wb11` in
every `wb16` boot. These cohorts do not isolate whether the variation is
inside the guest, in the relay, or in host scheduling/media. Keep a paired
control before claiming that a change causes or fixes a particular regression.

The remaining differences are not explained by wire lengths alone. Small-file
copies still need separate authorized VFS open/close turns, billing and exact
checkpoint retirement. Reducing that gap requires measuring those complete
turns before designing a dedicated, bounded checkpoint lane; dropping recovery
or billing is not a performance fix. For random write+sync, measure group fill,
DVM relay execution, and the final media barrier separately. The DVM worker
still executes one write at a time even when storaged has several tickets in
flight. A parallel relay must preserve flush ordering, prefix confirmation and
quarantine before it can replace that path.

### `wb17`: writeback wait attribution and fixes

All diagnostics ran on the same one-vCPU RustOS workload and seed, in
successive three-boot groups; no alternating control boots. The temporary
probes printed only phase aggregates. `build/read-path/wb17-probe/analyze.py`
joins storage and DVM records by the actual FLUSH request ID, identifies the
random phase from enclosing application records, and checks exact byte/run
conservation. FAT, `storaged` and DVM counted all **2,097,152 bytes in 467 write
requests** in each random `fsync` (33 FAT groups). Within RustOS, ordered TSC
intervals were calibrated against the guest monotonic clock; DVM intervals
use its own monotonic clock. No timestamps were subtracted across guests.
Parent and child durations, or overlapping worker/supervisor durations, must
not be added as exclusive time. Exact console record fragments are joined
before checking counts; missing or unmatchable fields fail the analysis.

- Baseline random `fsync`: 19.93–40.18 ms. FAT assembly/retirement was
  0.42–0.46 ms; relay `pwrite` calls were 0.94–1.16 ms. Storaged spent
  9.63–24.94 ms waiting for write completions. Device barriers took
  4.56–8.70 ms. The write copy was a separate, repeatable sequential cost:
  13.68–14.90 ms for 17,044,992 bytes (276 requests).
- Aligned SSE4.1 WC loads reduced the sequential slot copy to 0.85–1.26 ms
  under the same byte count. Rechecking the producer at a write snapshot's
  end reduced random watchdog ACK rendezvous from 41–65 to 33–34. Both keep
  per-request validation, supervisor-only completion publication, and the
  real media barrier. Copy fallback remains available without SSE4.1.
- Even after those two changes, all 107 timed park returns in the next three
  random flushes observed a block IRQ; sums from **last IRQ to parked task
  resume** were 13.13–20.77 ms. This measures the guest wake-to-run delay,
  not time in FAT, Linux `pwrite`, or a missing completion interrupt.
  Giving an already-published local reschedule an earlier clockevent reduced
  that sum to **0.61–1.96 ms** across the three following diagnostic boots.
  Parks of about 250 µs or more fell from 31/27/20 to 0/2/0. End-to-end
  random `fsync` was 12.98–17.11 ms with the earlier edge enabled. The timer
  does not change task priority, quantum accounting, or remote IPI routing.
- Some cached-read outliers were still large (one timed operation took
  810 µs while the median in that set was 1.32 µs). That exposes why total
  read IOPS vary, but does not identify whether those outliers are a RustOS
  preemption, another code path, or a host/vCPU stall. No cached-read fix is
  claimed from those observations.

Final uninstrumented three-boot medians (`build/read-path/wb17-checks/summary.tsv`):

| Metric | `wb16` | `wb17` | Recorded Linux |
| --- | ---: | ---: | ---: |
| Sequential write + fsync, MiB/s | 66.03 | 138.11 | 78.92 |
| Random write + fsync, IOPS | 14,536 | 26,627 | 51,157 |
| Random write, IOPS | 561,112 | 603,481 | 589,473 |
| Random read, IOPS | 360,942 | 533,628 | 1,071,641 |
| Random read p99, µs | 2.08 | 7.04 | 1.33 |
| First read, MiB/s | 342.27 | 247.53 | 664.57 |
| Repeat read, MiB/s | 9,874.42 | 6,852.34 | 10,503.82 |
| Small copy, files/s | 987 | 937 | 10,414 |

Every final sequential write+sync boot exceeded the recorded Linux median
(119–139 MiB/s). Random fsync improved versus `wb16`, not versus `wb11`
(28,220 IOPS), and runs remained below the Linux reference. First/repeat
read and random-read p99 regressed relative to `wb16`; these are unresolved,
not evidence of global Linux parity.
