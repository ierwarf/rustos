# Session Handoff

Dated resume head for genuinely open, disconnected, or unverified work.
Completed sessions and historical benchmarks prior to 2026-12-29 live in `git log`
(e.g. `git show HEAD:docs/ai/session-handoff.md`). Resume from
`git status --short`, `git log -1`, and [task router](task-router.md).

## Pre-Release Stabilization Batches 1–4 (Lock Contracts, Hardening, Ring 3 Decoupling, 1–8 vCPU Matrix) — 2026-12-29 (unsealed, no commit after `350967e0`)

- **Constraints preserved:** No commit/push; `~/.local/share/rustos-disks/os.img` untouched; `sudo modprobe` not run; no feature additions or weakened contracts; microkernel Ring 0 mechanism / Ring 3 policy split preserved.
- **Completed in Batch 1 (Ring 0 & Ring 3 lock-contract audit + fixes):**
  - **Ring 0 lockdep & sleepable contracts:**
    - `kernel/nucleus-core/src/util/lockdep.rs`, `lean_acquire.rs`, `guard_release.rs`: added `LockClass::FutexWaiterPeer = 105`, O(1) `begin_sleepable_hold`/`end_sleepable_hold` wired into `task_holds_sleepable_lock`, `#[repr(transparent)]` + `TrackedSpinLock::lock_ordered_pair`, pending-depth tracking on `lock_lean`/`lock_lean_irq` + `try_lock_lean()`, debug-mode `pop_lean` order/underflow assertions.
    - `kernel/ps/src/multitask/process_state_lock.rs`: shipping `FAST_OWNER_BIT` fast path now tracks `begin_sleepable_hold`/`end_sleepable_hold` + `self.owner`; `wake_first_live_waiter` masks IRQs; added `SCHED_SPIN_LIMIT`.
    - `kernel/compat/src/user/syscall/linux/kernel_vfs/dir_cursor.rs`: `begin_sleepable_hold`/`end_sleepable_hold` + wake-one (`release_and_pop_first`).
    - `kernel/io-manager/src/sync.rs`: Dekker `waiter_count` skips uncontended `waiters.lock()`; IRQ `try_lock` no longer pollutes sleepable `CLASS` as IRQ-safe.
  - **Ring 0 contention, futex, IPC, and HAL locks:**
    - `kernel/compat/src/user/syscall/linux/service_ops/futex_thread.rs` (+ tests): 64 `CachePadded` `FUTEX_SHARDS`, `lock_ordered_pair` cross-shard requeue + `FUTEX_REQUEUE_SEQ`, zero-alloc-under-lock `spare_slots`, bounded `FUTEX_WAKE_OP` CAS (`64×64`), expired-deadline fast path, read-only non-private `FUTEX_WAIT`/`WAKE`/`REQUEUE`.
    - `kernel/mm/src/memory/kmem_charge.rs`: `try_peer` drops lock before `Arc::new`.
    - `kernel/io-manager/src/input/wait_queue.rs`: `arm_input_waiter` pre-grows spare `Vec` outside IRQ-masked lock.
    - `kernel/io-manager/src/io/dvm_gpu_rpc.rs`: `DeferredWakeBatch` wakes outside `STATE.lock()` + stack formatting in `accept()`.
    - `kernel/hal/src/arch/{rtc.rs,acpi.rs,clock.rs}`: `CMOS_LOCK`, `ACPI_STATE`, `TSC_FACTS` migrated to `TrackedSpinLock<_, HalFirmware>`.
    - `kernel/ps/src/multitask/scheduler/runqueue.rs`, `kernel/hal/src/arch/tlb_shootdown.rs`, `kernel/mm/src/memory/heap.rs`: `CachePadded` on `REMOTE_WAKE_MAILBOXES`, `Mailbox` 2D grid (+ backoff), and `HeapCore::{shards,caches}`.
    - `kernel/compat/src/user/syscall/linux/ipc_ops{.rs,/fast_call.rs,/registers.rs,/service_calls.rs,/service_grants.rs}`: enforced `user_service_call_admits_rendezvous` on `SYS_RUSTOS_IPC_CALL` & `SYS_RUSTOS_IPC_REGISTER_CALL`; raised `SERVICE_GRANT_CACHE_WAYS` `4 -> 16`, `MAX_SERVICE_CALL_GRANTS` `32*16 -> 256*16`; made `SERVICE_ENDPOINT_WAITERS` allocation-free under lock.
  - **Ring 3 concurrency & contracts:**
    - `services/pagerd/src/{worker_gate.rs,main.rs}` (+ `formal/ring-proofs.d/pagerd_worker_gate.tsv`, `formal/concurrency-triangle.toml`): 3-state futex-parking `PagerStateLock` + `COLD_VFS_MAX_CONCURRENT = 2`.
    - `services/syscalld/src/win32_registry.rs` (`Cargo.toml`): `spin::RwLock` -> `ParkMutex` + `AtomicBool`, removed `spin` dep.
    - `libs/rustos-svc-runtime/src/allocator.rs` (+ `formal/ring-proof-kernel/src/allocator_upper_concurrency.rs`): 1 s futex timeout + `sleep_millis(1)` error fallback.
    - `services/vfsd/src/{storage_gate.rs,storage_owner.rs,snapshot_worker.rs,block/stage.rs,volume_watch.rs,state_storage/mount_lifecycle.rs}` (+ `formal/ring-proofs.tsv`): `SPINS_BEFORE_PARK` `4_096 -> 64` + TTAS, `park_on` backoff, `futex_wake(..., 1)`, `READ_STAGE` init outside lock, `volume_watch` pre-opens boot disk + extra disks outside `VFS_STORAGE`.
    - `services/netd/src/{sharding.rs,service_loop.rs}`: `FlowRouteTable` `Arc<HashMap>` CoW snapshot released before Shard 0 turn.
    - `docs/ai/core-engineering-contract.md`, `docs/ai/service-concurrency-contract.md`: aligned lockdep and Work-class table.
- **Completed in Batch 2 (Checklist Items 1-2, 2-1, 2-2, 2-3, 3-1):**
  - **1-2 Warning & dependency cleanup:** removed unused `spin` from `services/vfsd/Cargo.toml` and `services/rootd/Cargo.toml`; cleaned unused imports/variables in `libs/storage-fat` (0 warnings), `services/vfsd` lib (0 warnings), `kernel/ipc-runtime/src/ipc/mod.rs` (0 warnings), and `kernel/mm/src/memory/heap/tracker.rs` (0 warnings).
  - **2-1 Ring 0 raw-spinlock heap alloc/dealloc & busy-poll elimination:**
    - `kernel/ps/src/user/pipe.rs`: `PipeShared::drop` uses `self.state.get_mut().pages.clear()`.
    - `kernel/compat/src/user/syscall/linux/service_ops/vfs_path_cache.rs` & `ipc_helpers/vfs_ipc.rs`: `CachedReply::Heap(Arc<[u8]>)` / `LookupHit::Heap(Arc<[u8]>)` (zero alloc under shard lock).
    - `kernel/ps/src/user/memfd.rs`: immutable `name: String` moved onto `MemfdObject` (lock-free `path()`); `frames` pre-allocated outside `object.state.lock()`; `state` dropped before `Arc::new(MemfdMappingToken)`.
    - `kernel/compat/src/user/sysops/virtgpu_render/state.rs` (`DEAD_CONTEXTS`) & `kernel/compat/src/user/syscall/windows/nt_dispatch/file_io.rs` (`DELETE_ON_CLOSE_FDS`): spare-`Vec` swap outside lock.
    - `kernel/compat/src/user/syscall/windows/sync/objects.rs`: removed O(n) `named.retain(...)` on every `create_object`/`open_object`, drop displaced entry outside lock.
    - `kernel/compat/src/user/syscall/linux/kernel_vfs/locks.rs`: replaced `multitask::yield_now()` busy-poll in `set_lock`/`flock_op` with scheduler-parked `NodeLockState.waiters` + wake-after-unlock; drop removed `NodeLockState` outside `LOCK_TABLE.lock()`.
    - `kernel/ps/src/user/epoll.rs`: `detach_for_retire` and `purge_object_detached` drop removed `EpollInstance`/`BTreeSet` outside `EPOLL_REGISTRY.lock()`.
    - `kernel/compat/src/user/syscall/linux/mm_broker_ops/library_map.rs` & `kernel/ps/src/user/handles/virtgpu_prime.rs`: moved `String::from` and `Vec::with_capacity` outside raw spinlocks.
  - **2-2 Ring 3 `netd` & `vfsd` decoupling:**
    - `services/netd/src/{sharding.rs,socket_lifecycle.rs,inet_datagram/bind.rs,inet_tcp/connect.rs,inet_tcp/listen.rs}`: sharded `SocketDirectory` into `DIRECTORY_SHARDS = 16` `RwLock` buckets (`with_write_for`/`install_unpublished_inet_for`) preserving lock order `SocketDirectory -> PortRegistry -> FlowRouteTable -> ShardState`; added non-final `close()` (`refs > 1`) fast path skipping directory & port locks.
    - `services/vfsd/src/{fsync_lane.rs,read_lane.rs}`: raised `SLOTS` `8 -> 32` (`docs/ai/service-concurrency-contract.md` updated); `volume_watch.rs` + `mount_lifecycle.rs` pre-open extra disks `1..disk_count` outside `VFS_STORAGE`.
  - **2-3 Static audit hardening:**
    - `formal/check-kernel-lock-nesting.py`: added `RAW_ALLOC_RE` (`alloc::format!`, `format!`, `Arc::new`, `Box::new`, `Vec::with_capacity`, `String::from`, `String::with_capacity`) + self-test; **771 files scanned, 0 findings**.
    - `formal/check-ring3-concurrency.py`: added `spin::RwLock*` rejection and extended scan to `libs/rustos-svc-runtime/src` & `libs/storage-fat/src`; **494 files scanned, 0 findings**.
  - **3-1 `gpu-prime-render-fence errno=110` diagnosis:**
    - Root cause in `build/syzkaller/campaigns/lock-contract-verify/findings/ep0000-net-epoll-v8-clean/ep0000-net-epoll-v8-clean-dvm.log`: `rustos-dvm-display.c:2357-2432` enforces the hard commercial 500 ms `GPU_PIPELINE_PRIME_MAX_NS` (also verified by `rustos_dvm_ivshmem_uio.c:1098`) across `rustos_gpu_runtime_open()` + dmabuf import + bootstrap draw + `gpu-prime-render-fence`, entering `terminal_gpu_quarantine` (`quiescence=unproven`) when cold 8-vCPU fuzz-boot virgl contention hit `elapsed_ms=504`. Intentional safety contract (not weakened). Did not recur in any of the matrix runs below, including `--host-cpu-pressure 100`.
- **Completed in Batch 3 (Deep Ring 0 Implicit-Alloc Removal + `vfsd` Phase 4 Per-Mount Media I/O Decoupling):**
  - **Ring 0 implicit spinlock heap alloc/dealloc removal:**
    - `kernel/compat/src/vfs_clean_cache/{state.rs,pool.rs}`: `install_buckets` returns displaced bucket `Vec` to drop outside `CACHE.lock()`; `sync_epoch` eliminates both `resident_slots` and `dirty_keys` `Vec` allocs under `CACHE.lock()` (direct slot index scan + `dirty_index.range(...)`).
    - `kernel/ps/src/user/epoll.rs`: `epoll_snapshot`, `epoll_ready_snapshot`, and `epoll_purge_object` pre-allocate/reserve output `Vec`s outside `EPOLL_REGISTRY.lock()`; `epoll_ctl_with_notifications` drops displaced `candidates` `VecDeque` and empty reverse-index `BTreeSet` outside `EPOLL_REGISTRY.lock()`.
    - `kernel/compat/src/user/syscall/linux/kernel_vfs/inotify.rs`: `QueuedEvent.name: Option<Arc<[u8]>>` allocated once outside `TABLE.lock()`; pre-allocated `to_wake`/`evicted`/`arms` and outside-lock drop of evicted events, drained names, and removed `Instance`s.
    - `kernel/compat/src/user/syscall/windows/job.rs`: replaced `WIN32_EXIT_STATUSES` `VecDeque` with zero-alloc inline `ExitStatusRing`; outside-lock `JobObject` construction/drop and reserve-retry `pids` copy (`JobScalarSnapshot`) in `nt_query_information_job_object`/`nt_set_information_job_object`.
    - `kernel/compat/src/user/syscall/windows/dir_notify.rs`: `LocalDirWatch.events` stores `(action, Arc<str>, rel_start)` built once outside `WIN32_PENDING_DIR_NOTIFIES.lock()`; event serialization and removed `PendingDirNotify`/`LocalDirWatch` drops run outside the lock.
  - **Ring 3 `vfsd` Phase 4 per-mount media I/O decoupling:**
    - `services/vfsd/src/storage_owner.rs` & `docs/ai/service-concurrency-contract.md`: documented lock order `DRAIN_GATE -> { VFS_STORAGE (short in-memory table/cache), per-mount FsVolume (ParkMutex / storaged IPC) }`, never holding `VFS_STORAGE` across decoupled media calls.
    - Read/metadata paths decoupled outside `VFS_STORAGE`: `path_metadata` (`state_storage.rs`, `metadata_dir.rs`), `render_getdents_payload` (`metadata_dir.rs`), `resolve_path_follow` & `resolve_path_with_base` (`resolve.rs`), `statfs_path_unlocked` & `readlink_path_unlocked` (`posix_ops.rs`, `write_ops.rs`, `path_lookup.rs`).
    - Mutating mount paths decoupled outside `VFS_STORAGE` with pre/post `cache_generation` bump & invalidation: `write_at_path_unlocked` & `truncate_path_unlocked` (`write_flush.rs`, `write_ops.rs`), `mkdir_path_unlocked` (`namespace_ops.rs`, `write_ops.rs`), `symlink_path_unlocked`/`mknod_path_unlocked`/`chmod_path_unlocked` (`posix_ops.rs`, `attr_ops.rs`), and `open_on_mount_unlocked` (`mount_open_close.rs`, `open_publish.rs`).
- **Completed in Batch 4 (Win32/Ring 3 DoS & Leak Hardening + Final `vfsd` Mount Op Decoupling — uncommitted atop `350967e0`):**
  - **Ring 0 Win32 object-table hardening & leak prevention:**
    - `kernel/ps/src/user/memfd.rs`, `kernel/ps/src/api.rs`, `kernel/compat/src/user/syscall/windows/fs_object.rs`: added `MemfdObjectRef`/`WeakMemfdObject`; `WIN32_NAMED_SECTIONS` now uses `Weak` backing for ordinary user named sections (`Pinned` reserved for `\KernelObjects\*`) so frames/Job quota free immediately on last close/unmap, enforces `MAX_WIN32_NAMED_SECTIONS = 256` with outside-lock dead-entry reaping, upgrades without `Arc::new` under spinlock, and checks `memfd.truncate` errors instead of ignoring them.
    - `kernel/compat/src/user/syscall/windows/job.rs`: added `MAX_WIN32_JOBS = 256` and `MAX_PIDS_PER_WIN32_JOB = 1024`.
    - `kernel/compat/src/user/syscall/windows/dir_notify.rs`: added `MAX_WIN32_DIR_WATCHES = 256` and `MAX_WIN32_PENDING_DIR_NOTIFIES = 256`.
    - `kernel/compat/src/user/syscall/windows/sync/objects.rs`: added `MAX_WIN32_NAMED_SYNC = 1024` with on-ceiling dead `Weak` key reaping dropped outside `WIN32_NAMED_SYNC.lock()`.
  - **Ring 3 service table bounds:**
    - `services/syscalld/src/win32_compat.rs`: bounded `FILE_RANGE_LOCKS` (`MAX_FILE_RANGE_LOCK_PATHS = 1024`, `MAX_FILE_RANGE_LOCKS_PER_PATH = 256`, `MAX_FILE_RANGE_LOCKS_TOTAL = 4096`).
    - `services/vfsd/src/main.rs`: wrapped `PROC_SNAPSHOTS` in `ProcSnapshotStore` bounded to `MAX_PROC_SNAPSHOT_ENTRIES = 2048` and `MAX_PROC_SNAPSHOT_TOTAL_BYTES = 16 MiB` with outside-lock eviction.
  - **Ring 3 `vfsd` Phase 4 completion:**
    - `services/vfsd/src/state_storage/posix_ops.rs`, `services/vfsd/src/state_files/attr_ops.rs`: decoupled `chown_target_unlocked` and `set_attrs_path_unlocked` (`utimensat`) outside `VFS_STORAGE`.
    - `services/vfsd/src/state_storage/namespace_ops.rs`, `services/vfsd/src/state_files/write_ops.rs`: decoupled `unlink_path_unlocked` (`unlink`/`rmdir`/orphan-park) and `rename_paths_unlocked` (normal + open-file FAT orphan rename) outside `VFS_STORAGE`.
    - `services/vfsd/src/lookup_lane.rs` & `docs/ai/service-concurrency-contract.md`: raised `LOOKUP_LANE` `SLOTS` `8 -> 32`.
- **Verified evidence (Batches 1–4):**
  - Static & build: `git diff --check` clean; `check-kernel-lock-nesting.py` (771 files, 0 findings) & `check-ring3-concurrency.py` (494 files, 0 findings) passed; `cargo xtask check` (`RC=0`); `cargo xtask formal-contracts check` (`models=162 flows=86 transitions=1051 witnesses=1629`); `cargo xtask build` (`RC=0`, `stage: total=3.830s`).
  - Unit & ring proofs: Batch 4 (`kernel-ps` memfd 25/25, `kernel-compat` windows 51/51, `syscalld` `win32_compat` 5/5, `vfsd --lib` 365/365); Batch 1–3 (`kernel-ps` 65+19, `kernel-compat` 25+65 + `futex_thread`, `kernel-ipc-runtime` 131/131, `storage-fat` 84/84, `rootd --features host-test` 209/209, `netd` 216/216, `formal/ring-proof-kernel` Loom+Shuttle `pagerd_worker_gate`/`storage_gate`/`allocator_upper`).
  - Batch 1 8-vCPU syzkaller (`RUSTOS_PROFILE=fuzz`): `net-epoll` 60s clean (`rc=0, exec=2034, cover=5493, crit=0, warn=0`), `fat-rw` clean+fault (`crit=0`), `linux-ext` clean+fault (`crit=0`), `brokers` clean+fault (`crit=0`), `virtgpu-exec` clean (`crit=0`).
  - Batch 2 9-cohort KVM smoke matrix (`KVM_RUSTOS_MEMORY_MIB=4096`, `--no-build`, logs in `build/stabilization-matrix/`): `1/2/4/8 vCPU` `--min-ui-fps 50` (`568/535/327/563 ms`), `8 vCPU` `--app-dmabuf-probe --app-dmabuf-virtio-gpu` (`199 ms`), `--mesa-virgl-probe` (`193 ms`), `out-sim --gpu-pool-mib 256 --gpu-pool-probe` (`289 ms`, `P1..P8` passed), `--host-cpu-pressure 50` (`625 ms`) & `100` (`2415 ms`) — **9/9 RC=0**.
  - Batch 4 KVM smoke verification (`KVM_RUSTOS_MEMORY_MIB=4096`, `--no-build`, logs in `build/stabilization-matrix-b4/`):
    - `8 vCPU` `--gui-dvm-surfaces --dvm-gpu-rpc --min-ui-fps 50`: **RC=0**, `terminal_ms=563` (idle host)
    - `8 vCPU` `--gui-dvm-surfaces --dvm-gpu-rpc --host-cpu-pressure 50`: **RC=0**, `timing profile host-cpu-pressure=50% workers=8 of 16`, `terminal_ms=424`
    - `8 vCPU` `--gui-dvm-surfaces --dvm-gpu-rpc --host-cpu-pressure 100`: **RC=0**, `timing profile host-cpu-pressure=100% workers=16 of 16`, `terminal_ms=1928`
    - `8 vCPU` `--storage-dvm-only`: **RC=0**, `scenario=storage-boot events=2 terminal_ms=95`

## Remaining Pre-Release Stabilization Checklist (Open / Unverified)

1. **Formal Verification Seal (`1-1`, mandatory push/release gate):**
   - Run `bash formal/verify-all.sh --profile pr` (and `--profile nightly` for uncached mutation + witness audit before release tag) so the formal seal matches the current tree and clears the `formal profile pr is not sealed` KVM warning.
   - Re-run `formal/ring-proof-kernel` Loom+Shuttle after any further concurrency edits.
2. **Remaining Compiler Warning Cleanup (minor residual debt):**
   - `services/vfsd` bin (`state_storage/*.rs`, `state_files/*.rs` unused imports), `services/netd` (8 unused test-only imports in `inet_datagram.rs`, `inet_stack.rs`, `inet_tcp.rs`), `kernel/ps` (6 unused imports + 4 `private_interfaces` warnings), `kernel/nucleus-core` (4 warnings), `kernel/compat` unused variables.
3. **Recovery & Storage Stability Verification (`3-2`, `--storage-dvm-only` passed in Batch 4):**
   - Run `cargo xtask kvm-smoke --no-build --rustos-vcpus 8 --recovery-probe all`.
   - Investigate/fix the 2 pre-existing `fsck.fat -n` boot-sector warnings on `build/syzkaller/rustos-syz.img` (`part1` boot-sector label `'RUSTOS'` missing in root dir; `part2` boot sector vs backup diff; zero cluster corruptions).
4. **Long-Duration Soak, Fuzzing & Performance Baseline (`4`):**
   - Run multi-hour 8-vCPU soak (`--soak-seconds 600+` or `tools/agent/syzkaller-campaign.py` multi-epoch across `net-epoll`, `fat-rw`, `linux-ext`, `brokers`, `virtgpu-exec`, `amdgpu-pool`) verifying flat `debug-oracle:` `8K`/heap/phys_free/tasks/procs and zero lockdep/DVM warnings.
   - Rebuild `syz-executor` against updated `build/syzkaller/executor/syscalls.h` and stage into `build/syzkaller/rustos-syz.img` so `round59-brokers.cfg` exercises the 85 `SYS_RUSTOS_*` calls; stage/re-run expanded `apps/wayfuzz` and `apps/windows/nt-perffuzz`.
   - Record 1-vCPU vs 8-vCPU `ipcbench` / UI FPS / `terminal_ms` stabilization baseline (and real-app checks: `Chrome`/`tetr.io`, physical GPU passthrough if hardware available).
5. **Documentation Sync & Final Stabilization Commit (`5`):**
   - Sync `formal/COVERAGE.md` and `formal/CONFORMANCE.md` if any contract/witness inventory changed, verify `cargo xtask dev-plan`, then create the signed stabilization commit (with user authorization).
6. **Latent `uiserver` crash-loop display surface / snapshot frame reclamation bug (observed in 2026-12-30 bare-metal Boot #4 `rustos-debugcon.log`):**
   - When the DVM GPU compositor was unavailable (`amdgpu` failed init), `uiserver` timed out (`errno=110`), exited, and `runtimed` respawned it ~200 times (`pid=3089`). Later restarts hit `uiserver: display_create_surface failed errno=22` (display surface slots not reclaimed on dead `uiserver` exit) followed by `vfsd: executable snapshot rejected stage=open errno=12` and `frame-batch-short` (`rootd: oom census` pid 17 `vfsd` 22671 private pages). Investigate `devmgrd` display surface cleanup on owner exit and `vfsd`/kernel executable-snapshot frame reclamation under rapid crash-loops.
